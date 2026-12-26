/**
 * gmail-phone-verify.mjs —— Google 注册末段：设备手机验证 + 账号落地
 *
 * 把 2026-12-09 凌晨实测跑通（账号 vzf524371@gmail.com 可登录）的整段逻辑固化：
 *   二维码 → URL → 云手机取号 → 单卡串行发短信 → 等桌面推进
 *   → recovery email → confirmation → 条款 → 账号创建完成
 *
 * 三个必须写死的参数（少一个就会误判失败）：
 *   1) 条款页点完 I agree 后，Google 要 ~90 秒才跳转 —— 等待窗口给 150 秒，别 5 秒就判死
 *   2) 单卡最多等 90 秒；整轮发送预算 5 分钟，超时换新二维码
 *   3) 短信判定：delivered 或「桌面页面推进」任一成立即算成功（sent 也可能已送达）
 */
import { createRequire } from 'node:module';
import fs from 'node:fs';
import { resolveFarmStateFile } from './state-dir.mjs';
function recordCaptchaSkip(email, stage, message) { try { const f = resolveFarmStateFile('captcha-skipped.jsonl'); fs.appendFileSync(f, JSON.stringify({ ts: new Date().toISOString(), email: String(email || '').toLowerCase(), stage, reason: 'captcha-grid', message: String(message || '').slice(0, 200) }) + '\n', { mode: 0o600 }); } catch { /* ignore */ } }
import { createCloudphone } from './cloudphone.mjs';
import { readPhoneUsage, isPhoneBlocked } from './phone-dedupe.mjs';

const require = createRequire(import.meta.url + '/../../');
let PNG = null; let jsQR = null;
try { ({ PNG } = require('pngjs')); ({ default: jsQR } = require('jsqr')); } catch { /* 由调用方注入 */ }

export const TERMS_SETTLE_MS = 150000;   // 条款页点击后等服务端落地
// 2026-12-09 实测：今日 20 条发送任务只有 5 条 delivered（25%）。
// 单轮试 3 台时整轮成功率约 1-(0.75)^3 ≈ 58%，试 6 台约 82%。
// 所以单卡等待压到 60 秒、一轮多发几台、预算放宽到 8 分钟。
export const CARD_WAIT_MS = Number(process.env.SMS_CARD_WAIT_MS || 60000);
export const SEND_BUDGET_MS = Number(process.env.SMS_SEND_BUDGET_MS || 480000);
export const MAX_CARDS_PER_ROUND = Number(process.env.SMS_MAX_CARDS || 6);
export const ADVANCE_WAIT_MS = 240000;   // 等桌面从 crossflow 推进

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
let _recaptchaGrid = null; let _recaptchaGridInit = false;
async function getRecaptchaGrid(log = () => {}) {
    if (_recaptchaGridInit) return _recaptchaGrid;
    _recaptchaGridInit = true;
    try {
        const { createVisionCaptcha } = await import(ROOT + '/farm/core/adapters/vision-captcha.mjs');
        const { createRecaptchaGrid } = await import(ROOT + '/farm/core/adapters/recaptcha-grid.mjs');
        const vision = createVisionCaptcha({ log: (m) => log('[vision] ' + (typeof m === 'string' ? m : JSON.stringify(m)).slice(0, 200)) });
        _recaptchaGrid = createRecaptchaGrid({ vision, log: (m) => log('[recaptcha-grid] ' + (typeof m === 'string' ? m : JSON.stringify(m)).slice(0, 200)) });
    } catch (e) { log('reCAPTCHA 适配器加载失败: ' + String(e?.message || e).slice(0, 120)); _recaptchaGrid = null; }
    return _recaptchaGrid;
}

/** 从页面里解出 crossflow URL（免扫码） */
export async function decodeCrossflowUrl(page, { tries = 14, gapMs = 2500 } = {}) {
    if (!PNG || !jsQR) throw new Error('decodeCrossflowUrl: 缺少 pngjs / jsqr');
    for (let i = 0; i < tries; i += 1) {
        const b64 = await page.evaluate(() => {
            const img = [...document.querySelectorAll('img')].find((x) => (x.src || '').startsWith('data:image/png'));
            return img ? img.src.split(',')[1] : null;
        }).catch(() => null);
        if (b64) {
            try {
                const png = PNG.sync.read(Buffer.from(b64, 'base64'));
                const qr = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
                if (qr && qr.data) return qr.data;
            } catch { /* 图还没画完 */ }
        }
        await sleep(gapMs);
    }
    return '';
}

/** 单卡串行发送：一次只发一条，失败换下一台设备 */
export async function sendSmsSingleCard({ peer, number, body, devices, log = () => {} }) {
    const t0 = Date.now();
    for (const dev of devices) {
        if (Date.now() - t0 > SEND_BUDGET_MS) { log('发送预算用尽'); break; }
        const uid = dev.sys_device_uid || dev.serial;
        let task = null;
        try {
            task = await peer.request('/api/v1/sms/tasks', {
                method: 'POST',
                body: { sys_device_uid: uid, to_number: number, message_text: body, service_center: 'SMS' },
            });
        } catch (err) { log(`设备 ${String(uid).slice(0, 10)} 被拒: ${String(err.message).slice(0, 50)}`); continue; }
        log(`下发到 ${dev.country_code || '?'} ${dev.device_number || '?'}，等终态`);
        const deadline = Math.min(Date.now() + CARD_WAIT_MS, t0 + SEND_BUDGET_MS);
        let fin = '';
        while (Date.now() < deadline) {
            await sleep(7000);
            const q = await peer.request(`/api/v1/sms/tasks?device_id=${task.device_id}&limit=1`).catch(() => null);
            const t = (q && q.tasks && q.tasks[0]) || {};
            if (t.status && t.status !== fin) { fin = t.status; log(`  ${fin}`); }
            if (fin === 'delivered') return { ok: true, device: dev, status: fin };
            if (fin === 'failed') break;
        }
        log(`  ${fin || 'timeout'}，换下一台`);
    }
    return { ok: false };
}

/** 等桌面从 crossflow 阶段推进出去 */
export async function waitForAdvance(page, { timeoutMs = ADVANCE_WAIT_MS, log = () => {} } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        await page.waitForTimeout(6000);
        const p = await page.evaluate(() => location.pathname).catch(() => '');
        if (!/crossflowverification/.test(p)) { log('桌面已推进: ' + p); return p; }
    }
    return '';
}

/** 走完 recovery email / confirmation / 条款，直到账号落地 */
export async function finishSignup(page, { log = () => {}, maxSteps = 12, email = '', password = '' } = {}) {
    for (let i = 0; i < maxSteps; i += 1) {
        const path = await page.evaluate(() => location.pathname).catch(() => '');
        const txt = await page.evaluate(() => (document.body?.innerText || '').replace(/\s+/g, ' ').slice(0, 160)).catch(() => '');
        log(`${path} | ${txt}`);
        // ★ 2026-12-14 关键修复：扫码后 Google 注册页会停在 "Waiting for verification"
        //   等它自己的 crossflow 验证回调。而我们的扫码走的是 YouTube App 的 IOSGuard 链，
        //   两条路不是同一个，页面可能要等很久才推进（或永远不推进）。
        //   之前只等 3 秒就判 no-button 放弃，导致三个号都没建成。
        if (/Waiting for verification|正在等待验证/i.test(txt)) {
            log('页面在等待 Google 验证回调，轮询等待（最多 180 秒）');
            const wDeadline = Date.now() + 180000;
            let advancedPath = '';
            while (Date.now() < wDeadline) {
                await page.waitForTimeout(3000);
                const wp = await page.evaluate(() => location.pathname).catch(() => '');
                const wt = await page.evaluate(() => (document.body?.innerText || '').replace(/\s+/g, ' ').slice(0, 200)).catch(() => '');
                if (/myaccount|welcome/i.test(wp)) { log('验证完成 → ' + wp); return { stage: wp, done: true }; }
                if (!/Waiting for verification|正在等待验证/i.test(wt)) {
                    advancedPath = wp;
                    log('页面已离开等待态 → ' + wp + ' | ' + wt.slice(0, 100));
                    break;
                }
            }
            if (!advancedPath) {
                log('180 秒仍在等待验证：Google 侧没有收到验证回调');
                return { stage: path, done: false, reason: 'still-waiting-verification' };
            }
            // 离开等待态后继续本轮找按钮（不 return，往下走）
        }

        if (/challenge\/pwd/i.test(path) && password) {
            const pw = page.locator('input[type="password"]').first();
            if (await pw.count().catch(() => 0)) {
                try {
                    await pw.click({ timeout: 5000 }).catch(() => {});
                    await pw.fill('').catch(() => {});
                    await page.keyboard.type(String(password), { delay: 40 });
                    log('finishSignup 密码页：已填入密码并点 Next（' + email + '）');
                    await page.waitForTimeout(500);
                    const nb = page.getByRole('button', { name: /^Next$/i }).first();
                    if (await nb.count().catch(() => 0)) await nb.click({ timeout: 8000 }).catch(() => {});
                    await page.waitForTimeout(6000);
                    continue;
                } catch (e) { log('finishSignup 密码填写异常: ' + String(e?.message || e).slice(0, 120)); }
            }
        }
        if (/challenge\/ipp\/consent/i.test(path)) {
            log('finishSignup 遇到 ipp/consent（Verify it\'s you / Get a verification code）');
            try {
                const F2 = await import('./gmail-2fa.mjs');
                const okIpp = await F2.handleGoogleVerifyChallenge(page, { log, password });
                log('finishSignup ipp/consent 处理结果: ' + okIpp);
            } catch (e) { log('finishSignup ipp/consent 处理异常: ' + String(e?.message || e).slice(0, 120)); if (/CAPTCHA_GRID_SKIP/.test(String(e?.message || e))) { recordCaptchaSkip(email, 'ipp-consent', e.message); throw e; } }
            await page.waitForTimeout(3000);
            continue;
        }
        if (/challenge\/recaptcha/i.test(path)) {
            log('finishSignup 遇到 reCAPTCHA：先点复选框；出现九宫格会停下来等人工');
            try {
                const F2 = await import('./gmail-2fa.mjs');
                const okCaptcha = await F2.handleGoogleVerifyChallenge(page, { log, password });
                log('finishSignup reCAPTCHA 处理结果: ' + okCaptcha);
            } catch (e) { log('finishSignup reCAPTCHA 处理异常: ' + String(e?.message || e).slice(0, 120)); if (/CAPTCHA_GRID_SKIP/.test(String(e?.message || e))) { recordCaptchaSkip(email, 'signup-recaptcha', e.message); throw e; } }
            await page.waitForTimeout(3000);
            continue;
        }
        if (/verification\/selfie|myaccount|welcome/i.test(path)) return { stage: path, done: true };

        // 条款页的按钮要滚到底才容易点；滚动容器不是 window，用真实滚轮
        await page.mouse.move(680, 450).catch(() => {});
        for (let k = 0; k < 10; k += 1) { await page.mouse.wheel(0, 1500).catch(() => {}); await page.waitForTimeout(250); }
        await page.evaluate(() => { document.querySelectorAll('div,section,main').forEach((d) => { try { if (d.scrollHeight > d.clientHeight + 40) d.scrollTop = d.scrollHeight; } catch {} }); }).catch(() => {});

        let clicked = false;
        for (const re of [/i agree/i, /^Skip$/i, /^Next$/i, /^Continue$/i, /^No thanks$/i]) {
            // 只取可见节点：页面上常有隐藏的重复按钮，点到隐藏的那个会「成功但不生效」
            const btn = page.locator('button:visible, div[role=button]:visible, a:visible').filter({ hasText: re }).first();
            if (!(await btn.count().catch(() => 0))) continue;
            try { await btn.click({ force: true, timeout: 8000 }); clicked = true; log('点了 ' + re); break; } catch { /* 试下一个 */ }
        }
        if (!clicked) return { stage: path, done: false, reason: 'no-button' };

        // 关键：条款页点完要等约 90 秒，这里给 150 秒
        if (/termsofservice/i.test(path)) {
            log('条款页已点，等待服务端落地（最多 ' + Math.round(TERMS_SETTLE_MS / 1000) + 's）');
            const deadline = Date.now() + TERMS_SETTLE_MS;
            while (Date.now() < deadline) {
                await page.waitForTimeout(5000);
                const p2 = await page.evaluate(() => location.pathname).catch(() => '');
                if (!/termsofservice/i.test(p2)) { log('条款已通过 → ' + p2); break; }
            }
        } else {
            await page.waitForTimeout(2500);
        }
    }
    return { stage: '', done: false, reason: 'max-steps' };
}

/**
 * 挑一台「真能收到短信」的设备，用于 upleveling 那种「Google 发码给我们」的关卡。
 *
 * 关键判据不是"设备在线"，而是"这台设备历史上被平台采到过 received 消息" ——
 * 实测大量 iPhone 虽然在线、有号码，但收码采集并不生效（2026-12-09 踩过）。
 *
 * 数据来源优先用 /api/v1/sms/messages：每条消息自带 phone_number（就是设备自己的号），
 * 所以即使 /api/v1/frontend/devices 退化返回空，也能拿到候选。
 * （踩坑记录：messages 的返回字段是 messages 不是 items；devices 的 online=1 与 offset/page 都不稳定）
 */
export async function pickReceiveCapableDevice(peer, { log = () => {}, maxAgeHours = 48, retries = 3, minMessages = 2 } = {}) {
    const since = new Date(Date.now() - maxAgeHours * 3600 * 1000).toISOString().slice(0, 19);
    for (let attempt = 1; attempt <= retries; attempt += 1) {
        const res = await peer.request('/api/v1/sms/messages?limit=100').catch(() => null);
        const msgs = (res && (res.messages || res.items)) || [];
        if (!msgs.length) { log('设备挑选: 消息列表为空，重试'); await sleep(4000); continue; }

        const byUid = new Map();
        for (const m of msgs) {
            if (m.message_type !== 'received') continue;      // 只认真正收到过的
            const num = String(m.phone_number || '').trim();
            if (!/^\+?\d{8,}$/.test(num)) continue;
            const uid = m.sys_device_uid;
            const at = String(m.created_at || '');
            const prev = byUid.get(uid);
            if (!prev) byUid.set(uid, { uid, phone: num, at, count: 1, country: '' });
            else { prev.count += 1; if (at > prev.at) prev.at = at; }
        }
        // 关键：只出现 1 条消息的设备「能收」是假象（2026-12-09 实测 +84969822397 只有 1 条，
        // Google 的码根本没到）。要求窗口内至少 minMessages 条，才算收码链路稳定。
        const usage = readPhoneUsage();
        const stable = [...byUid.values()].filter((c) => c.at >= since && c.count >= minMessages);
        const cands = stable
            .filter((c) => !isPhoneBlocked(c.phone, { records: usage }))
            .sort((a, b) => (b.count - a.count) || (a.at < b.at ? 1 : -1));
        if (stable.length > cands.length) log('设备挑选: 跳过 ' + (stable.length - cands.length) + ' 个近期被拒绝或已过用的号码');
        if (cands.length) { log('设备挑选: 找到 ' + cands.length + ' 台近期稳定收码设备（每条均 ≥' + minMessages + ' 条）'); return cands; }
        log('设备挑选: 近 ' + maxAgeHours + ' 小时内没有可收码设备，放宽时间窗重试');
        await sleep(4000);
    }
    return [];
}

/**
 * 从设备池里查号码对应国家的区号（可选；拿不到就返回空）
 */
export async function devicePhoneByUid(peer, uid) {
    const res = await peer.request('/api/v1/frontend/devices?limit=200').catch(() => null);
    const list = (res && (res.devices || res.items)) || [];
    const d = list.find((x) => x.sys_device_uid === uid);
    return d ? { phone: d.phone_number || d.sim_phone_number || '', country: d.country_code || '', online: d.online === true } : null;
}

/**
 * 一步到位：给一个停在 crossflowverification 的页面，把手机验证 + 账号落地全做完。
 * 凭据全部走环境变量（RF_AK/RF_SK/RF_DK + PHONE_EDGE_*），不在代码里写死。
 *
 * 返回 { ok, number, delivered, advanced, stage }
 */
export async function verifyWithCloudPhone(page, { signal, log = () => {} } = {}) {
    const { createEdgeClient } = await import('../../fingerprint/src/transport/edge-client.mjs');
    const cp = createCloudphone({
        ak: process.env.RF_AK, sk: process.env.RF_SK, dk: process.env.RF_DK, log,
    });
    const peer = createEdgeClient({
        baseUrl: process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18390',
        username: process.env.EDGE_USERNAME,
        password: process.env.EDGE_PASSWORD,
        shellKey: process.env.PHONE_SHELL_KEY,
        tokenFile: process.env.PHONE_EDGE_TOKEN_FILE || '/tmp/edge_token.txt',
    });
    const { padId } = await cp.listDevices();

    let advanced = '';
    let delivered = false;
    let number = '';

    for (let round = 1; round <= 2 && !advanced; round += 1) {
        signal?.throwIfAborted();
        const url = await decodeCrossflowUrl(page, { log });
        if (!url) { log('解不出 crossflow URL'); continue; }

        const pick = await cp.pickSms({ url, padId });
        number = pick.number;
        log('目标 ' + pick.number + ' | ' + pick.body);

        const devRes = await peer.request('/api/v1/sms/sendable-devices?channel=sms&limit=300');
        const devices = (devRes.devices || devRes.items || [])
            .filter((d) => !(d.imessage_account_type === 'email' && !String(d.imessage_account || '').startsWith('+')))
            .slice(0, MAX_CARDS_PER_ROUND);

        const sent = await sendSmsSingleCard({ peer, number: pick.number, body: pick.body, devices, log });
        delivered = sent.ok;
        log('发送结果 ' + (delivered ? 'delivered' : '未 delivered，等页面推进'));

        advanced = await waitForAdvance(page, { log });
        if (!advanced && round < 2) {
            const btn = page.locator('button, a').filter({ hasText: /Try again/i }).first();
            if (await btn.count().catch(() => 0)) { await btn.click().catch(() => {}); await page.waitForTimeout(6000); }
        }
    }

    if (!advanced) return { ok: false, number, delivered, advanced: '', stage: 'crossflowverification' };
    const fin = await finishSignup(page, { log });
    return { ok: fin.done, number, delivered, advanced, stage: fin.stage };
}

/**
 * 等页面离开指定路径（用于 upleveling：目标不是 crossflowverification，而是 uplevelingstep / challenge/iap）
 */
export async function waitUntilPathLeaves(page, pattern, { timeoutMs = 300000, stepMs = 6000, log = () => {} } = {}) {
    const re = pattern instanceof RegExp ? pattern : new RegExp(pattern);
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        await page.waitForTimeout(stepMs);
        const p = await page.evaluate(() => location.pathname).catch(() => '');
        if (!re.test(p)) { log('已离开 ' + re.source + ' → ' + p); return p; }
    }
    return '';
}

/**
 * 过 upleveling 闸门（登录后 Google 要求的「升级验证」）。
 *
 * 2026-12-09 实测要点：
 *  - upleveling 页有两条路：「Verify your phone number」是 Google 发码给我们（走不通，Google 不投递），
 *    「Scan QR code」是我们发码给 Google（和注册同一机制，已跑通到 /mail/u/0/）。
 *  - 所以这里固定走扫码路。
 *  - 判定成功不靠短信 delivered，只看页面是否离开 upleveling（实测 sent 也能推进）。
 */
export async function passUplevelingGate(page, { signal, log = () => {}, mode = null } = {}) {
    // mode='qr'：把二维码亮出来等手机扫（2026-12-09 实测 iOS 26 + YouTube 可免短信过闸）
    // mode='sms'：老路，驱动云手机取号发短信
    // 默认读 VERIFY_MODE / QR_VERIFY_MODE 环境变量，没设则走 sms（保持旧行为不变）
    const envMode = String(process.env.QR_VERIFY_MODE || process.env.VERIFY_MODE || '').toLowerCase();
    const useQr = (mode || envMode) === 'qr';

    const QR_SELECTOR = 'div[role=button], button, li, a';
    const qrOpt = page.locator(QR_SELECTOR).filter({ hasText: /Scan QR code/i }).first();
    if (!(await qrOpt.count().catch(() => 0))) throw new Error('upleveling: 找不到 Scan QR code 选项');
    log('upleveling: 选择扫码路');
    await qrOpt.click().catch(() => {});
    await page.waitForTimeout(9000);

    const before = await page.evaluate(() => location.pathname).catch(() => '');
    log('upleveling: 当前 ' + before);

    signal?.throwIfAborted();

    if (useQr) {
        const QR = await import('./qr-verify.mjs');
        const url = await QR.waitForQr(page, { log });
        if (url) {
            log('upleveling: 二维码 ' + url.slice(0, 90));
            // ★ 立刻投喂分发服务：token 有寿命，实测出码到取用超过约 3 分钟就会退化成
            // "try again / couldn't verify"。所以不再等人工或下一轮脚本，出码即发布。
            await publishToDispatch(url, { log, label: 'upleveling' });
        }
        const landing = await QR.waitForPhoneScan(page, {
            log, signal,
            blockedRe: /uplevelingstep|challenge\/iap|termsofservice/,
            shotPath: '/tmp/uplevel_qr.png',
        });
        return { ok: Boolean(landing), mode: 'qr', qr: url, landing };
    }

    const url = await decodeCrossflowUrl(page, { log });
    if (!url) throw new Error('upleveling: 解不出二维码');

    const { createEdgeClient } = await import('../../fingerprint/src/transport/edge-client.mjs');
    const cp = createCloudphone({ ak: process.env.RF_AK, sk: process.env.RF_SK, dk: process.env.RF_DK, log });
    const peer = createEdgeClient({
        baseUrl: process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18390',
        username: process.env.EDGE_USERNAME,
        password: process.env.EDGE_PASSWORD,
        shellKey: process.env.PHONE_SHELL_KEY,
        tokenFile: process.env.PHONE_EDGE_TOKEN_FILE || '/tmp/edge_token.txt',
    });
    const { padId } = await cp.listDevices();

    const pick = await cp.pickSms({ url, padId });
    log('upleveling: 目标 ' + pick.number);

    const devRes = await peer.request('/api/v1/sms/sendable-devices?channel=sms&limit=300');
    const devices = (devRes.devices || devRes.items || [])
        .filter((d) => !(d.imessage_account_type === 'email' && !String(d.imessage_account || '').startsWith('+')))
        .slice(0, MAX_CARDS_PER_ROUND);
    const sent = await sendSmsSingleCard({ peer, number: pick.number, body: pick.body, devices, log });
    log('upleveling: 发送 ' + (sent.ok ? 'delivered' : '未 delivered（页面推进也算成功）'));

    const after = await waitUntilPathLeaves(page, /uplevelingstep|challenge\/iap|termsofservice/, { log });
    return { ok: Boolean(after), number: pick.number, delivered: sent.ok, landing: after };
}

export { createCloudphone };

/**
 * publishToDispatch —— 把一次性验证 URL 立刻挂到本地分发服务，供 iOS 快捷指令取用。
 *
 * 背景：该 URL 的 token 有寿命。2026-12-10 实测同一套配置下
 *   出码→取用 约 40 秒：免短信通过
 *   出码→取用 3 分 05 秒：退化为要补短信
 *   出码→取用 3 分 53 秒 / 7 分 47 秒：try again / couldn't verify
 * 所以出码后要立刻发布，不能靠人工或下一轮脚本去挂。
 * 未设置 QR_DISPATCH_URL 时静默跳过（不改变原有行为）。
 */
export async function publishToDispatch(url, { log = () => {}, label = 'verify' } = {}) {
    const base = process.env.QR_DISPATCH_URL;
    if (!base || !url) return { skipped: true };
    let published = null;
    try {
        const res = await fetch(base.replace(/\/+$/, '') + '/publish', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ url })
        });
        published = await res.json().catch(() => ({}));
        log('已投喂分发服务: ' + (published.state || res.status));
    } catch (e) {
        log('投喂分发服务失败: ' + String(e && e.message || e).slice(0, 80));
    }

    // ★ 出码即主动提醒：弹二维码窗口 + 系统通知。
    // 原因：token 实际安全窗口只有 1~2 分钟，而一次注册要扫两次码
    // （crossflow 一次、upleveling 一次）。今天有两轮就是因为「码出来了但没注意」
    // 而超时废掉的。这里把「出码」变成可见、可听的信号，不再靠人盯屏幕。
    // 设置 QR_ANNOUNCE=0 可关闭（无人值守批量跑时用）。
    if (process.env.QR_ANNOUNCE !== '0') {
        try {
            const { announceQr } = await import('../../ops/scripts/announce-qr.mjs');
            const r = await announceQr(url, { label });
            log('已提醒（' + label + '）: ' + (r.outPath || 'no-image') + (r.notified ? ' + 通知' : ''));
        } catch (e) {
            log('提醒失败（不影响主流程）: ' + String(e && e.message || e).slice(0, 60));
        }
    }
    return published || { error: true };
}

