// antigravity-validate-qr.mjs —— 已完成 Antigravity OAuth 后，用二维码 + 浏览器 B + 新 SIM 过人工验证。
//
// 用法：V_EMAIL=xxx@gmail.com [HOLD=1] [SIGNUP_TRACKING=1] node ops/scripts/antigravity-validate-qr.mjs
// 前置：antigravity-rt.mjs 已给该账号拿到 refresh_token；账号 profile 与出口在账本里。
//
// 流程：读最新 token → ensureProject 取 validationUrl → 打开账号浏览器 → 点 Scan QR code
//       → 解二维码 → 浏览器 B 打开二维码 URL、点 Send SMS、抓目标号码/正文
//       → 读取 phone-api 设备验证用量，排除限额/高频设备 → 用新 SIM 发信
//       → 等页面推进 → finalizeAccountEligibility 回写 ready/项目/模型数 → 结束。
//
// 追踪（SIGNUP_TRACKING=1）：以 flow_type=antigravity_validation 建 run，上传发送与限额事件。
// 本脚本不依赖手机真机扫码；浏览器 B 使用独立新 profile，与账号 A 共用出口 IP。
import fs from 'node:fs';
import { spawn } from 'node:child_process';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const EMAIL = String(process.env.V_EMAIL || '').trim();
if (!EMAIL) { console.error('用法: V_EMAIL=xxx@gmail.com [HOLD=1] [SIGNUP_TRACKING=1] node ops/scripts/antigravity-validate-qr.mjs'); process.exit(2); }

const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const curl = (args) => new Promise((resolve) => {
    const c = spawn('curl', args);
    let s = '';
    c.stdout.on('data', (d) => { s += d; });
    c.on('exit', () => resolve(s));
    c.on('error', () => resolve(''));
});
const jsonFetch = async (url) => { try { return JSON.parse(await curl(['-s', '--max-time', '25', url])); } catch { return null; } };

const AP = await import(ROOT + '/farm/core/account-profile.mjs');
const AO = await import(ROOT + '/farm/core/antigravity-oauth.mjs');
const QR = await import(ROOT + '/farm/core/qr-verify.mjs');
const D = await import(ROOT + '/farm/core/dpv-sms.mjs');
const ST = await import(ROOT + '/farm/core/signup-tracker.mjs');
const { createAndStartProfile } = await import(ROOT + '/fingerprint/src/camoufox/profile.js');

const tok = AO.latestTokens(EMAIL);
if (!tok || !tok.access_token) { console.error('没有该账号的 Antigravity token，先跑 antigravity-rt.mjs'); process.exit(2); }
let tunnels = [];
for (let i = 0; i < 6 && !tunnels.length; i += 1) {
    tunnels = (await jsonFetch(EDGE + '/api/v1/frontend/tunnels?limit=400'))?.items || [];
    if (!tunnels.length) await sleep(3000);
}
let t = tunnels.find((x) => x.sn === (tok.exit || ''));
if (!t || !t.scanner_entry) {
    const one = await jsonFetch(EDGE + '/api/v1/frontend/tunnels/' + encodeURIComponent(tok.exit || ''));
    if (one && one.scanner_entry) t = one;
}
if (!t || !t.scanner_entry) { console.error('账号出口不可用: ' + (tok.exit || '(空)')); process.exit(3); }
const proxy = t.scanner_entry.replace('socks5h://', 'socks5://');
const exitIp = (await curl(['-s', '--max-time', '10', '-x', proxy, 'https://api.ipify.org'])).trim();
const P = { os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'Asia/Ho_Chi_Minh', humanize: false, window: [1360, 900], firefox_user_prefs: { 'network.proxy.socks_remote_dns': true } };

let tracker = null;
try {
    if (process.env.SIGNUP_TRACKING === '1') {
        tracker = ST.createSignupTracker({ edgeBase: EDGE, log, flowType: 'antigravity_validation' });
        if (tracker && tracker.enabled) {
            tracker.start({ flowType: 'antigravity_validation', email: EMAIL, profileId: tok.native_profile || '', exitSn: t.sn, exitIp, scanSn: process.env.AG_SCAN_DEVICE_SN || '', scanClientId: 'browser-b' });
        }
    }
} catch (e) { log('追踪初始化失败（继续）: ' + String((e && e.message) || e).slice(0, 120)); tracker = null; }

let local = null;
try { local = await AO.startLocalProxy(t.scanner_entry, { log }); } catch { /* use direct */ }
const apiProxy = local ? local.url : '';
let pr = null;
try {
    pr = await AO.ensureProject({ accessToken: tok.access_token, version: tok.hub_version || '1.5.31', proxy: apiProxy, log: (m) => log(m) });
} catch (e) {
    log('ensureProject 失败: ' + String((e && e.message) || e).slice(0, 160));
    process.exit(4);
}
if (pr.eligibility === 'ready') {
    const fin = await AO.finalizeAccountEligibility({ email: EMAIL, version: tok.hub_version || '1.5.31', proxy: apiProxy, log: (m) => log(m) }).catch((e) => ({ ok: false, error: String(e.message || e).slice(0, 120) }));
    log('已经是 ready，已回写 token 状态: ' + JSON.stringify(fin));
    if (tracker && tracker.enabled) { tracker.finish('succeeded'); await tracker.flush(1500); }
    if (local) try { local.stop(); } catch {}
    process.exit(0);
}
if (!pr.validationUrl) { log('后端没有返回 validationUrl | eligibility=' + pr.eligibility); process.exit(5); }

let session = null;
let hold = false;
try {
    const r = await AP.openAccountBrowser({ email: EMAIL, proxy, options: P, log, nativeProfileId: tok.native_profile || null });
    session = r.session;
    let pa = await session.getPage();
    await pa.goto(pr.validationUrl, { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
    await pa.waitForTimeout(10000);
    const readPage = async () => ({
        path: await pa.evaluate(() => location.pathname).catch(() => ''),
        text: await pa.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ')).catch(() => ''),
    });
    let info = await readPage();
    log('验证页: ' + info.path + ' | ' + info.text.slice(0, 220));
    if (/used too many times|Try using another device/i.test(info.text)) {
        // 配额页的返回入口在当前 URL 历史里，先点 Go back 再观察是否回到选择/二维码页。
        const gb = pa.getByText('Go back', { exact: true }).last();
        if (await gb.count().catch(() => 0)) { await gb.click().catch(() => {}); log('点了 Go back'); await pa.waitForTimeout(8000); info = await readPage(); }
    }
    if (!/uplevelingstep|challenge\/iap|devicephoneverification/i.test(info.path)) throw new Error('不是预期的验证选择页: ' + info.path);
    const scan = pa.getByText('Scan QR code', { exact: false }).first();
    if (!(await scan.count().catch(() => 0))) throw new Error('找不到 Scan QR code');
    await scan.click().catch(() => {});
    log('已点 Scan QR code');
    await pa.waitForTimeout(7000);
    const qrUrl = await QR.waitForQr(pa, { log });
    if (!qrUrl) throw new Error('没有解出验证二维码');
    log('二维码已解出，准备用浏览器 B 打开');
    let B = null;
    let target = null;
    for (let attempt = 1; attempt <= 2 && !target; attempt += 1) {
        B = await createAndStartProfile('agvcB' + Date.now() + '-' + process.pid + '-' + attempt, proxy, { ...P, headless: true });
        try {
            const pb = await B.getPage();
            target = await D.captureSmsTarget(pb, qrUrl, { log: (m) => log('[B] ' + m) });
            if (!target) {
                const bt = await pb.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 400)).catch(() => '');
                log('[B] 未抓到目标；页面: ' + bt);
            }
        } catch (e) { log('[B] 异常: ' + String((e && e.message) || e).slice(0, 120)); }
        if (!target) { try { if (B) await B.stop(); } catch {} B = null; }
    }
    if (!target) throw new Error('浏览器 B 没有抓到目标号码/正文');
    log('抓到目标号码 ' + target.number + ' | 正文长度 ' + target.body.length);
    if (tracker && tracker.enabled) tracker.stage('qr_target_captured');

    // 读取服务端设备验证用量：quota 设备排除；当前 flow 少用优先。
    const hours = Math.max(1, Math.min(2160, Number(process.env.SIGNUP_USAGE_HOURS || 24) || 24));
    const serverUsage = new Map();
    const du = await jsonFetch(EDGE + '/api/v1/frontend/device-usage?hours=' + hours + '&limit=1000');
    if (du && Array.isArray(du.items)) {
        const add = (key, rec) => { if (key !== undefined && key !== null && String(key).trim()) serverUsage.set(String(key).trim(), rec); };
        for (const item of du.items) {
            const rec = { sent: Number(item.sent || 0), received: Number(item.received || 0), quota: Number(item.quota || 0), by_flow: item.by_flow || [] };
            add(item.device_number, rec); add(item.sys_device_uid, rec); add(item.device_id, rec);
        }
        log('服务端设备验证用量 ' + serverUsage.size + ' 个键');
    }
    const recent = (await jsonFetch(EDGE + '/api/v1/sms/tasks?limit=300')) || {};
    const localUsage = new Map();
    const badDevs = new Set();
    for (const x of (recent.items || recent.tasks || [])) {
        const key = String(x.device_number || x.sys_device_uid || '');
        if (!key) continue;
        localUsage.set(key, (localUsage.get(key) || 0) + 1);
        if (/smc_unreachable|not_transmitted|device_no_sim/i.test(String(x.result_message || ''))) badDevs.add(key);
    }
    try {
        for (const line of fs.readFileSync(ROOT + '/farm/state/phone-usage.jsonl', 'utf8').split('\n')) {
            if (!line.trim()) continue;
            try { const j = JSON.parse(line); if (j.kind === 'send' && j.device) localUsage.set(String(j.device), (localUsage.get(String(j.device)) || 0) + 1); } catch {}
        }
    } catch {}
    const devs = (await jsonFetch(EDGE + '/api/v1/sms/sendable-devices?limit=400') || {}).devices || [];
    const keyOf = (x) => String(x.device_number || x.sys_device_uid || x.sn || '');
    const preferred = String(process.env.AG_PREFERRED_SIM || '').split(',').map((x) => x.trim()).filter(Boolean);
    const excluded = new Set(String(process.env.AG_EXCLUDE_SIM || '').split(',').map((x) => x.trim()).filter(Boolean));
    const country = String(process.env.AG_SIM_COUNTRY || 'VN').toUpperCase();
    const maxUses = Number(process.env.SMS_MAX_USES || 5);
    const usable = devs.filter((x) => {
        const k = keyOf(x);
        if (!k || excluded.has(k) || x.online === false || x.frozen === true) return false;
        if (!String(x.sim_phone_number || '').trim()) return false;
        if (country && String(x.country_code || '').toUpperCase() !== country) return false;
        if (badDevs.has(k)) return false;
        const s = serverUsage.get(k);
        if (s && Number(s.quota || 0) > 0) return false;
        const local = localUsage.get(k) || 0;
        if (local >= maxUses) return false;
        return true;
    });
    const useScore = (x) => {
        const s = serverUsage.get(keyOf(x));
        const f = (s && s.by_flow ? s.by_flow.find((z) => z.flow_type === 'antigravity_validation') : null) || {};
        return [Number(f.quota || 0) + Number((s && s.quota) || 0), Number(f.sent || 0) + Number(f.received || 0), Number((s && s.sent) || 0) + Number((s && s.received) || 0), localUsage.get(keyOf(x)) || 0];
    };
    usable.sort((a, b) => {
        const aa = useScore(a), bb = useScore(b);
        for (let i = 0; i < aa.length; i += 1) { if (aa[i] !== bb[i]) return aa[i] - bb[i]; }
        return Math.random() - 0.5;
    });
    const pref = preferred.map((sn) => usable.find((x) => keyOf(x) === sn)).filter(Boolean);
    const ordered = [...pref, ...usable.filter((x) => !pref.includes(x))];
    log('可用设备 ' + ordered.length + ' 台（国家 ' + country + '，配额设备已排除，优先 ' + preferred.join(',') + '）');
    if (!ordered.length) throw new Error('没有可用发送设备');
    let sent = null;
    for (const dev of ordered.slice(0, 4)) {
        const sn = keyOf(dev);
        const rr = await D.sendSmsViaEdge(EDGE, { sn, number: target.number, body: target.body });
        log('发信 ' + sn + ' → http=' + rr.status);
        if (!rr.ok) continue;
        sent = { dev, sn, rr };
        if (tracker && tracker.enabled) {
            const tid = rr.data && (rr.data.task_id || rr.data.id);
            if (tid) tracker.sms({ direction: 'sent', deviceId: dev.device_id || undefined, taskId: String(tid), phoneNumber: target.number, taskStatus: 'pending', matchMethod: 'task_id' });
        }
        break;
    }
    if (!sent) throw new Error('发送设备都未能建单');
    log('短信任务已建，等待页面推进（浏览器 B 保持打开）');
    let landed = '', stopReason = '';
    const deadline = Date.now() + Number(process.env.SEND_CONFIRM_MS || 300000);
    for (let i = 1; Date.now() < deadline; i += 1) {
        await pa.waitForTimeout(4000);
        info = await readPage();
        if (/used too many times for verification|Try using another device to verify/i.test(info.text)) { stopReason = 'device-quota'; break; }
        if (/Take a selfie with your phone/i.test(info.text) && /Verify your info/i.test(info.text)) { stopReason = 'selfie-required'; break; }
        if (/couldn't verify|Something went wrong and we couldn't verify/i.test(info.text)) { stopReason = 'verify-failed'; break; }
        if (!/uplevelingstep|challenge\/iap|devicephoneverification/i.test(info.path)) { landed = info.path; break; }
        if (i % 5 === 0) log('等待页面推进... ' + info.path);
    }
    if (stopReason === 'device-quota') {
        const tid = sent.rr.data && (sent.rr.data.task_id || sent.rr.data.id);
        if (tracker && tracker.enabled) tracker.quota({ deviceId: sent.dev.device_id || undefined, senderDeviceId: sent.dev.device_id || undefined, targetNumber: target.number, scope: 'unknown', reason: 'device_quota', flowType: 'antigravity_validation', exitIp, taskId: tid ? String(tid) : undefined, evidenceExcerpt: info.text.slice(0, 500), occurredAt: new Date().toISOString() });
        log('验证页报告设备配额');
    } else if (stopReason) {
        log('验证停止: ' + stopReason + ' | ' + info.path);
    } else if (landed) {
        log('页面已推进: ' + landed);
    } else {
        log('页面等待超时: ' + info.path);
    }
    let fin = null;
    if (landed) {
        try { fin = await AO.finalizeAccountEligibility({ email: EMAIL, version: tok.hub_version || '1.5.31', proxy: apiProxy, log: (m) => log('复核: ' + m) }); } catch (e) { fin = { ok: false, error: String(e.message || e).slice(0, 140) }; }
        log('复核并回写资格: ' + JSON.stringify(fin));
    }
    if (tracker && tracker.enabled) {
        tracker.stage(landed ? 'auth_success' : (stopReason || 'timeout'));
        tracker.finish(landed && fin && fin.eligibility === 'ready' ? 'succeeded' : 'failed', landed ? {} : { errorCode: stopReason || 'validation-not-landed' });
        await tracker.flush(2000);
    }
    if (process.env.HOLD === '1') {
        hold = true;
        const quit = '/tmp/hold_quit_' + r.nativeProfileId;
        log('浏览器保持打开；退出：touch ' + quit);
        while (!fs.existsSync(quit)) await sleep(4000);
        try { fs.rmSync(quit, { force: true }); } catch {}
    }
    try { if (B) await B.stop(); } catch {}
    session = r.session;
} catch (e) {
    log('验证失败: ' + String((e && e.message) || e).slice(0, 200));
    if (tracker && tracker.enabled) {
        try { tracker.finish('failed', { errorCode: 'validation-error', errorMessage: String((e && e.message) || e).slice(0, 400) }); await tracker.flush(1500); } catch {}
    }
    process.exitCode = 6;
} finally {
    if (session) { try { await AP.saveLoginState(session).catch(() => null); } catch {} try { await session.stop(); } catch {} }
    if (local) { try { local.stop(); } catch {} }
    log('结束');
}
