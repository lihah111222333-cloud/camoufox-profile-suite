// recovery-phone.mjs —— 恢复手机号：从号池取一个我们能收码的号码，绑成 Google 账号的恢复手机号
//
// 背景（2026-12-12）：重登时 Google 常要「确认是你本人」。真机扫码注册的号在 Google 手里没有手机号，它会让我们填恢复
// 邮箱或手机号，填了就放行（zwh238729 实测）。提前绑一个我们能收码的号池号码，以后这类验证就有路可走。
//
// 规矩：
//   · 这个号码归这一个账号专用：绑成功后记入 phone-usage（kind=recovery-phone, ok=true），allocateFreshNumber 以后会跳过它
//   · 只发一次验证码：页面明确报错就不重发、不换号；遇到风控页立即停
//   · 页面操作函数由调用方注入（ui）；不注入时用本文件的默认实现，独立驱动 ops/scripts/recovery-phone.mjs 就是这样用的
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { isPhoneBlocked, readPhoneUsage } from './phone-dedupe.mjs';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
const POOL_COUNTRY = process.env.POOL_COUNTRY || 'ANY';
let cachedPoolCountries = null;
/** 多国家取号（2026-12-23 用户定）：POOL_COUNTRY=ANY 时按可用量取各国；也可写逗号列表 */
async function resolvePoolCountries() {
    const raw = String(process.env.POOL_COUNTRY || 'ANY').trim();
    if (!/^(ANY|ALL|\*)$/i.test(raw)) {
        const list = raw.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean);
        if (list.length) return list;
    }
    if (cachedPoolCountries) return cachedPoolCountries;
    try {
        const j = await edgeJson('GET', '/api/v1/sms/pool/countries', null, 20000);
        const list = (j && Array.isArray(j.countries) ? j.countries : [])
            .filter((x) => Number(x.available || 0) > 0)
            .sort((a, b) => Number(b.available || 0) - Number(a.available || 0))
            .map((x) => String(x.country || '').toUpperCase())
            .filter(Boolean);
        cachedPoolCountries = list.length ? list : ['VN'];
    } catch { cachedPoolCountries = ['VN']; }
    return cachedPoolCountries;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let _resolveFarmStateFile = null;
try {
    const sd = await import('./state-dir.mjs');
    if (typeof sd.resolveFarmStateFile === 'function') {
        _resolveFarmStateFile = sd.resolveFarmStateFile;
    }
} catch { /* standalone isolated module copy without sibling state-dir.mjs */ }

/** 动态解析 phone-usage.jsonl（优先 PHONE_USAGE_FILE，其次 state-dir.mjs 的 CAMOUFOX_FARM_STATE_DIR） */
export function resolvePhoneUsageFile(env = process.env) {
    const explicit = env && typeof env === 'object' ? String(env.PHONE_USAGE_FILE || '').trim() : '';
    if (explicit) return path.resolve(explicit);
    if (_resolveFarmStateFile) return _resolveFarmStateFile('phone-usage.jsonl', env);
    const overrideDir = env && typeof env === 'object' ? String(env.CAMOUFOX_FARM_STATE_DIR || '').trim() : '';
    const baseDir = overrideDir ? path.resolve(overrideDir) : path.join(ROOT, 'farm', 'state');
    return path.join(baseDir, 'phone-usage.jsonl');
}

/** 用过的号都记在这里（600，farm/state 已 gitignore） */
export function recordPhone(row) {
    try {
        const usageFile = resolvePhoneUsageFile();
        fs.mkdirSync(path.dirname(usageFile), { recursive: true, mode: 0o700 });
        fs.appendFileSync(usageFile, JSON.stringify({ ts: new Date().toISOString(), ...row }) + '\n', { mode: 0o600 });
        try { fs.chmodSync(usageFile, 0o600); } catch { /* ignore */ }
    } catch { /* ignore */ }
}

/** 已经绑成某个账号恢复手机号的号码（专号专用，不再分配） */
export function recoveryPhones() {
    const set = new Set();
    try {
        const usageFile = resolvePhoneUsageFile();
        const raw = fs.readFileSync(usageFile, 'utf8').replace(/^\uFEFF/, '');
        for (const line of raw.split(/\r\n|\r|\n/)) {
            const trimmed = line.trim().replace(/^\uFEFF/, '');
            if (!trimmed || !trimmed.includes('recovery-phone')) continue;
            try {
                const j = JSON.parse(trimmed);
                if (j && typeof j === 'object' && !Array.isArray(j) && j.kind === 'recovery-phone' && j.ok === true && j.phone) {
                    set.add(String(j.phone));
                }
            } catch { /* 坏行跳过 */ }
        }
    } catch { /* 文件不存在 */ }
    return set;
}

/** 走 EDGE 调接口；502/非 JSON 按时间预算重试（中继 502 窗口实测 55~90 秒）。预算用尽返回 null，窗口内的空结果不当事实。 */
export async function edgeJson(method, p, body = null, budgetMs = 110000) {
    const t0 = Date.now();
    for (;;) {
        const args = ['-s', '--max-time', '25'];
        if (method !== 'GET') args.push('-X', method, '-H', 'content-type: application/json', '-d', JSON.stringify(body || {}));
        const out = await new Promise((resolve) => { const c = spawn('curl', [...args, EDGE + p]); let s = ''; c.stdout.on('data', (d) => { s += d; }); c.on('exit', () => resolve(s)); c.on('error', () => resolve('')); });
        let j = null;
        try { j = JSON.parse(out); } catch { /* 非 JSON：边缘 502 的伪装页 */ }
        if (j && j.kind !== 'edge') return j;
        if (Date.now() - t0 > budgetMs) return null;
        await sleep(8000);
    }
}

export async function releaseNumber(lease, reason, log = () => {}) {
    if (!lease || !lease.lease_id) return null;
    const safeLog = typeof log === 'function' ? log : () => {};
    const j = await edgeJson('POST', '/api/v1/sms/pool/release', { lease_id: lease.lease_id, device_id: lease.device_id, phone: lease.phone, country: lease.country || POOL_COUNTRY, reason }, null, 60000);
    safeLog('  释放 ' + lease.phone + '（' + reason + '）: ' + JSON.stringify(j).slice(0, 90));
    return j;
}

const pickLease = (j) => (j && j.phone) ? { lease_id: j.lease_id, device_id: j.device_id, phone: j.phone, country: j.country || POOL_COUNTRY, expires_at: j.expires_at } : null;

/** 独占取号，先验「这个号最近真的收到过短信」（默认 48 小时内有来件才用）且非已绑定专号，不满足就退掉重取；尝试耗尽 fail-closed 返回 null */
function blockedPhoneNumbers() {
    const rows = readPhoneUsage();
    const seen = new Map();
    for (const row of rows) {
        if (!row || typeof row !== 'object') continue;
        for (const p of [row.phone, row.number, row.phoneE164, row.recoveryPhone]) {
            const v = String(p || '').trim();
            if (v) seen.set(v, v);
        }
    }
    const out = new Set();
    for (const p of seen.values()) {
        if (isPhoneBlocked(p, { records: rows })) out.add(p);
    }
    return out;
}

export async function allocateFreshNumber(log = () => {}) {
    const safeLog = typeof log === 'function' ? log : () => {};
    const tries = Math.max(1, Number(process.env.RECEIVE_ALLOC_TRIES || 30) || 30);
    const freshHours = Number(process.env.RECEIVE_FRESH_H || 48) || 48;
    const maxAttempts = Number(process.env.RECEIVE_ALLOC_MAX_ATTEMPTS || 20) || 20;
    const excludePhones = [...new Set([...recoveryPhones(), ...blockedPhoneNumbers()])];
    const poolCountries = await resolvePoolCountries();
    for (let i = 1; i <= tries; i += 1) {
        const lease = pickLease(await edgeJson('POST', '/api/v1/sms/pool/allocate', {
            country: poolCountries[(i - 1) % poolCountries.length],
            ttl_seconds: 900,
            fresh_hours: freshHours,
            exclude_phones: excludePhones,
            max_attempts: maxAttempts,
        }));
        if (!lease) { safeLog('  第 ' + i + ' 次取号失败'); await sleep(4000); continue; }
        const m = await edgeJson('GET', '/api/v1/sms/messages?device_id=' + encodeURIComponent(lease.phone) + '&message_type=received&limit=100', null, 30000);
        const msgs = (m && m.messages) || [];
        const newest = msgs.map((x) => String(x.created_at || '')).sort().pop() || '';
        const ageH = newest ? (Date.now() - Date.parse(newest)) / 3600000 : Infinity;
        // 只要求号码在 RECEIVE_FRESH_H 小时内有真实来件；不再把「近期收过 Google 验证码」作为排除条件。
        const g = msgs.find((x) => /google/i.test(String(x.message_text || '') + ' ' + String(x.contact_number || '')));
        const gAgeD = g ? (Date.now() - Date.parse(String(g.created_at || ''))) / 86400000 : Infinity;
        const stale = !(Number.isFinite(ageH) && ageH <= Number(process.env.RECEIVE_FRESH_H || 48));
        // 近期收过 Google 验证码的号码也跳过：复用会被 Google 判 used too many times。
        const googleDays = Number(process.env.RECEIVE_GOOGLE_CODE_DAYS || 30) || 30;
        const googleCodes = msgs.filter((x) => /google/i.test(String(x.message_text || '') + ' ' + String(x.contact_number || '')) && (Date.now() - Date.parse(String(x.created_at || ''))) <= googleDays * 86400000).length;
        const googleHot = googleCodes > 0;
        // 已经绑成某个账号「恢复手机号」的号码专号专用，不再分配给别的账号
        const reserved = recoveryPhones().has(String(lease.phone));
        const blocked = isPhoneBlocked(lease.phone);
        safeLog('  取到 ' + lease.phone + ' | 历史来件 ' + msgs.length + ' 条 | 最近一条 ' + (newest || '无') + (Number.isFinite(ageH) ? '（' + ageH.toFixed(1) + ' 小时前）' : '') + (Number.isFinite(gAgeD) ? ' | 最近 Google 验证码 ' + gAgeD.toFixed(1) + ' 天前' : '') + (reserved ? ' | 已是别的账号的恢复手机号，排除' : '') + (blocked ? ' | 历史 Google 拒绝/使用过多，排除' : ''));
        recordPhone({ kind: 'receive', stage: 'allocate', phone: lease.phone, device_id: lease.device_id, lastInbound: newest || '', googleCodeDaysAgo: Number.isFinite(gAgeD) ? Number(gAgeD.toFixed(1)) : null, googleCodes, result: stale ? 'skipped-stale' : reserved ? 'skipped-recovery-phone' : blocked ? 'skipped-blocked' : googleHot ? 'skipped-google-code' : 'ok' });
        if (googleHot) safeLog('  号码近期收过 Google 验证码 ' + googleCodes + ' 条（' + googleDays + ' 天内），跳过');
        if (!stale && !reserved && !blocked && !googleHot) return lease;
        await releaseNumber(lease, 'cancelled', safeLog);
    }
    safeLog('  连续 ' + tries + ' 次未取到符合 48h 来件与专号去重规则的可用号码（fail-closed）');
    return null;
}

const VN_CARRIERS = [
    ['viettel', /^(3[2-9]|86|9[678])$/],
    ['mobifone', /^(7[0-9]|89|90|93)$/],
    ['vinaphone', /^(8[1-5]|88|91|94)$/],
    ['vietnamobile', /^(52|56|58|92)$/],
    ['gmobile', /^(59|99)$/],
];
export function vnCarrier(phone) {
    const d = String(phone || '').replace(/[^0-9]/g, '');
    const local = d.startsWith('84') ? d.slice(2) : d;          // 去掉国家码
    const head = local.startsWith('0') ? local.slice(1) : local;
    const hit = VN_CARRIERS.find(([, re]) => re.test(head.slice(0, 2)));
    return hit ? hit[0] : '';
}
const carrierOfOrg = (org) => /viettel/i.test(String(org || '')) ? 'viettel'
    : /vnpt|vinaphone|vina/i.test(String(org || '')) ? 'vinaphone'
        : /mobifone/i.test(String(org || '')) ? 'mobifone' : '';

/** 默认的页面操作实现（独立驱动用）；batch_sms 会传自己那套 */
function defaultUi() {
    return {
        pagePath: (page) => page.evaluate(() => location.pathname).catch(() => ''),
        bodyText: (page) => page.evaluate(() => ((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, 400)).catch(() => ''),
        /** Google 的自定义输入框不认 fill()：点进去 + 逐字敲 */
        typeInto: async (page, sel, value) => {
            const el = page.locator(sel).first();
            if (!(await el.count().catch(() => 0))) return false;
            await el.click().catch(() => {});
            await page.waitForTimeout(400);
            await el.fill('').catch(() => {});
            await page.keyboard.type(String(value), { delay: 70 }).catch(() => {});
            await page.waitForTimeout(1500);
            return true;
        },
        clickButton: async (page, name, wait = 9000) => {
            const el = page.getByRole('button', { name: new RegExp(name, 'i') }).first();
            if (!(await el.count().catch(() => 0))) return false;
            await el.click().catch(() => {});
            await page.waitForTimeout(wait);
            return true;
        },
        /** 等页面路径落稳（连续两次采样路径不变） */
        waitPathSettled: async (page, maxMs = 90000) => {
            let last = '', stable = 0, p = '';
            const t0 = Date.now();
            while (Date.now() - t0 < maxMs) {
                await page.waitForTimeout(3000);
                p = String(await page.evaluate(() => location.pathname).catch(() => ''));
                if (p === last && p && p !== '/') stable += 1; else stable = 0;
                last = p;
                if (stable >= 2) break;
            }
            return p;
        },
    };
}

/**
 * 给一个已登录的会话绑恢复手机号。返回 { ok, result, phone, deviceId, carrier, exitCarrier, steps, pageText, risk }
 * result: bound | allocate-failed | risk-page | no-phone-input | rejected-by-google | send-unconfirmed | no-code | code-entered-unverified | error
 */
export async function bindRecoveryPhone(page, log, { account = null, exit = null, totp = null, ui = null, generateTotp = null } = {}) {
    const U = ui || defaultUi();
    const res = { ok: false, result: '', phone: '', deviceId: '', carrier: '', exitCarrier: carrierOfOrg(exit && exit.org), steps: [] };
    let lease = null;
    const step = (name, extra = '') => { res.steps.push(name + (extra ? ': ' + extra : '')); log('[恢复手机号] ' + name + (extra ? ' | ' + extra : '')); };
    try {
        // 1) 取号：优先和出口同运营商，最多换 2 次；换不到就用最后取到的（同一个国家即可）
        const tries = res.exitCarrier ? Number(process.env.RECOVERY_CARRIER_TRIES || 3) : 1;
        for (let i = 1; i <= tries; i += 1) {
            lease = await allocateFreshNumber(log);
            if (!lease) { res.result = 'allocate-failed'; step('取号失败'); return res; }
            res.carrier = vnCarrier(lease.phone);
            if (res.carrier === res.exitCarrier || i === tries) break;
            step('第 ' + i + ' 次取到 ' + lease.phone + '（' + (res.carrier || '未知') + '），与出口（' + res.exitCarrier + '）不同运营商，换一个');
            await releaseNumber(lease, 'cancelled', log); lease = null;
            await sleep(3000);
        }
        res.phone = lease.phone; res.deviceId = lease.device_id;
        recordPhone({ kind: 'recovery-phone', stage: 'allocate', account, phone: lease.phone, device_id: lease.device_id, carrier: res.carrier, exitCarrier: res.exitCarrier, result: 'ok' });
        step('用 ' + lease.phone + '（' + (res.carrier || '未知运营商') + '）| 出口运营商 ' + (res.exitCarrier || '未知') + ' | 设备 ' + lease.device_id);

        // 2) 打开恢复手机号页；二次 2FA 挑战补一次码；风控页立即停
        await page.goto('https://myaccount.google.com/phone', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {});
        let p = await U.waitPathSettled(page);
        step('打开恢复手机号页', p);
        const riskNow = async () => {
            const pp = await U.pagePath(page); const b = await U.bodyText(page);
            return (/recaptcha/i.test(pp) || /unusual traffic|couldn.t (verify|sign you in)|verify your phone number|uplevelingstep/i.test(b)) ? (pp + ' ' + b.slice(0, 160)) : '';
        };
        let risk = await riskNow();
        if (!risk && /challenge\/totp|signin\/challenge/i.test(p) && totp) {
            const code = String(generateTotp ? await generateTotp(totp) : (await import(ROOT + '/farm/core/gmail-2fa.mjs')).generateTotp(totp));
            step('二次 2FA 挑战，补一次动态码', p);
            let typed = await U.typeInto(page, 'input#totpPin', code);
            for (const sel of ['input[name="totpPin"]', 'input[type="tel"]', 'input[type="text"]']) { if (typed) break; typed = await U.typeInto(page, sel, code); }
            await U.clickButton(page, '^Next$', 12000);
            p = await U.waitPathSettled(page);
            if (!String(p).includes('/phone')) { await page.goto('https://myaccount.google.com/phone', { waitUntil: 'domcontentloaded', timeout: 90000 }).catch(() => {}); p = await U.waitPathSettled(page); }
            step('补码后回到', p);
            risk = await riskNow();
        }
        if (risk) { res.result = 'risk-page'; res.risk = risk; step('遇到风控页，停', risk); return res; }

        // 3) 入口按钮：这页叫「Add now」（2026-12-12 实测），兼容其它几种文案；找不到就把页面原文打出来，不盲试
        let hasTel = await page.locator('input[type="tel"]').count().catch(() => 0);
        if (!(hasTel > 0)) {
            if (!(await U.clickButton(page, '^(Add now|Add recovery phone|Add a recovery phone|Set up recovery phone|Add phone number)$', 6000))) {
                await page.getByText(/Add recovery phone|Add a recovery phone|Set up recovery phone|Add phone number|Add now/i).first().click({ timeout: 10000 }).catch(() => {});
            }
            for (let i = 0; i < 10 && !(hasTel > 0); i += 1) { await page.waitForTimeout(2500); hasTel = await page.locator('input[type="tel"]').count().catch(() => 0); }
            // 敏感页会在打开后十几秒才跳到「确认是你本人」挑战（2026-12-12 实测跳到了 reCAPTCHA）：再判一次风控，命中即停
            risk = await riskNow();
            if (risk) { res.result = 'risk-page'; res.risk = risk; step('页面跳到验证挑战，停', risk); return res; }
        }
        if (!(hasTel > 0)) { res.result = 'no-phone-input'; step('没找到填号输入框', (await U.pagePath(page)) + ' ' + (await U.bodyText(page)).slice(0, 220)); return res; }
        step('进入填号页', await U.pagePath(page));
        if (!(await U.typeInto(page, 'input[type="tel"]', lease.phone))) { res.result = 'type-failed'; step('填号失败'); return res; }
        const sentAt = Date.now();
        let clicked = await U.clickButton(page, '^Next$', 9000);
        if (!clicked) clicked = await U.clickButton(page, '^(Send|Verify|Add|Get code)$', 9000);
        if (!clicked) { res.result = 'no-next-button'; step('没找到下一步按钮', (await U.bodyText(page)).slice(0, 220)); return res; }
        let sent = false, raw = '';
        for (let i = 0; i < 12 && !sent; i += 1) {
            await page.waitForTimeout(3000);
            raw = await U.bodyText(page);
            sent = /enter the code|code (was|has been) sent|verification code|enter code/i.test(raw) || (await page.locator('input#code, input[name="code"]').count().catch(() => 0)) > 0;
        }
        raw = await U.bodyText(page);
        const rejected = /cannot be used|not a valid|too many|unable to|isn.t valid|enter a valid/i.test(raw);
        step('已填号并点下一步', '已发送=' + sent + (rejected ? ' | 页面报错: ' + raw.slice(0, 200) : '') + ' | 页面 ' + (await U.pagePath(page)));
        if (!sent || rejected) { res.result = rejected ? 'rejected-by-google' : 'send-unconfirmed'; res.pageText = raw.slice(0, 240); return res; }

        // 4) 读码：只认本次发送之后入库、含 google 的 6 位码；入口不通的时间不计入等待
        let code = '', blind = 0, lastTick = Date.now();
        const WAIT_S = Number(process.env.RECOVERY_WAIT_S || 150);
        while ((Date.now() - sentAt) / 1000 < WAIT_S + blind / 1000 && blind < 90000) {
            await sleep(7000);
            const j = await edgeJson('GET', '/api/v1/sms/messages?device_id=' + encodeURIComponent(lease.phone) + '&message_type=received&limit=10', null, 15000);
            const now = Date.now();
            if (!j || j.kind === 'edge') { blind += now - lastTick; lastTick = now; continue; }
            lastTick = now;
            for (const m of (j.messages || [])) {
                const ing = Date.parse(String(m.created_at || ''));
                const txt = String(m.message_text || '');
                if (!(ing >= sentAt - 120000)) continue;
                step('新来件', m.created_at + ' 来自 ' + m.contact_number + ': ' + txt.slice(0, 70));
                if (/google/i.test(txt + ' ' + String(m.contact_number || ''))) { const mm = /([0-9]{6})/.exec(txt); if (mm) code = mm[1]; }
            }
            if (code) break;
        }
        if (!code) { res.result = 'no-code'; step(WAIT_S + ' 秒内没收到验证码（其中入口不通 ' + Math.round(blind / 1000) + ' 秒）'); return res; }
        step('收到验证码（发送后 ' + Math.round((Date.now() - sentAt) / 1000) + ' 秒）');
        let typedCode = await U.typeInto(page, 'input#code', code);
        for (const sel of ['input[name="code"]', 'input[inputmode="numeric"]', 'input[type="tel"]', 'input[type="text"]']) { if (typedCode) break; typedCode = await U.typeInto(page, sel, code); }
        if (!(await U.clickButton(page, '^Next$', 12000))) await U.clickButton(page, '^(Verify|Done|Confirm)$', 12000);
        // 5) 判成功：页面不再出现「Add now / No phone numbers yet」
        await page.waitForTimeout(6000);
        p = await U.waitPathSettled(page);
        const after = await U.bodyText(page);
        risk = await riskNow();
        res.ok = !risk && !/Add now|Add recovery phone|No phone numbers yet/i.test(after);
        res.result = risk ? 'risk-page' : res.ok ? 'bound' : 'code-entered-unverified';
        res.risk = risk; res.pageText = after.slice(0, 240);
        step(res.ok ? '已绑成恢复手机号' : '结果待确认', p + ' | ' + after.slice(0, 160));
        return res;
    } catch (e) {
        res.result = 'error'; res.error = String((e && e.message) || e).slice(0, 200);
        step('异常', res.error);
        return res;
    } finally {
        recordPhone({ kind: 'recovery-phone', stage: 'result', account, phone: res.phone, device_id: res.deviceId, carrier: res.carrier, exitCarrier: res.exitCarrier, ok: res.ok, result: res.result, steps: res.steps.slice(-6) });
        // 绑成功：号码归这个账号，不 release（release 会让它回到号池）；没绑成功：退回号池
        if (!res.ok && lease) await releaseNumber(lease, 'cancelled', log).catch(() => null);
    }
}
