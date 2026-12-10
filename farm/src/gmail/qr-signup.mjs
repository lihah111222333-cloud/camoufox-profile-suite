/**
 * qr-signup.mjs —— 「扫码免短信」完整注册链（固化自 2026-12-09 实测脚本）
 *
 * 背景：iOS 26 的相机会把 Google 的 devicephoneverification 链接沿跳转链做 App 关联，
 * 交给 YouTube 打开；YouTube 在自身 webview 里访问 accounts.google.com，
 * 并调用 iosantiabuse-pa 做设备认证，Google 因此跳过短信。
 * 实测成功条件（2026-12-09，共 3 次注册 + 2 次 upleveling）：
 *   ① 验证设备是 iOS 26 且装了 YouTube
 *   ② 设备的出口 IP 与桌面浏览器一致（同一条隧道）
 *   ③ **IP 必须稳定**：15 分钟内换 3 个 IP 之后所有尝试都失败（couldn't verify）
 *   ④ token 一次性：同一个 URL 被打开两次，第二次必然报 couldn't verify
 *
 * 本模块把整条链做成一个函数，全程单会话、不重启浏览器。
 * 关键教训：页面推进后不能重启浏览器（会话重启会触发 reCAPTCHA），
 *          密码必须在二维码出现之前落盘并回读校验。
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
let PNG = null;
let jsQR = null;
try {
    PNG = require('pngjs').PNG;
    jsQR = require('jsqr');
} catch (e) { /* 由调用方按需安装：npm i pngjs jsqr */ }

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const rnd = (n) => Math.floor(Math.random() * n);
const ALPHA = 'abcdefghijkmnpqrstuvwxyz';

export const QR_LEDGER = path.resolve(process.cwd(), 'farm/state/accounts-qr.jsonl');
export const QR_SCAN_TIMEOUT_MS = Number(process.env.QR_SCAN_TIMEOUT_MS || 600000);

function appendLedger(rec) {
    try {
        fs.mkdirSync(path.dirname(QR_LEDGER), { recursive: true });
        fs.appendFileSync(QR_LEDGER, JSON.stringify(rec) + '\n', { mode: 0o600 });
        return true;
    } catch (e) { return false; }
}

/** 从页面上的 data:image/png 解出二维码内容 */
export async function decodeQrFromPage(page) {
    if (!PNG || !jsQR) return '';
    const b64 = await page.evaluate(() => {
        const im = Array.from(document.querySelectorAll('img')).find((x) => (x.src || '').startsWith('data:image/png'));
        return im ? im.src.split(',')[1] : null;
    }).catch(() => null);
    if (!b64) return '';
    try {
        const png = PNG.sync.read(Buffer.from(b64, 'base64'));
        const q = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
        return q && q.data ? q.data : '';
    } catch (e) { return ''; }
}

export async function waitForQr(page, { tries = 18, gapMs = 2500 } = {}) {
    for (let i = 0; i < tries; i += 1) {
        const qr = await decodeQrFromPage(page);
        if (qr) return qr;
        await page.waitForTimeout(gapMs);
    }
    return '';
}

/** 等手机扫码把页面推走：判据是 URL 真的变了，不是等固定时间 */
export async function waitForPhoneScan(page, { log = () => {}, blockedRe = /crossflowverification/, timeoutMs = QR_SCAN_TIMEOUT_MS, shotPath = null } = {}) {
    if (shotPath) { try { await page.screenshot({ path: shotPath }); log('qr: 二维码截图 ' + shotPath); } catch (e) { /* 忽略 */ } }
    log('qr: 等手机扫码（最长 ' + Math.round(timeoutMs / 1000) + 's）');
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
        await page.waitForTimeout(5000);
        const p = String(await page.evaluate(() => location.pathname).catch(() => ''));
        if (!blockedRe.test(p)) { log('qr: 页面已推进 → ' + p); return p; }
    }
    log('qr: 超时未推进');
    return '';
}

async function domStage(page) {
    try {
        return await page.evaluate(() => {
            if (document.querySelector('input#day')) return 'birthday';
            if (document.querySelector('input[name="firstName"]')) return 'name';
            if (document.querySelector('input[name="Username"]')) return 'username';
            if (document.querySelector('input[type="password"]')) return 'password';
            return null;
        });
    } catch (e) { return null; }
}

async function waitStage(page, prev, ms) {
    const end = Date.now() + ms;
    while (Date.now() < end) {
        await page.waitForTimeout(350);
        const s = await domStage(page);
        if (s && s !== prev) return s;
    }
    return null;
}

/**
 * 走完注册表单（姓名 → 生日性别 → 用户名 → 密码），返回 { email, password }
 * 注意：这里不碰手机验证，调用方拿到二维码后自己决定用扫码还是别的方式。
 */
export async function fillSignupForm(page, { log = () => {}, firstName = 'John', lastName = 'Smith' } = {}) {
    const b3 = Array.from({ length: 3 }, () => ALPHA[rnd(ALPHA.length)]).join('');
    let username = b3 + (100000 + rnd(900000));
    const password = 'Str0ng!Pass' + (1000 + rnd(9000));

    await page.waitForSelector('input[name="firstName"]', { timeout: 30000 });
    await page.locator('input[name="firstName"]').fill(firstName);
    await page.locator('input[name="lastName"]').fill(lastName);
    await page.locator('button').filter({ hasText: /^Next$/ }).first().click();
    await waitStage(page, 'name', 15000);

    await page.locator('input#day').fill('12');
    await page.locator('input#year').fill('1990');
    await page.locator('div[role="combobox"]').nth(0).click();
    await page.waitForTimeout(600);
    await page.locator('ul[aria-label="Month"] li[role="option"]').filter({ hasText: MONTHS[2] }).first().click();
    await page.locator('div[role="combobox"]').nth(1).click();
    await page.waitForTimeout(600);
    await page.locator('ul[aria-label="Gender"] li[role="option"]').filter({ hasText: 'Female' }).first().click();
    await page.locator('button').filter({ hasText: /^Next$/ }).first().click();
    await waitStage(page, 'birthday', 15000);

    let st = await domStage(page);
    for (let i = 0; i < 6 && st === 'username'; i += 1) {
        if (i > 0) username = b3 + (100000 + rnd(900000));
        await page.locator('input[name="Username"]').fill(username);
        await page.locator('button').filter({ hasText: /^Next$/ }).first().click();
        st = (await waitStage(page, 'username', 9000)) || (await domStage(page));
    }

    if (st === 'password') {
        const pw = page.locator('input[type="password"]');
        const n = await pw.count();
        for (let i = 0; i < n; i += 1) await pw.nth(i).fill(password);
        await page.locator('button').filter({ hasText: /^Next$/ }).first().click();
        await waitStage(page, 'password', 15000);
    }

    const email = username + '@gmail.com';
    // ★ 硬闸：先落盘并回读校验，验不过就抛错，绝不在无凭据情况下继续
    appendLedger({ ts: new Date().toISOString(), email, password, stage: 'form-done', via: 'qr' });
    let readBack = false;
    try {
        const all = fs.readFileSync(QR_LEDGER, 'utf8').trim().split('\n');
        const last = JSON.parse(all[all.length - 1]);
        readBack = last && last.email === email && last.password === password;
    } catch (e) { readBack = false; }
    if (!readBack) throw new Error('密码回读校验失败，中止（不允许在无凭据情况下继续）');
    log('① 表单完成 ' + email + ' | 密码已落盘并回读校验 OK');
    return { email, password };
}

/**
 * resolveUsernameIfTaken —— Google 的「用户名已被占用」处理。
 *
 * Google 在 /signup/username 步会提示 "That username is taken. Try another."，
 * 同时给出 "Available:xxx" 建议。之前只点 Next 会死循环（Next 没有提交新值）。
 * 这里按优先级：先点 Google 给的建议 → 没有建议就自己换一个新名 → 最多 3 轮。
 */
export async function resolveUsernameIfTaken(page, { log = () => {} } = {}) {
    for (let round = 0; round < 3; round += 1) {
        const text = String(await page.evaluate(() => (document.body ? document.body.innerText : '')).catch(() => ''));
        const taken = /username is taken|已被占用/i.test(text);
        if (!taken) return { resolved: true, rounds: round };

        // 1) 优先采用 Google 给的建议（页面上是可点击的 "Available:xxx"）
        const suggestion = /Available:\s*([A-Za-z0-9._-]{5,30})/.exec(text);
        if (suggestion) {
            const name = suggestion[1];
            const clicked = await page.evaluate((n) => {
                const nodes = Array.from(document.querySelectorAll('div,span,a,button'));
                const hit = nodes.find((el) => (el.textContent || '').trim() === n);
                if (hit) { hit.click(); return true; }
                return false;
            }, name).catch(() => false);
            if (clicked) {
                log('用户名被占用，采用 Google 建议: ' + name);
                await page.waitForTimeout(800);
                continue;
            }
        }

        // 2) 没有建议，自己换一个
        const fresh = 'u' + Math.random().toString(36).slice(2, 8) + Math.floor(Math.random() * 900 + 100);
        const filled = await page.evaluate((n) => {
            const inputs = Array.from(document.querySelectorAll('input'));
            const el = inputs.find((i) => (i.name || '').toLowerCase().includes('user')) || inputs[0];
            if (!el) return false;
            el.focus();
            const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
            setter.call(el, n);
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
            return true;
        }, fresh).catch(() => false);
        if (!filled) return { resolved: false, rounds: round, reason: 'no-input' };
        log('用户名被占用，换成新名: ' + fresh);
        await page.waitForTimeout(500);
        const next = page.locator('button:has-text("Next")').first();
        if (await next.count().catch(() => 0)) await next.click().catch(() => {});
        await page.waitForTimeout(2500);
    }
    return { resolved: false, rounds: 3 };
}



/**
 * assertFingerprintCoherent —— 出码前的指纹自洽硬闸。
 *
 * 背景（2026-12-10 实测）：camoufox 以 os=macos 启动时，device-presets 会给出
 * hardwareConcurrency=24/18/14，但 CPU/GPU 字符串是 Apple M1（最多 8 核），
 * 组合自相矛盾，camoufox 自己会打 LeakWarning。带这种不一致出码，
 * 连续多轮全部被 Google 要求补短信；改为 windows（自洽）后同一设备、
 * 同一扫码方式两轮都直接免短信通过。
 *
 * 所以：出码前先自检，不自洽就抛错，不要白白消耗一次性 token 与设备配额。
 */
export async function assertFingerprintCoherent(page, { log = () => {} } = {}) {
    const probe = await page.evaluate(() => ({
        ua: navigator.userAgent || '',
        platform: navigator.platform || '',
        cores: navigator.hardwareConcurrency || 0,
    })).catch(() => null);
    if (!probe) { log('⚠ 指纹自检读不到，跳过'); return { ok: true, skipped: true }; }

    const isMacUa = /Macintosh|Mac OS X/i.test(probe.ua) || /Mac/i.test(probe.platform);
    const problems = [];
    // Apple Silicon 最多 8~16 核（M3 Ultra 才 32，但那不是 UA 里会出现的消费机型组合）
    if (isMacUa && probe.cores > 16) {
        problems.push('macOS UA 但 hardwareConcurrency=' + probe.cores + '（Apple Silicon 不可能）');
    }
    // Windows 消费机型上限放宽到 32（HEDT/工作站存在）
    if (!isMacUa && probe.cores > 32) {
        problems.push('hardwareConcurrency=' + probe.cores + ' 超出常见消费机型');
    }
    if (problems.length) {
        const msg = '指纹不自洽：' + problems.join('；') + '（ua=' + probe.ua.slice(0, 60) + '）';
        log('✗ ' + msg);
        const err = new Error(msg);
        err.code = 'FINGERPRINT_INCOHERENT';
        throw err;
    }
    log('指纹自检通过：cores=' + probe.cores + ' platform=' + probe.platform);
    return { ok: true, cores: probe.cores, platform: probe.platform };
}

