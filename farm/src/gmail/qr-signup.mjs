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