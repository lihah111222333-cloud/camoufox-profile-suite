/**
 * gmail-2fa.mjs —— Google 两步验证（TOTP）绑定、换码、恢复码获取
 *
 * 2026-12-09 在 vzf524371@gmail.com 上完整跑通并登录复验：
 *   绑 2FA → 退出 → 重新登录 → Google 要求验证码 → 用 secret 现算 → 通过 → Gmail 可进
 *
 * 五个实测坑（顺序/选择器都跟老代码不一样了）：
 *   1) 顺序反了：必须先「Add authenticator app」再加，最后才点 Turn on（先点 Turn on 会弹“先加 second step”）
 *   2) secret 从【二维码】解 otpauth:// 拿，不要从页面文字正则捞（会捞到页脚 PRIVACYTERMSHELPABOUT）
 *   3) 二维码弹窗里的 Next 是 span 文字不是 <button>，要用 getByRole/getByText
 *   4) 填码框只有 placeholder="Enter Code"，没有 type=tel / autocomplete，取 dialog 内第一个可见 input
 *   5) 「Add a phone number」Skip 弹窗延迟出现，要轮询不能固定等待
 */
import { createHmac } from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url + '/../../');
let PNG = null; let jsQR = null;
try { ({ PNG } = require('pngjs')); ({ default: jsQR } = require('jsqr')); } catch { /* 由调用方处理 */ }

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function base32Decode(input) {
    const c = String(input || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = 0, value = 0; const bytes = [];
    for (const ch of c) {
        value = (value << 5) | BASE32.indexOf(ch); bits += 5;
        if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
    }
    return Buffer.from(bytes);
}

/** Google Authenticator 兼容：SHA1 / 6 位 / 30 秒 */
export function generateTotp(secret, { digits = 6, period = 30, timestamp = Date.now() } = {}) {
    const key = base32Decode(secret);
    const counter = Math.floor(timestamp / 1000 / period);
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(counter));
    const h = createHmac('sha1', key).update(buf).digest();
    const off = h[h.length - 1] & 0x0f;
    const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
    return String(bin % 10 ** digits).padStart(digits, '0');
}

export function otpauthUri(secret, account, issuer = 'Google') {
    return 'otpauth://totp/' + encodeURIComponent(issuer + ':' + account) +
        '?secret=' + secret + '&issuer=' + issuer + '&algorithm=SHA1&digits=6&period=30';
}

/** 从弹出的二维码里解出 otpauth secret（比读页面文字可靠） */
export async function secretFromQr(page, { tries = 10, gapMs = 2000 } = {}) {
    for (let i = 0; i < tries; i += 1) {
        const b64 = await page.evaluate(() => {
            const cands = [...document.querySelectorAll('img,canvas')]
                .map((x) => x.src || (x.toDataURL && x.toDataURL())).filter(Boolean);
            const hit = cands.find((s) => String(s).startsWith('data:image/png'));
            return hit ? String(hit).split(',')[1] : null;
        }).catch(() => null);
        if (b64 && PNG && jsQR) {
            try {
                const png = PNG.sync.read(Buffer.from(b64, 'base64'));
                const q = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
                if (q && q.data) {
                    const m = /secret=([A-Z2-7]+)/i.exec(q.data);
                    if (m) return { secret: m[1].toUpperCase(), uri: q.data };
                }
            } catch { /* 图还没画完 */ }
        }
        await sleep(gapMs);
    }
    return null;
}

async function clickFirst(page, locators, label, log) {
    for (const get of locators) {
        try { const l = get(page); if (await l.count() && await l.first().isVisible().catch(() => false)) { await l.first().click({ timeout: 8000 }); log('点中 ' + label); return true; } } catch { /* 下一个 */ }
    }
    log('未找到 ' + label);
    return false;
}

/**
 * Google 的「Verify it's you」页：
 * - confirmidentifier：先点 Next 进入安全检查
 * - reCAPTCHA 复选框：自动点 I'm not a robot
 * - 九宫格图片题：不自动点，保留页面并等待用户在浏览器里完成
 *
 * 返回 true 表示页面已经离开验证页；false 表示等待人工超时。
 */
async function inspectGoogleVerify(page) {
    const path = String(await page.evaluate(() => location.pathname).catch(() => ''));
    const body = String(await page.evaluate(() => (document.body?.innerText || '')).catch(() => ''));
    let grid = false;
    let checkbox = false;
    let recaptchaFrame = false;
    for (const frame of page.frames()) {
        try {
            const u = String(frame.url() || '');
            const t = String(await frame.evaluate(() => (document.body?.innerText || '')).catch(() => ''));
            if (/recaptcha/i.test(u)) recaptchaFrame = true;
            if (/Select all (?:images|squares)|Select all that apply|Choose all|select all matching/i.test(t)) grid = true;
            if (await frame.locator('#rc-imageselect, #rc-imageselect-desc, #rc-imageselect-desc-wrapper').count().catch(() => 0)) grid = true;
            if (await frame.locator('#recaptcha-anchor, .recaptcha-checkbox').count().catch(() => 0)) checkbox = true;
        } catch { /* frame 可能正在切换 */ }
    }
    const challenge = /challenge\/recaptcha|confirmidentifier|verify it.s you/i.test(path + ' ' + body) || recaptchaFrame;
    return { path, body, grid, checkbox, recaptchaFrame, challenge, confirmIdentifier: /confirmidentifier/i.test(path) };
}

async function clickRecaptchaCheckbox(page) {
    for (const frame of page.frames()) {
        try {
            if (!/recaptcha/i.test(String(frame.url() || ''))) continue;
            const cb = frame.locator('#recaptcha-anchor, .recaptcha-checkbox').first();
            if (await cb.count().catch(() => 0) && await cb.isVisible().catch(() => false)) {
                await cb.click({ timeout: 8000 });
                return true;
            }
        } catch { /* 尝试下一个 frame */ }
    }
    return false;
}

async function waitForHumanGrid(page, log, timeoutMs = 600000) {
    log('[captcha-human] 九宫格验证已出现：现在由你在浏览器里完成，完成后我继续（页面保持打开，不会关闭）');
    const started = Date.now();
    while (Date.now() - started < timeoutMs) {
        await page.waitForTimeout(3000);
        const st = await inspectGoogleVerify(page);
        if (!st.grid && !st.challenge) {
            log('[captcha-human] 九宫格已通过，继续后续流程');
            return true;
        }
        // 用户点完 Verify 后页面可能还停留在 challenge URL，但已经离开九宫格/确认页。
        if (!st.grid && !/challenge\/recaptcha|confirmidentifier/i.test(st.path)) {
            log('[captcha-human] 页面已离开验证屏，继续后续流程');
            return true;
        }
    }
    log('[captcha-human] 等待人工完成超时');
    return false;
}

/**
 * ipp/consent「Verify it's you → Get a verification code」：从手机池短信里取最近的 Google 验证码。
 * Google 把码发到它记着的掩码号码（通常是做 crossflow 的那张 SIM）；不按号码过滤，
 * 只按 contact=google / 文本里的 G-xxxxxx + 发送时间取最新一条。
 */
export async function readGoogleCodeFromPool({ sinceMs = 0, log = () => {} } = {}) {
    const base = (process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083').replace(/\/$/, '');
    try {
        const r = await fetch(base + '/api/v1/sms/messages?limit=100', { headers: { 'accept-encoding': 'identity' } });
        if (!r.ok) return null;
        const j = await r.json();
        const list = (j && (j.messages || j.items)) || [];
        let best = null;
        for (const m of list) {
            const txt = String(m.message_text || '');
            const from = String(m.contact_number || '').toLowerCase();
            if (!/google/.test(from) && !/google/i.test(txt) && !/G-\d{6}/.test(txt)) continue;
            const mm = txt.match(/G-\s?(\d{6})/) || txt.match(/\b(\d{6})\b/);
            if (!mm) continue;
            const ts = Date.parse(m.message_date || m.created_at || '') || 0;
            if (sinceMs && ts && ts < sinceMs - 60000) continue;
            if (!best || ts > best.ts) best = { code: mm[1], ts };
        }
        if (best) log('[ipp] 手机池里找到 Google 验证码');
        return best ? best.code : null;
    } catch (e) {
        log('[ipp] 读手机池短信异常: ' + String(e?.message || e).slice(0, 120));
        return null;
    }
}

export async function handleGoogleVerifyChallenge(page, { log = () => {}, timeoutMs = 600000, password = '', totpSecret = '' } = {}) {
    let ippCodeSince = 0;
    let ippSends = 0;
    for (let i = 0; i < 24; i += 1) {
        await page.waitForTimeout(1500);
        const st = await inspectGoogleVerify(page);
        if (/challenge\/pwd/i.test(st.path) && password) {
            const pw = page.locator('input[type="password"]').first();
            if (await pw.count().catch(() => 0)) {
                await pw.click({ timeout: 5000 }).catch(() => {});
                await pw.fill('').catch(() => {});
                await page.keyboard.type(String(password), { delay: 40 });
                log('[captcha] 密码页：已填入密码并点 Next');
                const nb = page.getByRole('button', { name: /^Next$/i }).first();
                if (await nb.count().catch(() => 0)) await nb.click({ timeout: 8000 }).catch(() => {});
                await page.waitForTimeout(5000);
                continue;
            }
        }
        if (totpSecret) {
            const ti = page.locator('input#totpPin, input[name="totpPin"], input[inputmode="numeric"]').first();
            if (await ti.count().catch(() => 0)) {
                const code = generateTotp(totpSecret);
                await ti.fill('').catch(() => {});
                await ti.fill(code).catch(() => {});
                await page.getByRole('button', { name: /^(Next|Verify)$/ }).first().click({ timeout: 8000 }).catch(() => {});
                log('[captcha] 已填 TOTP 验证码');
                await page.waitForTimeout(5000);
                continue;
            }
        }
        // ★ ipp/consent：Verify it's you → "Get a verification code"。
        //   Google 往掩码号码（之前 crossflow 的 SIM）发码：点 Send →（可能夹 reCAPTCHA/密码）
        //   → 出现验证码输入框 → 从手机池短信里读 Google 码填入。
        if (/challenge\/ipp\/consent/i.test(st.path) && /Get a verification code/i.test(st.body)) {
            const codeInput = page.locator('input[name="code"], #code, input[autocomplete="one-time-code"], input[type="tel"]').first();
            const hasCodeInput = (await codeInput.count().catch(() => 0)) && (await codeInput.isVisible().catch(() => false));
            if (hasCodeInput) {
                const code = await readGoogleCodeFromPool({ sinceMs: ippCodeSince, log });
                if (code) {
                    await codeInput.click({ timeout: 5000 }).catch(() => {});
                    await codeInput.fill('').catch(() => {});
                    await codeInput.fill(code).catch(() => {});
                    log('[captcha] ipp/consent：已填手机池里的 Google 验证码');
                    await page.getByRole('button', { name: /^(Next|Verify)$/i }).first().click({ timeout: 8000 }).catch(() => {});
                    await page.waitForTimeout(4000);
                    continue;
                }
                log('[captcha] ipp/consent：已有验证码输入框，等手机池里的 Google 验证码…');
                await page.waitForTimeout(3000);
                continue;
            }
            if (ippSends < 3) {
                const send = page.getByRole('button', { name: /^Send$/i }).first();
                if (await send.count().catch(() => 0) && await send.isVisible().catch(() => false)) {
                    await send.click({ timeout: 8000 }).catch(() => {});
                    if (!ippCodeSince) ippCodeSince = Date.now() - 60000;
                    ippSends += 1;
                    log('[captcha] ipp/consent：已点 Send（第 ' + ippSends + ' 次），等手机池里的 Google 验证码');
                    await page.waitForTimeout(4000);
                    continue;
                }
            }
        }
        if (!st.challenge) {
            if (i > 0) log('[captcha] 已通过验证页');
            return true;
        }
        if (st.confirmIdentifier && !st.recaptchaFrame && !st.checkbox && !st.grid) {
            const next = page.getByRole('button', { name: /^Next$/i }).first();
            if (await next.count().catch(() => 0)) {
                await next.click({ timeout: 8000 }).catch(() => {});
                log('[captcha] confirmidentifier 点 Next');
                await page.waitForTimeout(2500);
                continue;
            }
        }
        if (st.grid) {
            if (/^(1|true|yes)$/i.test(String(process.env.SKIP_ON_CAPTCHA_GRID || ''))) {
                log('[captcha-skip] 九宫格验证出现，按配置跳过本账号: ' + (st.path || ''));
                const eSkip = new Error('CAPTCHA_GRID_SKIP: ' + String(st.path || 'captcha-grid'));
                eSkip.code = 'CAPTCHA_GRID_SKIP';
                throw eSkip;
            }
            const okGrid = await waitForHumanGrid(page, log, timeoutMs);
            if (!okGrid) return false;
            continue;
        }
        if (st.checkbox) {
            const clicked = await clickRecaptchaCheckbox(page);
            if (clicked) {
                log('[captcha] 已点 I\'m not a robot，等待结果');
                await page.waitForTimeout(4000);
                continue;
            }
        }
        // 复选框已点但仍在 challenge：不重复点 Next，继续观察；出现九宫格就转人工。
        await page.waitForTimeout(2000);
    }
    log('[captcha] 复选框验证未自动通过，不暂停，继续后续流程');
    return false;
}

/**
 * 绑定 TOTP 2FA。调用前页面已登录该账号。
 * 返回 { ok, totpSecret, otpauthUri, stage }
 */
export async function bindTotp2fa(page, { email, log = () => {}, signal, password = '' } = {}) {
    signal?.throwIfAborted();
    await page.goto('https://myaccount.google.com/signinoptions/two-step-verification', { waitUntil: 'domcontentloaded', timeout: 60000 });
    await page.waitForTimeout(6000);
    await handleGoogleVerifyChallenge(page, { log, password });

    const body = await page.evaluate(() => (document.body?.innerText || '')).catch(() => '');
    if (/Your account is protected with 2-Step Verification/i.test(body)) {
        log('2FA 已经是开启状态，跳过绑定');
        return { ok: true, totpSecret: null, stage: 'already-on' };
    }

    // ① 先加 Authenticator（不是先 Turn on）
    await clickFirst(page, [
        (p) => p.getByText(/Add authenticator app/i),
        (p) => p.locator('li:has-text("Authenticator"), div:has-text("Authenticator"):has-text("Add authenticator app")'),
    ], 'Add authenticator app', log);
    await page.waitForTimeout(6000);

    await clickFirst(page, [
        (p) => p.getByRole('button', { name: /Set up authenticator/i }),
        (p) => p.getByText(/Set up authenticator/i),
    ], 'Set up authenticator', log);
    await page.waitForTimeout(6000);

    // ② 解二维码拿 secret
    const got = await secretFromQr(page);
    if (!got) return { ok: false, stage: 'no-secret' };
    const secret = got.secret;
    log('拿到 secret ' + secret);

    // ③ 点 Next 才会出现输入框（它是 span 不是 button）
    await clickFirst(page, [
        (p) => p.getByRole('button', { name: /^Next$/ }),
        (p) => p.getByText('Next', { exact: true }),
    ], 'Next', log);
    await page.waitForTimeout(3500);

    // ④ 现算码并填（旧码 30 秒就废）
    const code = generateTotp(secret);
    const input = page.locator('div[role=dialog] input:visible, input[placeholder*="Code" i]:visible, input[autocomplete="one-time-code"]:visible').first();
    if (!(await input.count())) return { ok: false, stage: 'no-code-input', totpSecret: secret };
    await input.fill(code);
    log('填入验证码 ' + code);

    await clickFirst(page, [
        (p) => p.getByRole('button', { name: /^Verify$/ }),
        (p) => p.getByText('Verify', { exact: true }),
    ], 'Verify', log);
    await page.waitForTimeout(9000);

    const after = await page.evaluate(() => (document.body?.innerText || '')).catch(() => '');
    if (!/Added just now|Added \d+ minute/i.test(after)) {
        log('验证码未通过或被拒');
        return { ok: false, stage: 'verify-failed', totpSecret: secret };
    }

    // ⑤ 回列表页点 Turn on，再 Skip 掉加手机号
    await page.goto('https://myaccount.google.com/signinoptions/two-step-verification', { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
    await page.waitForTimeout(5000);
    await handleGoogleVerifyChallenge(page, { log, password });
    await clickFirst(page, [
        (p) => p.getByRole('button', { name: /^Turn on$/ }),
        (p) => p.locator('button:has-text("Turn on")'),
    ], 'Turn on', log);

    // Skip 弹窗会延迟几秒，轮询等它
    for (let i = 0; i < 10; i += 1) {
        await page.waitForTimeout(2000);
        const dlg = await page.evaluate(() => (document.body?.innerText || '')).catch(() => '');
        if (!/Add a phone number for 2-Step Verification/i.test(dlg)) continue;
        await clickFirst(page, [(p) => p.getByRole('button', { name: /^Skip$/ }), (p) => p.locator('button:has-text("Skip")')], 'Skip', log);
        break;
    }
    await page.waitForTimeout(9000);

    const fin = await page.evaluate(() => (document.body?.innerText || '')).catch(() => '');
    const ok = /protected with 2-Step Verification/i.test(fin);
    log('2FA 绑定结果: ' + (ok ? '已开启' : '未确认'));
    return { ok, totpSecret: secret, otpauthUri: otpauthUri(secret, email), stage: ok ? 'on' : 'unknown' };
}

/** 取 10 个恢复码（备份码）。返回 string[] */
export async function fetchBackupCodes(page, { secret, log = () => {} } = {}) {
    // 两步验证是敏感页，打开时会再要求一次 TOTP —— 必须能重复喂码
    const answerChallenge = async () => {
        for (let i = 0; i < 3; i += 1) {
            const path = await page.evaluate(() => location.pathname).catch(() => '');
            if (!/challenge\/totp|signin\/challenge/.test(path)) return;
            const inp = page.locator('input[type="tel"]:visible, input[autocomplete="one-time-code"]:visible, input[name="totpPin"]:visible').first();
            if (!(await inp.count())) return;
            const code = generateTotp(secret);
            log('敏感页再次要求 TOTP，填入 ' + code);
            await inp.fill(code);
            await page.locator('button').filter({ hasText: /Next|Verify/ }).first().click().catch(() => {});
            await page.waitForTimeout(9000);
        }
    };

    await page.goto('https://myaccount.google.com/signinoptions/two-step-verification', { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
    await page.waitForTimeout(6000);
    await answerChallenge();
    // 直接拼 /backup-codes 会 404（新版 UI 路由变了），只能在列表页点 "Backup codes" 那一行
    await clickFirst(page, [
        (p) => p.getByRole('link', { name: /Backup codes/i }),
        (p) => p.getByRole('button', { name: /Backup codes/i }),
        (p) => p.locator('a:has-text("Backup codes"), div:has-text("Get backup codes")'),
    ], 'Backup codes 行', log);
    await page.waitForTimeout(7000);
    await answerChallenge();
    await page.waitForTimeout(4000);
    const text = await page.evaluate(() => (document.body?.innerText || '')).catch(() => '');
    // 恢复码是 8 位数字（老版本是 9 位带空格）
    const codes = [...new Set((text.match(/\b\d{8}\b/g) || []))];
    log('恢复码 ' + codes.length + ' 个');
    return codes;
}

/**
 * 用 TOTP 完成登录（账号已开 2FA）。返回落地的 pathname
 *
 * ★ 2026-12-09 血的教训（vzf524371）：
 *   同一个账号在 30 分钟内登录 7 次（每次都换新 profile = 新指纹），
 *   Google 从 reCAPTCHA 一路升级到「确认账号上绑定的手机号 •••• ••• •48」——
 *   而那个号是注册时的云手机号，我们收不到码，等于把号试废了。
 *
 *   所以调用方必须做到：
 *     1) 一个账号固定一个 profile（同一个 name / storageState），不要每次新指纹；
 *     2) 同一账号 24 小时内登录不超过 2~3 次；
 *     3) 撞到 reCAPTCHA 就停手冷却，不要硬点复选框过 —— 那等于自报"我是自动化"；
 *     4) 看到「confirm the phone number」就彻底停，这是账号保护升级，继续试只会更糟。
 */
const BLOCKING_SIGNS = [
    /confirm the phone number/i,
    /Confirm it’s you|Confirm it's you/i,
    /account has been disabled/i,
    /unusual activity/i,
];

/** 撞到这些就该彻底停手（返回 true） */
export async function isBlockedByRiskControl(page) {
    const txt = await page.evaluate(() => (document.body?.innerText || '')).catch(() => '');
    return BLOCKING_SIGNS.some((re) => re.test(txt));
}

export async function loginWithTotp(page, { email, password, secret, log = () => {} } = {}) {
    // 撞到风控升级就立刻抛，不要继续填
    if (await isBlockedByRiskControl(page)) {
        throw new Error('Google 风控已升级（要求确认手机号/账号受限），停止尝试并冷却');
    }
    await page.goto('https://accounts.google.com/signin', { waitUntil: 'domcontentloaded', timeout: 60000 });
    await page.waitForSelector('input[name="identifier"]', { timeout: 30000 });
    await page.locator('input[name="identifier"]').first().fill(email);
    await page.locator('button').filter({ hasText: /Next/ }).first().click();
    await page.waitForTimeout(6000);
    const pw = page.locator('input[type="password"]:visible').first();
    if (await pw.count()) { await pw.fill(password); await page.locator('button').filter({ hasText: /Next/ }).first().click(); await page.waitForTimeout(9000); }

    const totpInput = page.locator('input[type="tel"]:visible, input[autocomplete="one-time-code"]:visible, input[name="totpPin"]:visible').first();
    if (await totpInput.count()) {
        const code = generateTotp(secret);
        log('2FA 提示页，填入 ' + code);
        await totpInput.fill(code);
        await page.locator('button').filter({ hasText: /Next|Verify/ }).first().click().catch(() => {});
        await page.waitForTimeout(10000);
    }
    return await page.evaluate(() => location.pathname).catch(() => '');
}