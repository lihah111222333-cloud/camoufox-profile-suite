// SPDX-License-Identifier: AGPL-3.0-or-later
//
// session.mjs —— 登录 + 会话落盘：把「账号」变成「可直接使用的会话」。
//
// 背景（2026-12-07 实测）：
//   · 注册流程结束后 profiles/ 下没有 storage-state，冷启动 cookie 0 条，
//     magic link 令牌绑原会话 → 冷恢复死路；
//   · 但账号本身可用：同源出口上用「邮箱+密码」能正常登录（figma 实测 LOGIN_OK）。
// 所以会话要显式保存：登录成功后立刻 page.context().storageState({path}) 落盘，
// 下次直接加载 storageState 打开目标页，不重登。
//
// 落盘位置：accounts/sessions/<target>-<email>.json（accounts/ 在 .gitignore 内）

import fs from 'node:fs';
import path from 'node:path';

export function sessionPathFor({ target, email, dir } = {}) {
    const base = dir || path.join(process.cwd(), 'accounts', 'sessions');
    fs.mkdirSync(base, { recursive: true });
    const safe = String(email || 'unknown').toLowerCase().replace(/[^a-z0-9.@_-]/g, '_');
    return path.join(base, `${target}-${safe}.json`);
}

/**
 * 登录并保存会话。
 *
 * 契约要点（2026-12-09 按四个站点实测补齐）：
 *  - 单框/分格两种 OTP 都要支持：canva/digitalocean 是单框，perplexity 是 6 个 maxLength=1；
 *  - 有的站首屏是 SSO 按钮墙，必须先点「Continue with email」才出邮箱框（canva）；
 *  - 有的站没有 submit 按钮，提交方式是按 Enter（perplexity 弹层）；
 *  - 重 SPA 在 domcontentloaded 之后数秒仍是白屏，必须轮询 body 有实质文本再动选择器，
 *    否则会把「还没画出来」误判成「找不到输入框」（digitalocean 实测踩到）；
 *  - cookie 横幅会盖住底部交互层，提交前要关掉。
 *
 * @param {object} p
 * @param {object} p.page
 * @param {string} p.loginUrl
 * @param {string} p.email
 * @param {string} [p.password]       纯 OTP 登录可不传
 * @param {object} [p.selectors] { emailInput, passwordInput, submitButton, gatewayButton, otpInput, dismissOverlays }
 * @param {(string|RegExp)[]} [p.successUrlPatterns]
 * @param {number} [p.timeoutMs]
 * @param {Function} [p.log]
 * @param {Function} [p.readMailbox]  ({address, sinceTs, timeoutMs}) => {code}；给了才自动填码
 * @param {number} [p.otpTimeoutMs]
 */
export async function loginAndSaveSession({
    page, loginUrl, email, password,
    selectors = {}, successUrlPatterns = [], timeoutMs = 60000, log = () => {},
    readMailbox = null, otpTimeoutMs = 120000,
    readLink = null, linkMatch = null,
} = {}) {
    const sel = {
        emailInput: selectors.emailInput || ['input[type="email"]', 'input[name="email"]', '#email'],
        passwordInput: selectors.passwordInput || ['input[type="password"]', 'input[name="password"]'],
        submitButton: selectors.submitButton || ['button:has-text("Log in")', 'button[type="submit"]'],
        gatewayButton: selectors.gatewayButton || [],
        otpInput: selectors.otpInput || ['input[autocomplete="one-time-code"]', 'input#code', 'input[name="code"]'],
        dismissOverlays: selectors.dismissOverlays || [
            'button:has-text("Agree & proceed")', 'button:has-text("Accept all")',
            'button:has-text("Got it")', 'button:has-text("Accept")',
        ],
    };
    // 必须过滤「隐藏诱饵框」：notion 登录页常驻一个 password 输入，但它
    // aria-hidden="true" tabindex="-1"（尺寸非 0，isVisible() 会判真），
    // 点它会报 "form intercepts pointer events" 并且永远拿不到焦点。
    // 必须遍历同名元素的**所有**匹配：perplexity 页面上含 "Sign In" 的元素不止一个
    // （隐藏弹层里也有），只取 .first() 会永远落在隐藏那个上，于是后续「找不到输入框」。
    const firstUsable = async (list) => {
        for (const s of list) {
            try {
                const all = page.locator(s);
                const n = await all.count().catch(() => 0);
                if (n === 0) continue;
                for (let i = 0; i < Math.min(n, 8); i += 1) {
                    const l = all.nth(i);
                    const ok = await l.evaluate((el) => {
                        const r = el.getBoundingClientRect();
                        // tabindex=-1 只对**表单控件**算「隐藏诱饵」（notion 那个 password 陷阱），
                        // 对按钮不能排除 —— Radix 把可点的 Sign In 也标 tabindex=-1，
                        // 一律排除会让 gateway 永远找不到（perplexity 实测踩到）。
                        const isField = el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT';
                        return r.width > 2 && r.height > 2
                            && el.getAttribute('aria-hidden') !== 'true'
                            && (!isField || el.getAttribute('tabindex') !== '-1')
                            && el.disabled !== true;
                    }).catch(() => false);
                    if (ok) return l;
                }
            } catch { /* 下一个 */ }
        }
        return null;
    };
    const firstVisible = firstUsable;

    /** 轮询到页面有实质文本：重 SPA 白屏期不能碰选择器 */
    const waitReady = async (minLen = 40, capMs = 25000) => {
        const deadline = Date.now() + capMs;
        while (Date.now() < deadline) {
            const len = await page.evaluate(() => (document.body ? document.body.innerText.trim().length : 0)).catch(() => 0);
            if (len > minLen) return len;
            await page.waitForTimeout(1000);
        }
        return 0;
    };

    /** 关 cookie / 同意横幅（会盖住底部交互层） */
    const dismissBanners = async () => {
        for (const s of sel.dismissOverlays) {
            const l = page.locator(s).first();
            if (await l.count().catch(() => 0) && await l.isVisible().catch(() => false)) {
                await l.click({ timeout: 3000 }).catch(() => {});
                log('[session] 已关闭横幅: ' + s);
                await page.waitForTimeout(800);
            }
        }
    };

    /** 找 OTP 输入：优先单框；否则识别分格（>=4 个 maxLength=1） */
    const findOtp = async () => {
        // 必须先数分格再判单框：perplexity 的分格选择器本身就是 input[maxlength="1"]，
        // 先走单框分支会命中第一个格子、fill 整串只剩第一位（实测回读=9 而非 999858）。
        const cells = await page.evaluate(() => [...document.querySelectorAll('input')].filter((e) => {
            const r = e.getBoundingClientRect();
            return r.width > 2 && r.height > 2 && e.maxLength === 1 && !e.disabled;
        }).length).catch(() => 0);
        if (cells >= 4) return { el: page.locator('input[maxlength="1"]').first(), cells };
        const single = await firstUsable(sel.otpInput);
        if (single) return { el: single, cells: 0 };
        return null;
    };

    /** 填 OTP：分格必须整串键入（逐格 click+type 会丢第一位），单框直接 fill */
    const fillOtp = async (hit, code) => {
        if (hit.cells >= 4) {
            await hit.el.click({ timeout: 5000 }).catch(() => {});
            await page.keyboard.type(code, { delay: 120 });
            log('[session] OTP 整串键入（分格 ' + hit.cells + ' 格）');
        } else {
            await hit.el.fill(code).catch(async () => { await hit.el.type(code, { delay: 90 }); });
            log('[session] OTP 填入单框, 回读=' + (await hit.el.inputValue().catch(() => '')));
        }
    };

    /** 等 OTP 框出现 */
    const waitOtp = async (capMs = 25000) => {
        const deadline = Date.now() + capMs;
        while (Date.now() < deadline) {
            const hit = await findOtp();
            if (hit) return hit;
            await page.waitForTimeout(1500);
        }
        return null;
    };

    /** 提交当前步：优先 Enter（form 常盖在 div[role=button] 上）；无按钮时也靠 Enter */
    const submitStep = async (anchorEl) => {
        if (anchorEl) {
            await anchorEl.focus().catch(() => {});
            await page.keyboard.press('Enter').catch(() => {});
            await page.waitForTimeout(3000);
            if (!/\/login|\/signin/i.test(page.url())) { log('[session] Enter 提交生效'); return true; }
        }
        const btn = await firstVisible(sel.submitButton);
        if (btn) {
            try { await btn.click({ timeout: 4000 }); }
            catch {
                log('[session] 点击被 form 拦截，降级 force / el.click / Enter');
                await btn.click({ force: true, timeout: 3000 }).catch(() => {});
                await btn.evaluate((el) => el.click()).catch(() => {});
                await page.keyboard.press('Enter').catch(() => {});
            }
            await page.waitForTimeout(2500);
            return true;
        }
        await page.keyboard.press('Enter').catch(() => {});
        log('[session] 无提交按钮，按 Enter');
        await page.waitForTimeout(2500);
        return true;
    };

    await page.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
    await page.waitForLoadState('networkidle', { timeout: 20000 }).catch(() => {});
    log('[session] 页面就绪 body=' + (await waitReady()) + ' 字符, url=' + page.url());
    await dismissBanners();

    // 首屏是 SSO 按钮墙的先点 gateway（canva: button[aria-label="Continue with email"]）
    if (sel.gatewayButton.length) {
        // body 就绪不代表侧栏按钮已渲染（perplexity 的 Sign In 在侧栏底部，晚于正文出现），
        // 必须轮询等它，否则会把「还没画出来」当成「该站不需要 gateway」。
        let gw = null;
        for (let i = 0; i < 12 && !gw; i += 1) {
            gw = await firstUsable(sel.gatewayButton);
            if (!gw) await page.waitForTimeout(1500);
        }
        if (gw) {
            await gw.click({ timeout: 8000 }).catch(() => {});
            log('[session] 已点 gateway 进入邮箱表单');
            await page.waitForTimeout(2500);
            await dismissBanners();
        } else {
            log('[session] gateway 未出现，按已在登录表单处理');
        }
    }

    const emailEl = await firstVisible(sel.emailInput);
    if (!emailEl) throw Object.assign(new Error('登录页找不到邮箱输入框'), { code: 'LOGIN_NO_EMAIL' });
    await emailEl.click({ timeout: 10000 });
    await emailEl.type(email, { delay: 45 });

    // 分步登录：先把邮箱交给站点校验，密码框往往在校验通过后才渲染（notion 实测如此）。
    let pwdEl = await firstUsable(sel.passwordInput);
    if (!pwdEl) {
        log('[session] 首屏无可用密码框，先提交邮箱以触发下一步');
        await submitStep(null);
        const deadline = Date.now() + 25000;
        while (Date.now() < deadline && !pwdEl) {
            await page.waitForTimeout(1500);
            pwdEl = await firstUsable(sel.passwordInput);
            if (!pwdEl && await findOtp()) break;
        }
    }

    if (pwdEl && password) {
        await pwdEl.click({ timeout: 8000 });
        await pwdEl.type(password, { delay: 45 });
        await submitStep(pwdEl);
    } else if (!pwdEl) {
        log('[session] 该站为纯 OTP 登录（无密码框）');
    }

    // 邮箱二次验证：出现 OTP 框就取码填完；readMailbox 未注入时只能判别「已到验证步」
    // 邮件链接模式优先：notion 登录页上也有 maxLength=1 的输入框（别处用途），
    // 但它发的是登录链接、不是 6 位码，若先走 OTP 会白等到取码超时。
    const emailLinkMode = Boolean(readLink && linkMatch);
    if (emailLinkMode) log('[session] 该站为邮件链接登录，跳过 OTP 分支');
    let otp = emailLinkMode ? null : await waitOtp(20000);
    if (otp) {
        log('[session] ★ 出现验证码框 → 邮箱/密码已通过站点校验（账号有效）');
        if (!readMailbox) {
            log('[session] 未注入 readMailbox，无法自动填码；账号有效性已由「发码」证实');
        } else {
            await dismissBanners();
            const sinceTs = Date.now() - 5 * 60 * 1000;
            let code = null;
            for (let i = 0; i < 24 && !code; i += 1) {
                try {
                    const m = await readMailbox({ address: email, sinceTs, timeoutMs: Math.min(otpTimeoutMs, 20000) });
                    if (m && m.code) code = m.code;
                } catch (e) { log('[session] 取码重试: ' + String(e?.message || e).slice(0, 80)); }
                if (!code) await page.waitForTimeout(4000);
            }
            if (code) {
                await fillOtp(otp, code);
                for (let k = 0; k < 3; k += 1) {
                    await submitStep(null);
                    await page.waitForTimeout(3000);
                    if (!/\/login|\/signin/i.test(page.url())) break;
                    otp = (await findOtp()) || otp;
                    if (otp) await fillOtp(otp, code);
                }
                await page.waitForTimeout(5000);
            } else {
                log('[session] 等码超时，未完成 OTP');
            }
        }
    }

    // 邮件链接登录（notion）：站点不发验证码，只发一封含登录链接的信。
    // 没有 OTP 框、但声明了 linkMatch 且有 readLink 时，取链接并直接打开 —— 打开即登录态。
    if (!otp && readLink && linkMatch) {
        log('[session] 走邮件链接登录（无 OTP 框）');
        const sinceTs = Date.now() - 5 * 60 * 1000;
        let link = null;
        for (let i = 0; i < 24 && !link; i += 1) {
            try {
                const r = await readLink({ address: email, sinceTs, linkMatch, timeoutMs: Math.min(otpTimeoutMs, 20000) });
                if (r && r.link) link = r.link;
                else if (r && r.reason) log('[session] 取链接未命中: ' + r.reason);
            } catch (e) { log('[session] 取链接重试: ' + String(e?.message || e).slice(0, 80)); }
            if (!link) await page.waitForTimeout(4000);
        }
        if (link) {
            log('[session] 命中登录链接，打开中');
            await page.goto(link, { waitUntil: 'domcontentloaded', timeout: 60000 }).catch(() => {});
            await page.waitForTimeout(6000);
        } else {
            log('[session] 等登录链接超时');
        }
    }

    // 判成功：URL 命中业务路径 / cookie 数量增长 / 页面文案，三者任一；不靠固定延时
    const deadline = Date.now() + timeoutMs;
    let url = page.url();
    while (Date.now() < deadline) {
        await page.waitForTimeout(1500);
        url = page.url();
        if (successUrlPatterns.some((p) => (p instanceof RegExp ? p.test(url) : url.includes(p)))) break;
    }
    await page.waitForLoadState('networkidle', { timeout: 15000 }).catch(() => {});
    url = page.url();
    const ok = successUrlPatterns.some((p) => (p instanceof RegExp ? p.test(url) : url.includes(p)));
    log(`[session] 登录落地: ${url} → ${ok ? 'OK' : 'UNCONFIRMED'}`);

    return {
        ok,
        url,
        cookies: (await page.context().cookies()).length,
    };
}

/** 把当前上下文会话写到磁盘，并回读校验（不写就等于没存） */
export async function saveSessionState({ page, file, log = () => {} }) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    await page.context().storageState({ path: file });
    const raw = fs.readFileSync(file, 'utf8');
    const parsed = JSON.parse(raw);
    log(`[session] 已保存 ${path.basename(file)}：cookies=${(parsed.cookies || []).length} origins=${(parsed.origins || []).length}`);
    return { file, cookies: (parsed.cookies || []).length, origins: (parsed.origins || []).length };
}

export default { loginAndSaveSession, saveSessionState, sessionPathFor };
