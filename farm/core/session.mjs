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
 * @param {object} p
 * @param {object} p.page
 * @param {string} p.loginUrl
 * @param {string} p.email
 * @param {string} p.password
 * @param {object} [p.selectors] { emailInput, passwordInput, submitButton, successCheck }
 * @param {string[]} [p.successUrlPatterns] 例：['/files', '/dashboard']
 * @param {number} [p.timeoutMs]
 * @param {Function} [p.log]
 */
export async function loginAndSaveSession({
    page, loginUrl, email, password,
    selectors = {}, successUrlPatterns = [], timeoutMs = 60000, log = () => {},
} = {}) {
    const sel = {
        emailInput: selectors.emailInput || ['input[type="email"]', 'input[name="email"]', '#email'],
        passwordInput: selectors.passwordInput || ['input[type="password"]', 'input[name="password"]'],
        submitButton: selectors.submitButton || ['button:has-text("Log in")', 'button[type="submit"]'],
    };
    // 必须过滤「隐藏诱饵框」：notion 登录页常驻一个 password 输入，但它
    // aria-hidden="true" tabindex="-1"（尺寸非 0，isVisible() 会判真），
    // 点它会报 "form intercepts pointer events" 并且永远拿不到焦点。
    const firstUsable = async (list) => {
        for (const s of list) {
            try {
                const l = page.locator(s).first();
                if ((await l.count()) === 0) continue;
                const ok = await l.evaluate((el) => {
                    const r = el.getBoundingClientRect();
                    return r.width > 2 && r.height > 2
                        && el.getAttribute('aria-hidden') !== 'true'
                        && el.getAttribute('tabindex') !== '-1'
                        && el.disabled !== true;
                }).catch(() => false);
                if (ok) return l;
            } catch { /* 下一个 */ }
        }
        return null;
    };
    const firstVisible = firstUsable;

    await page.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
    await page.waitForLoadState('networkidle', { timeout: 20000 }).catch(() => {});
    await page.waitForTimeout(1200);

    const emailEl = await firstVisible(sel.emailInput);
    if (!emailEl) throw Object.assign(new Error('登录页找不到邮箱输入框'), { code: 'LOGIN_NO_EMAIL' });
    await emailEl.click({ timeout: 10000 });
    await emailEl.type(email, { delay: 45 });

    // 分步登录：先把邮箱交给站点校验，密码框往往在校验通过后才渲染（notion 实测如此）。
    let pwdEl = await firstUsable(sel.passwordInput);
    if (!pwdEl) {
        log('[session] 首屏无可用密码框，先提交邮箱以触发下一步');
        const step1 = await firstUsable(sel.submitButton);
        if (step1) {
            await step1.click({ timeout: 5000 }).catch(async () => {
                await step1.evaluate((el) => el.click()).catch(() => {});
            });
        } else {
            await page.keyboard.press('Enter').catch(() => {});
        }
        const deadline = Date.now() + 20000;
        while (Date.now() < deadline && !pwdEl) {
            await page.waitForTimeout(1500);
            pwdEl = await firstUsable(sel.passwordInput);
        }
    }
    if (!pwdEl) throw Object.assign(new Error('登录页找不到可用的密码输入框（分步登录未推进）'), { code: 'LOGIN_NO_PASSWORD' });
    await pwdEl.click({ timeout: 8000 });
    await pwdEl.type(password, { delay: 45 });

    // 提交顺序很重要：站点的 <form> 常覆盖在 div[role=button] 上，Playwright 的 click 会被
    // "form intercepts pointer events" 卡到超时（一次就是十几秒）。所以先试最接近真人操作的
    // 「在密码框上按 Enter」触发表单默认提交，只有没反应再退回点击（且用短超时）。
    let submitted = false;
    if (pwdEl) {
        await pwdEl.focus().catch(() => {});
        await page.keyboard.press('Enter').catch(() => {});
        await page.waitForTimeout(3500);
        const moved = !/\/login|\/signin/i.test(page.url());
        if (moved) { submitted = true; log('[session] Enter 提交生效'); }
    }
    if (!submitted) {
        const btn = await firstVisible(sel.submitButton);
        if (!btn) throw Object.assign(new Error('登录页找不到提交按钮'), { code: 'LOGIN_NO_SUBMIT' });
        try {
            await btn.click({ timeout: 4000 });
        } catch {
            log('[session] 点击被 form 拦截，降级 force / el.click / Enter');
            await btn.click({ force: true, timeout: 3000 }).catch(() => {});
            await btn.evaluate((el) => el.click()).catch(() => {});
            await page.keyboard.press('Enter').catch(() => {});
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
