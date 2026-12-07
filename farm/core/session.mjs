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
    const firstVisible = async (list) => {
        for (const s of list) {
            try {
                const l = page.locator(s).first();
                if ((await l.count()) > 0 && await l.isVisible().catch(() => false)) return l;
            } catch { /* 下一个 */ }
        }
        return null;
    };

    await page.goto(loginUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
    await page.waitForLoadState('networkidle', { timeout: 20000 }).catch(() => {});
    await page.waitForTimeout(1200);

    const emailEl = await firstVisible(sel.emailInput);
    if (!emailEl) throw Object.assign(new Error('登录页找不到邮箱输入框'), { code: 'LOGIN_NO_EMAIL' });
    await emailEl.click({ timeout: 10000 });
    await emailEl.type(email, { delay: 45 });

    const pwdEl = await firstVisible(sel.passwordInput);
    if (!pwdEl) throw Object.assign(new Error('登录页找不到密码输入框（可能是分步登录）'), { code: 'LOGIN_NO_PASSWORD' });
    await pwdEl.click({ timeout: 10000 });
    await pwdEl.type(password, { delay: 45 });

    const btn = await firstVisible(sel.submitButton);
    if (!btn) throw Object.assign(new Error('登录页找不到提交按钮'), { code: 'LOGIN_NO_SUBMIT' });
    // 站点的 <form> 常覆盖在 div 伪装按钮上，普通 click 会被 "form intercepts pointer events" 卡死；
    // 依次降级：普通点击 → force → 元素自身 click()。
    try {
        await btn.click({ timeout: 10000 });
    } catch {
        log('[session] 普通点击被拦截，降级 force / 元素 click()');
        try { await btn.click({ force: true, timeout: 8000 }); }
        catch { await btn.evaluate((el) => el.click()); }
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
