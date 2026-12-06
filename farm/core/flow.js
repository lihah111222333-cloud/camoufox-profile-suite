/**
 * farm/core/flow.js
 * 声明式注册流程执行器：把 registry 里的 steps 数组解释成真实页面操作。
 *
 * 步骤类型：
 *   goto      {url}
 *   fill      {to, value}          value 支持 $email/$password/$phone/$code/...
 *   check     {to, optional}
 *   click     {to, optional}
 *   captcha   {optional}           策略由 deps.captchaPolicy 决定
 *   waitAny   {to:[key...], timeout}
 *   sms       {to, codeTo}         取号 → 填号 → 等码 → 填码
 *   emailOtp  {to, codeTo}         从邮箱读码 → 填码
 *   delegate  {handler}            交给 skus/ 里的专用实现
 */

import { SELECTORS } from './registry.js';

export const FAILURE = Object.freeze({
    UNKNOWN: 'UNKNOWN',
    UNKNOWN_TARGET: 'UNKNOWN_TARGET',
    SELECTOR_MISS: 'SELECTOR_MISS',
    NAV_FAILED: 'NAV_FAILED',
    CAPTCHA_BLOCKED: 'CAPTCHA_BLOCKED',
    EMAIL_CODE_REQUIRED: 'EMAIL_CODE_REQUIRED',
    SMS_UNAVAILABLE: 'SMS_UNAVAILABLE',
    SMS_TIMEOUT: 'SMS_TIMEOUT',
    RATE_LIMITED: 'RATE_LIMITED',
    DEVICE_TRUST: 'DEVICE_TRUST',
    MANUAL_REVIEW: 'MANUAL_REVIEW',
    ASSERT_FAILED: 'ASSERT_FAILED'
});

export class FarmError extends Error {
    constructor(code, message, meta = {}) {
        super(message);
        this.name = 'FarmError';
        this.code = code;
        this.meta = meta;
    }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** 从错误信息推断失败大类 */
export function classifyError(err) {
    if (err instanceof FarmError) return err.code;
    const m = String(err?.message || '').toLowerCase();
    if (/timeout|timed out/.test(m)) return FAILURE.SELECTOR_MISS;
    if (/net::err|econnrefused|enotfound|socket hang up/.test(m)) return FAILURE.NAV_FAILED;
    if (/captcha|challenge/.test(m)) return FAILURE.CAPTCHA_BLOCKED;
    if (/429|too many requests|rate limit/.test(m)) return FAILURE.RATE_LIMITED;
    if (/already (exists|registered)|taken/.test(m)) return FAILURE.ASSERT_FAILED;
    if (/403|forbidden|blocked/.test(m)) return FAILURE.DEVICE_TRUST;
    return FAILURE.UNKNOWN;
}

export class FlowRunner {
    /**
     * @param {object} o
     * @param {object} o.page      Playwright/Camoufox 页面
     * @param {object} o.target    registry 里的 target
     * @param {object} o.env       环境切片（country/timezone/locale）
     * @param {object} o.identity  身份物料
     * @param {object} [o.deps]    {sms, mailbox, captcha, captchaPolicy, log}
     */
    constructor({ page, target, env, identity, deps = {} }) {
        this.page = page;
        this.target = target;
        this.env = env;
        this.identity = identity;
        this.deps = deps;
        this.log = deps.log || (() => {});
        this.currentStep = null;
        this.vars = {
            email: identity.email,
            password: identity.password,
            username: identity.localpart,
            firstName: identity.firstName,
            lastName: identity.lastName,
            fullName: identity.fullName,
            phone: '',
            code: '',
            signupUrl: target.signupUrl
        };
    }

    /** 解析步骤里的 to 键 -> 选择器候选数组 */
    resolve(key) {
        const custom = (this.target.selectors || {})[key];
        if (custom) return Array.isArray(custom) ? custom : [custom];
        if (SELECTORS[key]) return SELECTORS[key];
        throw new FarmError(FAILURE.SELECTOR_MISS, `未定义的选择器键: ${key}`, { key });
    }

    /** 逐个候选尝试，返回第一个可见元素 */
    async find(key, { timeout = 12000 } = {}) {
        const candidates = this.resolve(key);
        const slice = Math.max(1500, Math.floor(timeout / candidates.length));
        for (const sel of candidates) {
            try {
                const el = await this.page.waitForSelector(sel, { state: 'visible', timeout: slice });
                if (el) return { el, sel };
            } catch { /* 试下一个 */ }
        }
        return null;
    }

    /** 模板替换：$email / $password / $phone / $code */
    render(value) {
        if (typeof value !== 'string') return value;
        return value.replace(/\$(\w+)/g, (_, k) => (this.vars[k] ?? ''));
    }

    async step(step, index = null) {
        const kind = step.kind;
        const targetLabel = Array.isArray(step.to) ? step.to.join('|') : (step.to || step.codeTo || step.handler || '');
        this.currentStep = `${index !== null ? `#${index} ` : ''}${kind}${targetLabel ? `:${targetLabel}` : ''}`;
        this.log?.(`step:${this.currentStep}`, { to: step.to });
        if (step.ifPresent) {
            const cond = await this.find(step.ifPresent, { timeout: step.ifPresentTimeout || 3000 });
            if (!cond) return;
        }
        switch (kind) {
            case 'goto': {
                const url = this.render(step.url || this.target.signupUrl);
                // 手机蜂窝出口首包较慢，默认 120s（避免 30-60s 误报超时）
                const gotoTimeout = Number(step.timeout || this.deps.gotoTimeoutMs || 120_000);
                await this.page.goto(url, { waitUntil: 'domcontentloaded', timeout: gotoTimeout });
                return;
            }
            case 'fill': {
                const found = await this.find(step.to, { timeout: step.timeout });
                if (!found) {
                    if (step.optional) return;
                    throw new FarmError(FAILURE.SELECTOR_MISS, `找不到输入框: ${step.to}`);
                }
                const text = this.render(step.value);
                await this.typeInto(found.el, text, { sel: found.sel, key: step.to });
                return;
            }
            case 'check': {
                const found = await this.find(step.to, { timeout: step.timeout || 6000 });
                if (!found) {
                    if (step.optional) return;
                    throw new FarmError(FAILURE.SELECTOR_MISS, `找不到勾选框: ${step.to}`);
                }
                try { await found.el.check({ timeout: 4000 }); }
                catch {
                    try { await this.clickEl(found.el, { sel: found.sel, key: step.to }); } catch { /* 已是选中态 */ }
                }
                return;
            }
            case 'click': {
                const found = await this.find(step.to, { timeout: step.timeout });
                if (!found) {
                    if (step.optional) return;
                    throw new FarmError(FAILURE.SELECTOR_MISS, `找不到按钮: ${step.to}`);
                }
                await this.clickEl(found.el, { sel: found.sel, key: step.to });
                return;
            }
            case 'captcha':
                return this.handleCaptcha(step);
            case 'waitAny': {
                const keys = Array.isArray(step.to) ? step.to : [step.to];
                const deadline = Date.now() + (step.timeout || 45000);
                while (Date.now() < deadline) {
                    for (const k of keys) {
                        const hit = await this.find(k, { timeout: 1200 });
                        if (hit) return hit;
                    }
                    await sleep(800);
                }
                throw new FarmError(FAILURE.SELECTOR_MISS, `等待超时: ${keys.join('|')}`);
            }
            case 'sms':
                return this.handleSms(step);
            case 'emailOtp':
                return this.handleEmailOtp(step);
            case 'delegate': {
                const fn = this.deps.handlers?.[step.handler];
                if (!fn) throw new FarmError(FAILURE.UNKNOWN, `缺少 delegate handler: ${step.handler}`);
                return fn({ runner: this, page: this.page, target: this.target, identity: this.identity });
            }
            default:
                throw new FarmError(FAILURE.UNKNOWN, `未知步骤类型: ${kind}`);
        }
    }

    async run() {
        for (const [idx, step] of (this.target.flow || []).entries()) {
            await this.step(step, idx);
        }
    }

    // ───────────── 原子动作（带 React/SPA DOM 重渲染自动重定位） ─────────────

    async _reacquire(sel, key) {
        if (sel && typeof this.page?.waitForSelector === 'function') {
            try {
                const fresh = await this.page.waitForSelector(sel, { state: 'visible', timeout: 5000 });
                if (fresh) return fresh;
            } catch { /* 退回全候选查找 */ }
        }
        if (key) {
            const hit = await this.find(key, { timeout: 6000 });
            if (hit?.el) return hit.el;
        }
        return null;
    }

    async typeInto(el, text, { sel = null, key = null } = {}) {
        const human = this.deps.human;
        // 避免 humanType 在失效/被遮挡的 ElementHandle 上卡满 Playwright 30s*2 默认超时
        const typeTimeoutMs = Math.max(8000, Math.min(20_000, 4000 + String(text || '').length * 300));
        if (human?.humanType) {
            let timer = null;
            try {
                const humanPromise = Promise.resolve(human.humanType(this.page, el, text, { minDelay: 45, maxDelay: 140 }))
                    .catch(() => false);
                const ok = await Promise.race([
                    humanPromise,
                    new Promise((resolve) => { timer = setTimeout(() => resolve(false), typeTimeoutMs); })
                ]);
                if (ok !== false) return;
            } catch { /* 退回重定位原生输入 */ } finally {
                if (timer) clearTimeout(timer);
            }
        }

        // SPA 输入框常在 focus/clear 瞬间被 React 重建导致旧 ElementHandle 脱钩；优先用 locator 或重查句柄
        if (sel && typeof this.page?.locator === 'function') {
            try {
                const loc = this.page.locator(sel).first();
                await loc.fill(text, { timeout: 8000 });
                return;
            } catch { /* 退回重新获取句柄 */ }
        }

        const fresh = (await this._reacquire(sel, key)) || el;
        try { await fresh.fill(text); }
        catch { await fresh.type(text, { delay: 60 }); }
    }

    async clickEl(el, { sel = null, key = null } = {}) {
        const human = this.deps.human;
        if (human?.humanClick) {
            let timer = null;
            try {
                const clickPromise = Promise.resolve(human.humanClick(this.page, el)).catch(() => false);
                const ok = await Promise.race([
                    clickPromise,
                    new Promise((resolve) => { timer = setTimeout(() => resolve(false), 10_000); })
                ]);
                if (ok !== false) return;
            } catch { /* 退回重定位原生点击 */ } finally {
                if (timer) clearTimeout(timer);
            }
        }

        if (sel && typeof this.page?.locator === 'function') {
            try {
                await this.page.locator(sel).first().click({ timeout: 8000 });
                return;
            } catch { /* 退回句柄点击 */ }
        }

        const fresh = (await this._reacquire(sel, key)) || el;
        try { await fresh.click({ timeout: 8000 }); } catch { try { await fresh.evaluate((n) => n.click()); } catch { /* noop */ } }
    }

    /** 验证码：inject（外部解题）| wait（等扩展/人工解完）| skip */
    async handleCaptcha(step) {
        const policy = this.deps.captchaPolicy || 'wait';
        if (policy === 'skip') return;
        // 即使 target.captcha === 'none'，若页面真的弹出了 CF/Turnstile 挑战，依然按策略检测
        const initiallyPresent = await this.find('captchaFrames', { timeout: 1200 });
        if (!initiallyPresent && this.target.captcha === 'none') return;

        if (policy === 'inject' && this.deps.captcha?.solve) {
            await this.deps.captcha.solve({ page: this.page, kind: this.target.captcha });
            return;
        }

        // wait 策略：轮询挑战是否消失
        const timeout = step?.timeout || 120000;
        const deadline = Date.now() + timeout;
        while (Date.now() < deadline) {
            const present = await this.find('captchaFrames', { timeout: 1200 });
            if (!present) return;
            await sleep(2500);
        }
        if (step?.optional) return;
        throw new FarmError(FAILURE.CAPTCHA_BLOCKED, `验证码未清除（${this.target.captcha}）`);
    }

    /** 取号 → 填号 → 等码 → 填码（保证 release 被调用，避免号池泄漏） */
    async handleSms(step) {
        const phoneKey = step.to || 'phoneInput';
        const phoneEl = await this.find(phoneKey, { timeout: step.waitInputMs || (step.optional ? 8000 : 15000) });
        if (!phoneEl) {
            if (step.optional) return null;
            throw new FarmError(FAILURE.SELECTOR_MISS, `找不到手机号输入框: ${phoneKey}`);
        }

        const sms = this.deps.sms;
        if (!sms?.acquire) throw new FarmError(FAILURE.SMS_UNAVAILABLE, '未注入 sms 适配器');
        const lease = await sms.acquire({ target: this.target.id, country: this.env.country });
        if (!lease?.msisdn) throw new FarmError(FAILURE.SMS_UNAVAILABLE, '号码池未返回号码');

        let succeeded = false;
        try {
            this.vars.phone = lease.msisdn;
            await this.typeInto(phoneEl.el, this.vars.phone, { sel: phoneEl.sel, key: phoneKey });
            const sendKey = step.sendTrigger || 'submitButton';
            const submit = await this.find(sendKey, { timeout: 6000 });
            if (submit) await this.clickEl(submit.el, { sel: submit.sel, key: sendKey });

            const code = await sms.waitCode({ lease, timeoutMs: step.timeout || 180000 });
            if (!code) throw new FarmError(FAILURE.SMS_TIMEOUT, '未收到短信验证码');
            this.vars.code = code;

            const codeKey = step.codeTo || 'codeInput';
            const codeEl = await this.find(codeKey, { timeout: 20000 });
            if (!codeEl) throw new FarmError(FAILURE.SELECTOR_MISS, '找不到验证码输入框');
            await this.typeInto(codeEl.el, code, { sel: codeEl.sel, key: codeKey });

            if (step.submit !== false) {
                const confirmKey = typeof step.submit === 'string' ? step.submit : 'submitButton';
                const confirmBtn = await this.find(confirmKey, { timeout: 6000 });
                if (confirmBtn) await this.clickEl(confirmBtn.el, { sel: confirmBtn.sel, key: confirmKey });
            }
            succeeded = true;
            return lease;
        } finally {
            if (typeof sms.release === 'function') {
                await sms.release(lease, { ok: succeeded }).catch(() => {});
            }
        }
    }

    /** 从邮箱读验证码并填码（支持先检测输入框是否出现、填完后自动点击确认按钮） */
    async handleEmailOtp(step) {
        const codeKey = step.codeTo || 'emailCodeInput';
        // 如果设置了 triggerSelector（例如需要先点「发送验证码」按钮）
        if (step.sendTrigger) {
            const trigger = await this.find(step.sendTrigger, { timeout: step.triggerTimeout || 8000 });
            if (trigger) await this.clickEl(trigger.el, { sel: trigger.sel, key: step.sendTrigger });
        }

        // 先等验证码输入框真正出现，避免不需要邮箱验证码或页面还没跳过来时白等邮箱
        const codeWaitMs = step.waitInputMs || (step.optional ? 10_000 : 25_000);
        const el = await this.find(codeKey, { timeout: codeWaitMs });
        if (!el) {
            if (step.optional) return null;
            throw new FarmError(FAILURE.SELECTOR_MISS, `找不到邮箱验证码输入框: ${codeKey}`);
        }

        const mailbox = this.deps.mailbox;
        if (!mailbox?.readCode) {
            throw new FarmError(FAILURE.EMAIL_CODE_REQUIRED, '未注入 mailbox 适配器');
        }
        const code = await mailbox.readCode({
            address: this.vars.email,
            timeoutMs: step.timeout || 120_000,
            codePattern: step.codePattern || null,
            page: this.page,
            context: typeof this.page?.context === 'function' ? this.page.context() : null,
            account: this.identity?.emailAccount || null
        });
        if (!code) {
            throw new FarmError(FAILURE.EMAIL_CODE_REQUIRED, `邮箱未收到验证码: ${this.vars.email}`);
        }
        this.vars.code = code;
        await this.typeInto(el.el, code, { sel: el.sel, key: codeKey });

        if (step.submit !== false) {
            const submitKey = typeof step.submit === 'string' ? step.submit : 'submitButton';
            const submit = await this.find(submitKey, { timeout: 6000 });
            if (submit) await this.clickEl(submit.el, { sel: submit.sel, key: submitKey });
        }
        return code;
    }
}

export default { FlowRunner, FarmError, FAILURE, classifyError };
