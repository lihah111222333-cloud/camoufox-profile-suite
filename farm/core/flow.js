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
    ASSERT_FAILED: 'ASSERT_FAILED',
    // 2026-12-06 外部评审：把「页面报错」与「元素没出现」拆开，否则无法区分没加载 vs 被表单校验拒绝
    FORM_VALIDATION_ERROR: 'FORM_VALIDATION_ERROR',
    // 点完按钮页面没往前走（首屏元素在、但没有发生跳转）
    TRANSITION_TIMEOUT: 'TRANSITION_TIMEOUT',
    // 必选点击目标存在但处于 disabled / aria-disabled，短预算内没变可点
    ELEMENT_DISABLED: 'ELEMENT_DISABLED',
    // 四级递增点击（普通 → 元素键盘 → 表单 Enter → force+完整指针序列）全部无效果：
    // 说明点了但站点没任何反应，不是"没找到"也不是"不可点"，必须单独成类。
    CLICK_NO_EFFECT: 'CLICK_NO_EFFECT'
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
        this.vars = {
            email: identity.email,
            password: identity.password,
            firstName: identity.firstName,
            lastName: identity.lastName,
            fullName: identity.fullName,
            phone: '',
            code: '',
            // identity 里已经有 dob / country（identity.js:128-140），但之前没暴露成模板变量，
            // 导致生日页、国家选择这类步骤无法用 $birthYear 之类的占位符，只能硬编码。
            firstName: identity.firstName || '',
            // chatgpt 的 "How old are you?" 页要数字年龄；按 dob 算，与身份一致，下限 18
            age: identity.dob ? Math.max(18, new Date().getFullYear() - identity.dob.year - (new Date().getMonth() + 1 < identity.dob.month ? 1 : 0)) : 30,
            lastName: identity.lastName || '',
            birthYear: identity.dob?.year ?? '',
            birthMonth: identity.dob?.month ?? '',
            birthDay: identity.dob?.day ?? '',
            dobISO: identity.dobISO || '',
            country: identity.country || '',
            emailRequestedAt: 0,
            lastWaitAny: '',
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

    /**
     * 逐个候选尝试，返回第一个「可见且可操作」的元素。
     *
     * 必须叠加 aria-hidden / tabindex=-1 / disabled 过滤（2026-12-07 外部复核采纳）：
     * notion 登录页常驻一个 input[type=password]，aria-hidden="true" tabindex="-1"，
     * 尺寸非 0 所以 Playwright 的 state:'visible' 判真 —— 选中它就是点不动、填不进，
     * 而且报出来的错误是 'form intercepts pointer events'，完全指错方向。
     */
    async find(key, { timeout = 12000 } = {}) {
        const candidates = this.resolve(key);
        const slice = Math.max(1500, Math.floor(timeout / candidates.length));
        for (const sel of candidates) {
            try {
                const el = await this.page.waitForSelector(sel, { state: 'visible', timeout: slice });
                if (!el) continue;
                const usable = await el.evaluate((node) => {
                    if (node.getAttribute('aria-hidden') === 'true') return false;
                    if (node.getAttribute('tabindex') === '-1') return false;
                    if (node.disabled === true) return false;
                    const r = node.getBoundingClientRect();
                    return r.width > 2 && r.height > 2;
                }).catch(() => true);
                if (usable) return { el, sel };
            } catch { /* 试下一个 */ }
        }
        // 全部候选都没命中时留一份页面快照：SELECTOR_MISS 最常见的误判是「页面根本没渲染出东西」
        // （客户端渲染没跑完 / 被降级成空壳 / 地区变体），只报「找不到元素」会把人引去改选择器。
        this.log(`[find] ${key} 未命中（候选 ${candidates.length} 个）${await this.debugSnapshot()}`);
        return null;
    }

    /** 模板替换：$email / $password / $phone / $code */
    render(value) {
        if (typeof value !== 'string') return value;
        return value.replace(/\$(\w+)/g, (_, k) => (this.vars[k] ?? ''));
    }

    async step(step) {
        const kind = step.kind;
        // 步骤追踪：失败时账本里要有「挂在哪一步」，否则只有 failureCode 没有落点。
        // 2026-12-07 外部复核指出账本 step 字段一直是 null。
        this.currentStep = `#${this.stepIndex ?? 0} ${kind}${step.to ? ':' + step.to : ''}`;
        this.stepIndex = (this.stepIndex ?? 0) + 1;
        this.log?.(`step:${kind}`, { to: step.to });
        // 步间停顿：站点的人机评分会看「从打开到提交用了多久」。
        // 2026-12-07 实测：digitalocean 的 Friendly Captcha 在真人节奏下返回 {"action":"pass"}，
        // 而脚本全速跑时同一站点直接进 /security/registrations 挑战页。
        // 所以停顿不是"慢一点好看"，是评分输入之一，必须可声明。
        const settle = Number(step.settleMs || 0);
        try {
            return await this.dispatchStep(step, kind);
        } finally {
            if (settle > 0) await this.page.waitForTimeout(settle);
        }
    }

    async dispatchStep(step, kind) {
        switch (kind) {
            case 'goto': {
                const url = this.render(step.url || this.target.signupUrl);
                // 默认 120s 而不是 60s：蜂窝出口首包慢，账本里确实踩过 frame.goto 60s 超时
                // （2026-12-07 外部复核指出，对方实现用的是 120s + deps.gotoTimeoutMs 可调）。
                const gotoMs = Number(step.timeout || this.deps.gotoTimeoutMs || 120000);
                await this.page.goto(url, { waitUntil: 'domcontentloaded', timeout: gotoMs });
                // 单页应用在 domcontentloaded 之后才挂载框架；此时把值写进 DOM 不会同步到受控组件，
                // 表现为「值写对了但按钮一直 disabled」。这里等一次网络空闲作为挂载信号，超时不阻断。
                await this.page.waitForLoadState('networkidle', { timeout: step.networkIdleTimeout || 15000 }).catch(() => {});
                // 等 DOM 真正稳定：有些 SPA 在 networkidle 之后还会再跳一次（perplexity 实测），
                // 此时读 DOM 会拿到 total=0 或 Execution context destroyed。轮询 body 文本长度，
                // 连续 stableN 次不变才算稳。默认 12s 上限，step.stableWaitMs 可调，传 0 关闭。
                const stableWait = step.stableWaitMs === undefined ? 12000 : Number(step.stableWaitMs);
                if (stableWait > 0) {
                    let last = -1, stable = 0;
                    const t0 = Date.now();
                    while (Date.now() - t0 < stableWait) {
                        await this.page.waitForTimeout(800);
                        const len = await this.page.evaluate(() => (document.body?.innerText || '').length).catch(() => -1);
                        if (len > 0 && len === last) { stable += 1; if (stable >= 3) break; }
                        else stable = 0;
                        last = len;
                    }
                }
                return;
            }
            case 'fill': {
                const found = await this.find(step.to, { timeout: step.timeout });
                if (!found) {
                    if (step.optional) return;
                    throw new FarmError(FAILURE.SELECTOR_MISS, `找不到输入框: ${step.to}`);
                }
                const text = this.render(step.value);
                await this.typeInto(found.el, text);
                // 回读校验：humanize 逐字输入偶发丢字，丢掉一个字符会让「继续」按钮永远 disabled，
                // 而报错停在下一步的 ELEMENT_DISABLED（受害步骤不是元凶）。回读不符就整段重写。
                const actual = await found.el.inputValue().catch(() => null);
                const mismatch = actual !== null && actual !== text;
                // humanize 键盘输入只保证「DOM 值对」；受控组件里框架 state 可能没跟上，
                // 于是值看着对、按钮却一直 disabled。再同步一次（幂等）。
                // 只在真的丢字时才重写重同步；无条件重写会多派发一轮事件，干扰站点自己的校验时序
                const synced = mismatch ? await this.setInputValue(found.el, text) : actual;
                if (mismatch) this.log(`[fill] ${step.to} 回读不符（期望 "${text}" 实际 "${actual}"），已重写并重同步`);
                else if (synced !== null && synced !== text) this.log(`[fill] ${step.to} 重同步后回读异常: "${synced}"`);
                if (process.env.FARM_DEBUG_FILL) {
                    const info = await this.page.evaluate(() => {
                        const inputs = [...document.querySelectorAll('input')].map((el, i) => ({
                            i, type: el.type, value: el.value,
                            visible: !!(el.offsetWidth || el.offsetHeight),
                            name: el.name, id: el.id,
                        })).filter((x) => x.type === 'email');
                        const allBtns = [...document.querySelectorAll('button,a,[role="button"]')]
                            .map((b) => (b.innerText || '').trim().replace(/s+/g, ' ').slice(0, 32))
                            .filter(Boolean);
                        return {
                            url: location.href,
                            readyState: document.readyState,
                            buttonCount: document.querySelectorAll('button').length,
                            inputs,
                            allBtns: allBtns.slice(0, 10),
                            frames: window.frames.length,
                            bodyHead: (document.body.innerText || '').replace(/s+/g, ' ').slice(0, 220),
                        };
                    }).catch((e) => ({ err: String(e?.message || e).slice(0, 120) }));
                    this.log('[debugFill] ' + JSON.stringify(info));
                }
                // press: 填完后按一个键（perplexity 这类「无 submit 按钮、回车提交」的站）
                // requestsEmail 配合 press 时，发码动作就在这一下，所以打点必须在按键之前
                if (step.press) {
                    if (step.requestsEmail) await this.markEmailRequested();
                    await found.el.press(step.press, { timeout: step.timeout ?? 8000 }).catch((e) => {
                        throw new FarmError(FAILURE.UNKNOWN, `press ${step.press} 失败: ${String(e?.message || e).slice(0, 80)}`);
                    });
                    this.log(`[fill] ${step.to} 已按 ${step.press}`);
                }
                return;
            }
            case 'select': {
                // 原生 <select> 与自定义下拉是两类东西：这里只处理原生，
                // 自定义下调用 clickIfPresent + click 组合去点选项，不复用本原语。
                const found = await this.find(step.to, { timeout: step.timeout || 8000 });
                if (!found) {
                    if (step.optional) return;
                    throw new FarmError(FAILURE.SELECTOR_MISS, `找不到下拉: ${step.to}`);
                }
                const value = String(this.render(step.value ?? ''));
                try {
                    await found.el.selectOption(value);
                } catch (e) {
                    // 原生 select 里没有该 value 时，退回按可见文本选
                    await found.el.selectOption({ label: value }).catch(() => {
                        throw new FarmError(FAILURE.SELECTOR_MISS, `下拉无可选项 "${value}": ${step.to}`, { cause: String(e?.message || e).slice(0, 120) });
                    });
                }
                this.log(`[select] ${step.to} = ${value}`);
                return;
            }
            case 'pickOption': {
                // 自定义下拉（button 触发的 listbox）不能用 selectOption —— 那是原生 <select> 专用。
                // 微软 outlook 的「Add some details」页三个字段全是这种：
                //   #BirthMonthDropdown / #BirthDayDropdown / #countryDropdownId 都是 <button>，
                // 点开后由 [role="option"] 承载选项。整组操作必须显式拆开，否则中间少一次等待就点空。
                const trigger = await this.find(step.open, { timeout: step.timeout || 8000 });
                if (!trigger) {
                    if (step.optional) return;
                    throw new FarmError(FAILURE.SELECTOR_MISS, `找不到下拉触发器: ${step.open}`);
                }
                await this.clickEl(trigger.el).catch(() => {});
                await this.page.waitForTimeout(Number(step.openWaitMs || 500));
                const optSel = step.optionSel || '[role="option"]';
                const opts = await this.page.$$(optSel);
                if (!opts.length) {
                    if (step.optional) return;
                    throw new FarmError(FAILURE.SELECTOR_MISS, `下拉点开后没有选项: ${optSel}`);
                }
                const idx = Number(this.render(String(step.index ?? '0')));
                const target = opts[idx] || null;
                if (!target) throw new FarmError(FAILURE.SELECTOR_MISS, `下拉选项索引越界: ${idx}/${opts.length}`);
                await target.click({ timeout: 5000 }).catch(() => {});
                this.log(`[pickOption] ${step.open} -> 第 ${idx} 项（共 ${opts.length}）`);
                return;
            }
            case 'check': {
                const found = await this.find(step.to, { timeout: step.timeout || 6000 });
                if (!found) {
                    if (step.optional) return;
                    throw new FarmError(FAILURE.SELECTOR_MISS, `找不到勾选框: ${step.to}`);
                }
                try { await found.el.check({ timeout: 4000 }); }
                catch { try { await found.el.click(); } catch { /* 已是选中态 */ } }
                return;
            }
            case 'click': {
                // effectGate：点了必须有反应才算成功。适用于「按钮画成 div / 被 form 覆盖 /
                // 依赖 onPointerDown」的现代站点（notion/canva 实测都会静默点空）。
                // target 级开关用于「整站按钮都是 div 伪装」的那些站（notion/canva），
                // 避免把共享模板 EMAIL_SIGNUP 一起改成慢路径。
                // plainClick：强制走原生 Playwright 点击，用于做单变量对照。
                // 背景：2026-12-07 digitalocean 手写脚本（原生 locator().click()）第一次就 pass，
                // 而 farm 走 effectGate 连试三条隧道全挂 —— 需要把「点击实现」这一个变量隔离出来。
                const useEffectGate = !this.deps.plainClick
                    && (step.effectGate || (this.target.effectGateClick && /submit|continue/i.test(String(step.to))));
                if (useEffectGate) {
                    // 打点必须在点击之前：邮件可能秒到，打点晚了会因 receivedAt < sinceTs 被过滤掉。
                    // 2026-12-07 实测踩过：digitalocean 走 effectGate 路径时整段 requestsEmail 逻辑被跳过，
                    // 结果既没有发码时刻、也没做 submitBlocked 判定 —— 两个能力在快路径上凭空消失。
                    if (step.requestsEmail) {
                        this.vars.emailRequestedAt = Date.now();
                        this.vars.emailSeenIds = [];
                        if (this.deps.mailbox?.snapshot) {
                            try {
                                this.vars.emailSeenIds = await this.deps.mailbox.snapshot({ address: this.vars.email });
                            } catch { /* 快照失败不阻断，只是少一层去重 */ }
                        }
                        this.log(`[requestsEmail] ${this.vars.email} at=${this.vars.emailRequestedAt} seen=${this.vars.emailSeenIds.length}`);
                    }
                    if (step.requestsEmail || step.requireSignupPost) {
                        this.vars.submitReceipts = [];
                        this.vars.lastEffectPosts = [];
                    }
                    const challengeUrlRe = /arkose|recaptcha|hcaptcha|turnstile|captcha|friendly/i;
                    const seenResponses = new WeakSet();
                    const sharedPosts = [];
                    const onLateRes = (res) => {
                        try {
                            if (res && (typeof res === 'object' || typeof res === 'function')) {
                                if (seenResponses.has(res)) return;
                                seenResponses.add(res);
                            }
                            const req = typeof res?.request === 'function' ? res.request() : null;
                            const method = typeof req?.method === 'function' ? req.method() : 'POST';
                            if (method === 'GET') return;
                            const rawUrl = typeof res?.url === 'function'
                                ? res.url()
                                : (typeof req?.url === 'function' ? req.url() : '');
                            sharedPosts.push({
                                status: res.status(),
                                method,
                                url: String(rawUrl).slice(0, 140)
                            });
                            this.vars.lastEffectPosts = sharedPosts;
                        } catch { /* 忽略 */ }
                    };
                    if (step.requireSignupPost && typeof this.page.on === 'function') this.page.on('response', onLateRes);
                    let gateRes;
                    try {
                        gateRes = await this.clickWithEffectGate(
                            step.to,
                            step,
                            step.requireSignupPost ? { seenResponses, effPosts: sharedPosts } : undefined,
                        );
                        // 业务回执判定：effectGate 已经看到 effect=network，但那只说明「发了请求」，
                        // 不说明「请求被受理」。这里用同一套排除挑战类 URL 的口径补判一次。
                        //
                        // 关键细节：clickWithEffectGate 与 onLateRes 通过 seenResponses WeakSet 全程共享去重，
                        // 彻底消除 finally 摘除 onRes 到 await 恢复之间的微任务响应盲窗；
                        // 且等待循环仅在收到 2xx/3xx 非挑战成功回执时提前退出，不被前置 429/403 打断。
                        if (step.requireSignupPost) {
                            const waitReceipt = Number(step.receiptWaitMs || 5000);
                            const t0 = Date.now();
                            while (Date.now() - t0 < waitReceipt) {
                                const cur = this.vars.lastEffectPosts || [];
                                if (cur.some((p) => p.status >= 200 && p.status < 400 && !challengeUrlRe.test(String(p.url)))) break;
                                await this.page.waitForTimeout(120);
                            }
                            const posts = this.vars.lastEffectPosts || [];
                            const ok = posts.some((p) => p.status >= 200 && p.status < 400
                                && !challengeUrlRe.test(String(p.url)));
                            this.vars.submitBlocked = !ok;
                            this.vars.submitReceiptSummary = posts.map((p) => `${p.status} ${p.url}`).join(' | ') || '无';
                            if (!ok) this.log(`[submitBlocked] 未见业务提交回执（${this.vars.submitReceiptSummary}），交给挑战处置`);
                        }
                    } finally {
                        if (step.requireSignupPost && typeof this.page.off === 'function') {
                            try { this.page.off('response', onLateRes); } catch { /* 已卸载 */ }
                        }
                    }
                    return gateRes;
                }
                // 必选点击：先等「可见且可点」（吸收前端校验防抖），再点。
                // 2026-12-06 外部评审：不要把长等可点塞进 clickIfPresent —— 那会掩盖必选步骤失败。
                //
                // 2026-12-07 外部复核指出：waitClickable 内部不看 step.optional，所以标了 optional 的
                // click 依然会在这一步直接抛错，走不到下面的 optional 分支。optional 的语义必须在这里
                // 一次性兜住，否则「可选点击」名不副实（outlook 的验证码确认按钮就踩了这个坑）。
                try {
                    await this.waitClickable(step.to, step.timeout || 2500);
                } catch (e) {
                    if (!step.optional) throw e;
                    this.log(`[click] optional 步骤不可点，跳过: ${step.to}（${e?.code || ''}）`);
                    return;
                }
                const found = await this.find(step.to, { timeout: step.timeout });
                if (!found) {
                    if (step.optional) {
                        this.log(`[click] optional 步骤找不到元素，跳过: ${step.to}`);
                        return;
                    }
                    throw new FarmError(FAILURE.SELECTOR_MISS, `找不到按钮: ${step.to}`);
                }
                // 该点击会触发站点发验证码邮件：必须在 click 之前打点。
                // 打点晚于点击时，边缘节点秒收的邮件会因 receivedAt < sinceTs 被过滤掉。
                // 同时取一次收件快照，emailOtp 只接受快照之后的新邮件，避免串上一单的旧码。
                // 提交回执监听：只等信箱而不看提交有没有被受理，会把
                // 「提交被 403/429 拒」和「受理了但站点没发信」混成同一个「收不到码」。
                // 回执取证：只听 response 会漏掉「已发出但失败/中止」的请求，
                // 也会漏掉 form 导航提交与前端脚本自身报错（后者会让提交流程静默中断）。
                const posts = [];
                const netlog = [];
                const trackReceipts = Boolean(step.requestsEmail || step.requireSignupPost);
                if (trackReceipts) {
                    this.vars.submitReceipts = [];
                    this.vars.lastEffectPosts = [];
                }
                const onResponse = (res) => {
                    try {
                        const req = res.request();
                        if (req.method() === 'GET') return;
                        const url = String(typeof res.url === 'function' ? res.url() : (typeof req.url === 'function' ? req.url() : ''));
                        const rec = { t: 'resp', method: req.method(), url: url.slice(0, 140), status: res.status() };
                        netlog.push(rec);
                        if (
                            (req.method() === 'POST' && /signup|register|account|verify|api|graphql/i.test(url))
                            || (step.requireSignupPost && !step.requestsEmail)
                        ) {
                            posts.push({ url: rec.url, status: rec.status });
                        }
                    } catch { /* 忽略单个响应解析失败 */ }
                };
                const onRequestFailed = (req) => {
                    try {
                        if (req.method() === 'GET') return;
                        netlog.push({
                            t: 'fail', method: req.method(), url: String(req.url()).slice(0, 140),
                            error: String(req.failure()?.errorText || '').slice(0, 60),
                        });
                    } catch { /* 忽略 */ }
                };
                const onPageError = (err) => {
                    netlog.push({ t: 'pageerror', msg: String(err?.message || err).slice(0, 140) });
                };
                const onNav = (frame) => {
                    if (frame === this.page.mainFrame()) netlog.push({ t: 'nav', url: String(frame.url()).slice(0, 140) });
                };
                const canAttachPageEvents = typeof this.page.on === 'function' && typeof this.page.off === 'function';
                if (trackReceipts && canAttachPageEvents) {
                    this.page.on('response', onResponse);
                    this.page.on('requestfailed', onRequestFailed);
                    this.page.on('pageerror', onPageError);
                    this.page.on('framenavigated', onNav);
                }
                if (step.requestsEmail) {
                    this.vars.emailRequestedAt = Date.now();
                    this.vars.emailSeenIds = [];
                    if (this.deps.mailbox?.snapshot) {
                        try {
                            this.vars.emailSeenIds = await this.deps.mailbox.snapshot({ address: this.vars.email });
                        } catch { /* 快照失败不阻断，退化为纯时间下界 */ }
                    }
                    this.log(`[requestsEmail] ${this.vars.email} at=${this.vars.emailRequestedAt} seen=${this.vars.emailSeenIds.length}`);
                }
                try {
                    await this.clickEl(found.el);
                    if (trackReceipts && typeof this.page.waitForTimeout === 'function') {
                        // 给提交与发信请求留出落地时间，再把回执写进日志/变量
                        await this.page.waitForTimeout(Number(step.receiptWaitMs || 4000));
                    }
                } finally {
                    if (trackReceipts && canAttachPageEvents) {
                        for (const [ev, fn] of [['response', onResponse], ['requestfailed', onRequestFailed], ['pageerror', onPageError], ['framenavigated', onNav]]) {
                            try { this.page.off(ev, fn); } catch { /* 已卸载 */ }
                        }
                    }
                }
                if (trackReceipts) {
                    this.vars.submitReceipts = posts;
                    this.vars.netlog = netlog;
                    const fails = netlog.filter((x) => x.t === 'fail').slice(0, 3);
                    const errs = netlog.filter((x) => x.t === 'pageerror').slice(0, 3);
                    const navs = netlog.filter((x) => x.t === 'nav').slice(0, 2);
                    this.log('[submitReceipt] posts=' + JSON.stringify(posts.slice(0, 6))
                        + ' fails=' + JSON.stringify(fails) + ' errs=' + JSON.stringify(errs) + ' navs=' + JSON.stringify(navs));
                }
                if (step.requireSignupPost) {
                    // 提交后必须看到一次「业务提交」的成功回执才算受理。
                    // 只有挑战类请求（如 figma 的 /api/arkose/on_for_user 200）说明注册请求根本没发出。
                    // 注意：这里只标记、不抛错 —— 拦截的真正处置在后面的 captcha 步骤（可能要走热接管）。
                    // 3xx 必须算受理：digitalocean 的提交回执就是
                    //   POST /api/v1/registrations/email → 302
                    // 只认 2xx 会把「表单被受理并重定向到下一步」判成「没有回执」
                    // （2026-12-07 实测：plain-click 下拿到了 302，却因为不在 200-299 被判失败）。
                    const ok = posts.some((p) => p.status >= 200 && p.status < 400 && !/arkose|recaptcha|hcaptcha|turnstile|captcha|friendly/i.test(p.url));
                    this.vars.submitBlocked = !ok;
                    this.vars.submitReceiptSummary = posts.map((p) => `${p.status} ${p.url}`).join(' | ') || '无';
                    if (!ok) this.log(`[submitBlocked] 未见业务提交回执（${this.vars.submitReceiptSummary}），交给挑战处置`);
                }
                return;
            }
            case 'captcha':
                return this.handleCaptcha(step);
            case 'pressHold':
                // 「Press and hold」型行为挑战（Microsoft 的 Human Security）。
                // 它不是题目，是要求按住按钮，平台靠按压期间的鼠标微轨迹判真人
                // （2026-12-11 实测：outlook 换高信誉出口后出现，之前是直接 blocked）。
                // 没有这个证据就不会出现在页面上，所以默认 optional：没出现就跳过。
                return this.handlePressHold(step);
            case 'waitVisible': {
                // 分步表单的「步间就绪」原语：三选一命中即推进，替代固定延时
                //   to        逐步字段的 key（可数组）——出现即可见即就绪
                //   url       目标步的 URL 片段（字符串包含或 RegExp）
                //   errorText 页面报错的 RegExp，命中即判断言失败
                //   timeout   总预算（默认 20000）
                return this.waitVisible(step);
            }
            case 'dismissOverlays': {
                // 环境清障：只清遮挡物，短超时、最多两下、永不阻断流程。
                // 2026-12-06 外部评审：必须与业务 click 分开，避免误点「Continue / Next」。
                return this.dismissOverlays(step);
            }
            case 'clickIfPresent': {
                // 可选的清理动作：Cookie 横幅/「用邮箱继续」这类中间遮挡。
                // 永远不抛错，返回 true/false，调用方按需忽略。
                return this.clickIfPresent(step);
            }
            case 'waitAny': {
                const keys = Array.isArray(step.to) ? step.to : [step.to];
                const deadline = Date.now() + (step.timeout || 45000);
                while (Date.now() < deadline) {
                    for (const k of keys) {
                        const hit = await this.find(k, { timeout: 1200 });
                        if (hit) {
                            // 记录命中的是哪一支，后续步骤可据此条件执行（如「只有弹了验证码框才去取码」）
                            this.vars.lastWaitAny = k;
                            return hit;
                        }
                    }
                    await sleep(800);
                }
                throw new FarmError(FAILURE.SELECTOR_MISS, `等待超时: ${keys.join('|')}`);
            }
            case 'sms':
                return this.handleSms(step);
            case 'emailOtp':
                return this.handleEmailOtp(step);
            case 'emailLink':
                return this.handleEmailLink(step);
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
        for (const step of this.target.flow || []) {
            await this.step(step);
        }
    }

    // ───────────── 原子动作 ─────────────

    /**
     * 带硬超时的 Promise 包装。
     * 为什么需要：ElementHandle 在 React/SPA 重建 DOM 后会脱钩，此时 el.type()/el.click()
     * 会卡满 Playwright 默认 30s，且内部还会重试一次 → 单步能吃掉 60s，
     * 表现为「整批超时」而日志里没有任何报错（2026-12-07 外部复核指出）。
     */
    withTimeout(promise, ms, label) {
        let timer = null;
        const guard = new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error(`硬超时 ${ms}ms: ${label || 'op'}`)), ms);
        });
        return Promise.race([promise, guard]).finally(() => { if (timer) clearTimeout(timer); });
    }

    async typeInto(el, text) {
        const human = this.deps.human;
        const hardMs = Number(this.deps.typeTimeoutMs || 20000);
        // FARM_PLAIN_TYPE=1 直接走原生键入，用于二分定位「拟人输入 vs 页面逻辑」的问题
        if (!process.env.FARM_PLAIN_TYPE && human?.humanType) {
            try {
                await this.withTimeout(human.humanType(this.page, el, text, { minDelay: 45, maxDelay: 140 }), hardMs, 'humanType');
                return;
            } catch { /* 退回原生 */ }
        }
        // ElementHandle 上没有 fill()（那是 Locator 的方法），只能 type 或自己写值
        try { await this.withTimeout(el.type(text, { delay: 60 }), hardMs, 'type'); }
        catch { await this.setInputValue(el, text); }
    }

    /**
     * 绕过受控组件拦截地写值并派发原生 input/change。
     * 为什么不用 el.fill()：ElementHandle 没有这个方法，调用即抛；包在 catch 里等于「以为执行了、其实没执行」。
     * 用原型上的 value setter 写，React 的 onChange 才能收到。
     */
    async setInputValue(el, text) {
        const out = await el.evaluate((node, v) => {
            const proto = node.tagName === 'TEXTAREA' ? HTMLTextAreaElement : HTMLInputElement;
            const desc = Object.getOwnPropertyDescriptor(proto.prototype, 'value');
            if (desc?.set) desc.set.call(node, v); else node.value = v;
            node.dispatchEvent(new Event('input', { bubbles: true }));
            node.dispatchEvent(new Event('change', { bubbles: true }));
            // 不要 blur：实测 figma 在输入框失焦时会提交邮箱并切换视图，
            // 把「Continue with email」按钮整块移走，下一步就只能报「元素不存在」。
            return node.value;
        }, text).catch((e) => {
            this.log(`[fill] 写值失败: ${e?.message || e}`);
            return null;
        });
        return out;
    }

    async clickEl(el) {
        const human = this.deps.human;
        const hardMs = Number(this.deps.clickTimeoutMs || 15000);
        if (human?.humanClick) {
            try { await this.withTimeout(human.humanClick(this.page, el), hardMs, 'humanClick'); return; }
            catch { /* 退回原生 */ }
        }
        try {
            await this.withTimeout(el.click({ timeout: 8000 }), hardMs, 'click');
        } catch {
            // 元素脱钩时 el.click 会失败；DOM 原生 click 还能派发一次，避免整步白等
            try { await el.evaluate((n) => n.click()); } catch { /* noop */ }
        }
    }

    /** 验证码：inject（外部解题）| wait（等扩展/人工解完）| skip */
    /**
     * 「Press and hold」行为挑战处置（Microsoft 的 Human Security）。
     *
     * 它不是视觉题：页面只有一句 "Press and hold the button."，平台采集按压期间的
     * 鼠标微轨迹/时序来判断是否真人。对策是真实输入事件 + 按压期间的细微抖动，
     * 而不是截图识图（2026-12-11 实测得出，之前误把它当行为风控直接放弃）。
     *
     * 页面没出现该文案就静默跳过（多数出口根本不给挑战）。
     */
    async handlePressHold(step) {
        const deadline = Date.now() + Number(step?.timeout || 15000);
        const seen = async () => this.page.evaluate(() => {
            const t = (document.body ? document.body.innerText : '').replace(/\s+/g, ' ');
            return { hit: /press and hold/i.test(t), text: t.slice(0, 200) };
        }).catch(() => ({ hit: false, text: '' }));
        let st = await seen();
        // 给页面一点时间自己切到挑战态（验证码/生日提交后是异步渲染）
        while (!st.hit && Date.now() < deadline) {
            await this.page.waitForTimeout(1500);
            st = await seen();
        }
        if (!st.hit) { this.log('[pressHold] 未出现 Press and hold，跳过'); return false; }

        // 定位按压目标：优先文案命中，其次取页面上尺寸最大的可点块
        const target = await this.page.evaluate(() => {
            const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 2 && r.height > 2; };
            const pick = [];
            for (const e of document.querySelectorAll('button,[role="button"],[class*="press" i],[class*="hold" i]')) {
                if (!vis(e)) continue;
                const r = e.getBoundingClientRect();
                pick.push({
                    txt: (e.innerText || '').trim().slice(0, 40),
                    cls: String(e.className || '').slice(0, 60),
                    w: Math.round(r.width), h: Math.round(r.height),
                    x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2),
                });
            }
            const byText = pick.find((p) => /press|hold/i.test(p.txt));
            if (byText) return byText;
            pick.sort((a, b) => b.w * b.h - a.w * a.h);
            return pick[0] || null;
        }).catch(() => null);
        if (!target) { this.log('[pressHold] 页面有文案但找不到按压目标，转人工'); return false; }
        this.log('[pressHold] 目标 ' + JSON.stringify(target));

        await this.page.mouse.move(target.x, target.y, { steps: 12 }).catch(() => {});
        await this.page.waitForTimeout(260);
        await this.page.mouse.down().catch(() => {});
        // 按住 4~5.5 秒，每 100~170ms 做 ±1.2px 抖动：HID 采样能看到「手在轻微移动」
        const holdMs = 4000 + Math.random() * 1500;
        const t0 = Date.now();
        while (Date.now() - t0 < holdMs) {
            const dx = (Math.random() - 0.5) * 2.4;
            const dy = (Math.random() - 0.5) * 2.4;
            await this.page.mouse.move(target.x + dx, target.y + dy, { steps: 3 }).catch(() => {});
            await this.page.waitForTimeout(100 + Math.random() * 70);
        }
        await this.page.mouse.up().catch(() => {});
        this.log('[pressHold] 已释放，等判定');
        await this.page.waitForTimeout(6000);

        const after = await this.page.evaluate(() => ({
            title: document.title,
            text: (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').slice(0, 260),
            stillPress: /press and hold/i.test(document.body ? document.body.innerText : ''),
        })).catch(() => ({}));
        this.log('[pressHold] 判定后 title=' + String(after.title || '?') + ' 仍在挑战=' + after.stillPress);
        return !after.stillPress;
    }

    async handleCaptcha(step) {
        const policy = this.deps.captchaPolicy || 'wait';
        if (policy === 'skip' || this.target.captcha === 'none') return;

        if (policy === 'inject' && this.deps.captcha?.solve) {
            await this.deps.captcha.solve({ page: this.page, kind: this.target.captcha });
            return;
        }

        // 「有挑战」有两个来源，任一成立都算：
        //   ① 看得见的挑战容器（recaptcha/turnstile/arkose 的 iframe）
        //   ② 提交后没拿到业务回执 —— 被挑战拦截的间接证据（figma 实测：只有 arkose 接口 200，无 signup 请求）
        const container = await this.find('captchaFrames', { timeout: 1500 }).catch(() => null);
        const blockedByReceipt = this.vars.submitBlocked === true;

        // 「iframe 存在」不等于「有挑战」。
        // 实测（2026-12-07 digitalocean）：Friendly Captcha 的 enforcement iframe 在 PoW 通过、
        // 页面已经跳到 /welcome 之后仍可能残留一小段时间；只按容器存在判定，会把
        // 「已经通过、正在跳转」误判成「被拦截」，直接推进热接管。
        // 判据改为：容器存在但内部没有渲染内容 → 不算挑战。
        // 先看「是不是其实已经成功了」。
        // 2026-12-07 实测：digitalocean 的提交后页面会落到 /welcome?onboarding_step=confirm_email_address
        // （明确写了 We sent an email to ...），但 submitBlocked 因为拿不到 POST 回执被判 true，
        // 于是直接进热接管，把已经成功的注册当成被拦截。
        // 顺序必须是「先认成功，再判拦截」—— 反过来会把成功判成失败，且要人工白等 200 秒。
        const looksDone = await this.pageHasSuccessMarker().catch(() => false);
        if (looksDone) {
            this.log('[captcha] 页面已出现成功标记，判定已通过（不看回执）');
            this.vars.submitBlocked = false;
            return { via: 'page-marker' };
        }

        const containerIsReal = container ? await this.captchaHasContent() : false;
        if (!containerIsReal && !blockedByReceipt) {
            if (container) this.log('[captcha] 容器存在但内部为空，视为无挑战');
            return;
        }

        // 三级决策（2026-12-07 接入视觉模型后）：
        //   ① 视觉可解且投票达标 → 自动解，然后用「挑战消失 + 业务回执」双重判据验收
        //   ② 视觉不可解 / 不可靠 / 没配模型 → 热交人工（页面与出口不关）
        //   ③ 都没有 → CAPTCHA_BLOCKED 明确失败
        // 关键：自动解失败一次就立刻降级到人工，不连环重试（重试只会把风控打分打更高）。
        // 「Press and hold」不是视觉型也不是 PoW，单独一条策略，且必须排在视觉前面
        // —— 视觉策略会去截图找图，对它纯属浪费（页面上没有题）。
        const held = await this.holdChallenge(step).catch((e) => {
            this.log('[hold] 执行异常: ' + String(e?.message || e).slice(0, 100));
            return false;
        });
        if (held) {
            this.vars.submitBlocked = false;
            return { via: 'hold' };
        }

        // Arkose「coordinatesmatch」是几何题，不是「看图说话」：它是六选一图比对，
        // 判定要靠「座位网格 + 行/列精确匹配」，视觉模型只负责读单字/单符号。
        // 所以这条线独立于 deps.vision 判定，先走；失败再按原链路降级（视觉/热接管）。
        if (/coordinates/i.test(String(this.target.captcha || '')) || step?.captchaMode === 'arkose-coordinates') {
            const done = await this.solveArkoseCoordinates(step).catch((e) => {
                this.log('[arkose] 求解异常: ' + String(e?.message || e).slice(0, 160));
                return false;
            });
            if (done) { this.vars.submitBlocked = false; return { via: 'arkose-coordinates' }; }
            this.log('[arkose] 未通过，按原链路降级');
        }

        if (this.deps.vision && step?.vision !== false) {
            const solved = await this.trySolveWithVision(step).catch((e) => {
                this.log('[vision] 自动解题异常: ' + String(e?.message || e).slice(0, 120));
                return false;
            });
            if (solved) return { via: 'vision' };
        }

        if (this.deps.handoff && step?.handoff !== false) {
            return this.handoffToHuman(step);
        }
        if (step?.optional) return;
        throw new FarmError(FAILURE.CAPTCHA_BLOCKED,
            `提交被挑战拦截（回执: ${this.vars.submitReceiptSummary || '无'}）`);
    }

    /**
     * 「Press and hold」型挑战：按住一个按钮若干秒，检测按压时长/抖动/释放时机。
     *
     * 2026-12-07 实测（outlook 第⑤段）：那个按钮不是 <button>，也不在可交互元素列表里，
     * 是 canvas 或 div 伪装的，常规选择器抓不到 —— 只能按坐标按。
     *
     * 边界说明：这是**行为型**挑战，不属于视觉（无图可识别）、也不属于 PoW（不吃算力），
     * 它看的是「你按得像不像人」。所以做法只能是「用真实输入事件按住足够久 + 带自然抖动」，
     * 不是伪造判定结果。判定权始终在服务端，过不过要按页面事实验收。
     *
     * @returns {Promise<boolean>} 是否执行了按压（不代表服务端已放行）
     */
    async holdChallenge(step = {}) {
        const body = await this.page.evaluate(() => (document.body.innerText || '').replace(/\s+/g, ' ')).catch(() => '');
        if (!/press\s*(and|&)\s*hold/i.test(body)) return false;
        this.log('[hold] 检出 Press and hold 挑战');

        // 找载体：优先 canvas，其次带 hold/press/verify 语义的容器，最后退到页面中心
        const target = await this.page.evaluate(() => {
            const vis = (el) => {
                const r = el.getBoundingClientRect();
                return r.width > 40 && r.height > 40;
            };
            const cands = [
                ...document.querySelectorAll('canvas'),
                ...document.querySelectorAll('[role="button"][aria-label*="hold" i], [aria-label*="press" i]'),
                ...document.querySelectorAll('[class*="hold" i], [class*="press" i], [class*="verify" i], [class*="challenge" i]'),
            ].filter(vis);
            for (const el of cands) {
                const r = el.getBoundingClientRect();
                return { tag: el.tagName, cls: String(el.className || '').slice(0, 50),
                    x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2),
                    w: Math.round(r.width), h: Math.round(r.height) };
            }
            return null;
        }).catch(() => null);

        const cx = target?.x ?? Math.round(this.page.viewportSize().width / 2);
        const cy = target?.y ?? Math.round(this.page.viewportSize().height / 2);
        this.log('[hold] 按压点 ' + JSON.stringify({ target: target?.tag || 'viewport-center', cx, cy, w: target?.w, h: target?.h }));

        const holdMs = Number(step.holdMs || 3200);
        const jitter = Number(step.jitterPx || 2);
        // 先把指针移过去（真实操作不会凭空出现在按钮上）
        await this.page.mouse.move(cx - 60, cy - 40, { steps: 12 }).catch(() => {});
        await this.page.mouse.move(cx, cy, { steps: 8 }).catch(() => {});
        await this.page.waitForTimeout(180);
        await this.page.mouse.down();
        // 按住期间做微抖动：完全静止的按压是最典型的机器特征
        const t0 = Date.now();
        while (Date.now() - t0 < holdMs) {
            const jx = (Math.random() - 0.5) * jitter * 2;
            const jy = (Math.random() - 0.5) * jitter * 2;
            await this.page.mouse.move(cx + jx, cy + jy).catch(() => {});
            await this.page.waitForTimeout(60 + Math.random() * 90);
        }
        await this.page.mouse.up();
        this.log(`[hold] 已按住 ${holdMs}ms 并释放`);
        await this.page.waitForTimeout(Number(step.afterMs || 4000));

        const after = await this.page.evaluate(() => ({
            url: location.href,
            body: (document.body.innerText || '').replace(/\s+/g, ' ').slice(0, 120),
        })).catch(() => ({}));
        const still = /press\s*(and|&)\s*hold|prove you/i.test(String(after.body || ''));
        this.log(`[hold] 释放后: url=${after.url || '?'} 挑战还在=${still}`);
        return !still;
    }

    /** 页面是否已经出现「注册成功」的痕迹（不看网络回执，只看页面事实） */
    async pageHasSuccessMarker() {
        const url = String(this.page.url() || '');
        // 各站成功后的落地路径特征
        if (/\/welcome(\?|$)|onboarding_step=confirm_email|\/onboarding|\/files(\/|$)|\/app(\/|$)/.test(url)) return true;
        const keys = ['successMarker', 'confirmEmailMarker'];
        for (const k of keys) {
            const sel = (this.target.selectors || {})[k] || SELECTORS[k];
            if (!sel) continue;
            for (const s of (Array.isArray(sel) ? sel : [sel])) {
                try {
                    const n = await this.page.locator(s).count();
                    if (n > 0 && await this.page.locator(s).first().isVisible().catch(() => false)) return true;
                } catch { /* 试下一个 */ }
            }
        }
        return false;
    }

    /**
     * 判断挑战容器里是否真有内容。
     * 空 iframe（body 无文本、无 img/canvas/svg）不算挑战 —— 这是 PoW 已通过、
     * 页面正在跳转时的典型状态，误判会把成功当失败。
     */
    async captchaHasContent() {
        const re = new RegExp('captcha|arkose|challenge|enforcement|turnstile|recaptcha|hcaptcha|friendly|/fc/|style-manager|eb15f', 'i');
        const frames = this.page.frames().filter((f) => re.test(f.url()));
        for (const f of frames) {
            const sig = await f.evaluate(() => ({
                text: (document.body?.innerText || '').trim().length,
                media: document.querySelectorAll('img,canvas,svg').length,
                inputs: document.querySelectorAll('input,button,[role="button"]').length,
            })).catch(() => null);
            if (sig && (sig.text > 3 || sig.media > 0 || sig.inputs > 0)) return true;
        }
        // 主文档里也可能有非 iframe 形态的挑战（div.frc-captcha、.cf-turnstile 等）
        const inline = await this.page.evaluate(() => {
            const nodes = [...document.querySelectorAll('.frc-captcha, .cf-turnstile, #arkose, [data-arkose]')];
            return nodes.some((n) => {
                const r = n.getBoundingClientRect();
                return r.width > 20 && r.height > 20 && (n.innerText || '').trim().length > 0;
            });
        }).catch(() => false);
        return Boolean(inline);
    }

    /**
     * 从挑战 frame 里读九宫格指令（"Select all images with ..."）。
     * reCAPTCHA 的文案挂点在不同版本会变，按「先精准后兜底」多层取：
     *   strong / .rc-imageselect-desc-no-canonical / .rc-imageselect-desc / 整段 body 首行
     * 拿到后去掉前缀短语，只留目标短语喂给模型。
     */
    async readGridInstruction(frame) {
        const raw = await frame.evaluate(() => {
            const pick = (sel) => {
                const el = document.querySelector(sel);
                return el ? (el.innerText || el.textContent || '').trim() : '';
            };
            return pick('.rc-imageselect-desc-no-canonical strong')
                || pick('.rc-imageselect-desc strong')
                || pick('#rc-imageselect .rc-imageselect-desc-no-canonical')
                || pick('#rc-imageselect .rc-imageselect-desc')
                || pick('.rc-imageselect-instructions')
                || (document.body ? (document.body.innerText || '').split('\n').map((s) => s.trim()).filter(Boolean).slice(0, 3).join(' | ') : '');
        }).catch(() => '');
        if (!raw) return null;
        // 去掉「Select all images with / Click verify once there are none left」这类框架话术
        const cleaned = String(raw)
            .replace(/select all (images|squares|tiles) (with|that)\s*/i, '')
            .replace(/click verify once there are none left\.?/i, '')
            .replace(/if there are none, click skip\.?/i, '')
            .replace(/\s+/g, ' ')
            .trim();
        return cleaned.length >= 3 ? cleaned : null;
    }

    /** 找出承载挑战的那个 iframe（Arkose/Turnstile/reCAPTCHA 都在 iframe 里，主文档里点不到） */
    async findCaptchaFrame() {
        // style-manager / eb15f：DigitalOcean 的 Arkose 托管域名里这两个词都不含 arkose/captcha，
        // 只按语义关键词过滤会漏掉它（实测必须补上，否则永远找不到挑战 frame）。
        const re = /arkose|funcaptcha|challenge|enforcement|recaptcha|hcaptcha|turnstile|captcha|style-manager|eb15f/i;
        const frames = this.page.frames().filter((f) => f !== this.page.mainFrame() && re.test(f.url()));
        for (const f of frames) {
            const ok = await f.evaluate(() => Boolean(document.body && document.body.childElementCount > 0)).catch(() => false);
            if (ok) return f;
        }
        return null;
    }

    /**
     * 用视觉模型尝试自动解当前挑战。
     * 只做「看得见的那一类」：方向匹配 / 九宫格 / 点选 / 滑块。
     * PoW 与行为型挑战不是视觉问题，这里直接返回 false，交人工。
     *
     * @returns {Promise<boolean>} 是否解掉并通过验收
     */
    async trySolveWithVision(step) {
        const vision = this.deps.vision;
        const kind = String(this.target.captcha || '');
        if (/friendly|turnstile|pow/i.test(kind)) {
            this.log(`[vision] ${kind} 属 PoW/行为型，视觉无解，转人工`);
            return false;
        }
        // 截图：只截挑战区域，整页截图会让模型把小字/导航当目标
        // el 可能是 ElementHandle，也可能是调用方兜底传入的 this.page（Page 没有 boundingBox）。
        // 且 el.boundingBox() 不存在时抛的是**同步 TypeError**，.catch() 只接 Promise 拒绝，拦不住 ——
        // 2026-12-09 notion 就因此整条视觉链路崩在 'el.boundingBox is not a function'。
        const shot = async (el) => {
            let box = null;
            if (el && typeof el.boundingBox === 'function') {
                try { box = await el.boundingBox(); } catch { box = null; }
            }
            const hasValidBox = Boolean(
                box
                && (box.x === undefined || Number.isFinite(box.x))
                && (box.y === undefined || Number.isFinite(box.y))
                && Number.isFinite(box.width)
                && Number.isFinite(box.height)
                && box.width > 0
                && box.height > 0
            );
            let buf = null;
            if (hasValidBox) {
                buf = await this.page.screenshot({ clip: box }).catch(() => null);
            }
            if (!buf) {
                buf = await this.page.screenshot().catch(() => null);
            }
            return buf ? buf.toString('base64') : null;
        };

        // ① 先把题目渲染出来：Arkose 需要先点 Start puzzle，否则截到的是空壳。
        //
        // 2026-12-09 关键修正（人工实操 + 截图实证）：figma 这一版 Arkose **直接渲染在主文档**，
        // 不在 iframe 里 —— 截图可见 Start puzzle 就长在 www.figma.com/signup 页面上。
        // 旧代码只在 arkoseFrame 里 $(...) 找，所以永远打印「未在 frame 内找到 Start puzzle」，
        // 而截到的是空壳，模型自然给不出方向（agree=0/5, conf=0.00 的真相）。
        // 现改为：主文档优先，iframe 兜底（DigitalOcean 那种仍在 iframe 的照样能用）。
        const startSel = ['button:has-text("Start puzzle")', '[role="button"]:has-text("Start puzzle")', 'text=Start puzzle'];
        const arkoseFrame = await this.findCaptchaFrame();
        const scopes = [{ name: '主文档', obj: this.page }];
        if (arkoseFrame) scopes.push({ name: 'iframe', obj: arkoseFrame });
        let tapped = false;
        let tappedIn = null;
        for (const sc of scopes) {
            for (const sel of startSel) {
                const loc = sc.obj.locator(sel).first();
                if (!(await loc.count().catch(() => 0))) continue;
                if (!(await loc.isVisible().catch(() => false))) continue;
                this.log(`[vision] 在${sc.name}命中 Start puzzle（${sel}），点开题目`);
                await loc.click({ timeout: 5000 }).catch(() => {});
                tapped = true;
                tappedIn = sc.obj;
                break;
            }
            if (tapped) break;
        }
        if (tapped) {
            // 渲染判据：出现尺寸>80 的 canvas/img/svg，或正文不再是空壳文案
            await tappedIn.waitForFunction(() => {
                const big = [...document.querySelectorAll('canvas, img, svg')].some((el) => {
                    const r = el.getBoundingClientRect();
                    return r.width > 80 && r.height > 80;
                });
                const txt = (document.body?.innerText || '').replace(/\s+/g, ' ');
                const stillShell = /Please solve this puzzle/i.test(txt) && !big;
                return big || !stillShell;
            }, { timeout: 20000 }).catch(() => {});
            await this.page.waitForTimeout(800);
        } else {
            this.log('[vision] 主文档与 iframe 都未找到 Start puzzle（可能题目已直接渲染）');
        }

        const container = await this.find('captchaFrames', { timeout: 2000 }).catch(() => null);
        const base64 = await shot(container?.el || this.page);
        if (!base64) { this.log('[vision] 截图失败，转人工'); return false; }
        // 调试落盘：模型读不出题目时，第一件要确认的是「截图里到底有没有题目」。
        // 不看图就调 prompt 是在猜。FARM_VISION_DEBUG=1 时把截图存到 farm/state/vision/。
        if (process.env.FARM_VISION_DEBUG) {
            try {
                const fs = await import('node:fs');
                const path = await import('node:path');
                const dir = path.join(process.cwd(), 'farm', 'state', 'vision');
                fs.mkdirSync(dir, { recursive: true });
                const f = path.join(dir, `${this.target.id}-${Date.now()}.png`);
                fs.writeFileSync(f, Buffer.from(base64, 'base64'));
                this.log(`[vision] 截图已存: ${f}（${Math.round(base64.length / 1024)}KB, 容器=${container ? '命中' : '整页'}）`);
            } catch (e) { this.log('[vision] 截图落盘失败: ' + String(e?.message || e).slice(0, 60)); }
        }

        // 方向匹配型：投票 → 点箭头 → 提交
        if (/arkose|direction/i.test(kind) || step?.visionMode === 'direction') {
            // 方向匹配（Arkose FunCaptcha）是 Qwen adapter（createVisionCaptcha）独有的能力，
            // DeepSeek adapter 只实现了 askJson。而 CLI 的 buildVision 让 DeepSeek 当 primary，
            // 于是 vision.matchDirectionVoted 必然 undefined —— 2026-12-09 figma 就崩在这里，
            // 表现为 CAPTCHA_BLOCKED「提交被挑战拦截」，真实原因却是 TypeError。
            // 这里按能力探测选通道：primary 有就用，否则退到 visionFallback，都没有就转人工。
            const dirVision = [vision, this.deps.visionFallback]
                .find((v) => v && typeof v.matchDirectionVoted === 'function');
            if (!dirVision) { this.log('[vision] 当前视觉通道无方向匹配能力（Arkose 需要 Qwen 通道），转人工'); return false; }
            const r = await dirVision.matchDirectionVoted({ imageBase64: base64 });
            if (!r?.reliable) { this.log(`[vision] 方向判定不可靠（${r?.reason}），转人工`); return false; }
            this.log(`[vision] 方向匹配可信：dir=${r.click_direction} count=${r.click_count}（${r.agree}/${r.samples}, conf=${r.avgConfidence}）`);
            const arrowKey = r.click_direction === 'left' ? 'captchaArrowLeft' : 'captchaArrowRight';
            for (let i = 0; i < Math.max(1, Math.min(6, r.click_count || 1)); i += 1) {
                const arrow = await this.find(arrowKey, { timeout: 3000 }).catch(() => null);
                if (!arrow) { this.log('[vision] 找不到箭头按钮，转人工'); return false; }
                await this.clickEl(arrow.el).catch(() => {});
                await this.page.waitForTimeout(500);
            }
            const submit = await this.find('captchaSubmit', { timeout: 3000 }).catch(() => null)
                || await this.find('submitButton', { timeout: 1000 }).catch(() => null);
            if (submit) { await this.clickEl(submit.el).catch(() => {}); }
            return this.verifyCaptchaCleared(step);
        }

        // 九宫格型：reCAPTCHA v2 那一类「选出所有含 X 的方块」。
        // 零依赖切图（grid.js 用 page.screenshot 按 clip 裁），逐格二分类后点击选中格。
        if (/recaptcha|grid|captcha-v2/i.test(kind) || step?.visionMode === 'grid') {
            const cellsBox = await this.findCaptchaTargetBox(step);
            if (!cellsBox) { this.log('[vision] 找不到九宫格容器，转人工'); return false; }
            const { sliceGrid, cellCenters } = await import('./grid.js');
            const cells = await sliceGrid(this.page, cellsBox, { rows: 3, cols: 3 });
            if (cells.length !== 9) { this.log(`[vision] 切图不足 9 格（${cells.length}），转人工`); return false; }

            // 九宫格必须先读出「要找什么」。reCAPTCHA 的指令文案在挑战 iframe 内
            // （#rc-imageselect .rc-imageselect-desc / strong），不读它就只能拿一句
            // 'the object shown in the instruction' 去问模型 —— 模型当然答不准。
            // 这是「先确认输入存在，再谈识别能力」在九宫格上的具体落点。
            const frame = await this.findCaptchaFrame();
            const instruction = frame ? await this.readGridInstruction(frame) : null;
            const target = step?.gridTarget || instruction || this.target.gridTarget || '';
            if (!target) {
                this.log('[vision] 读不到九宫格指令文案，无法确定目标，转人工');
                return false;
            }
            this.log(`[vision] 九宫格目标: "${target}"`);
            const gridCandidates = [vision, this.deps.visionFallback]
                .filter((v, idx, arr) => v && typeof v.classifyGrid === 'function' && arr.indexOf(v) === idx);
            if (!gridCandidates.length) {
                this.log('[vision] 当前视觉通道无九宫格分类能力，转人工');
                return false;
            }
            let r = { ok: false, picked: [], reason: 'no-candidate' };
            for (const gv of gridCandidates) {
                try {
                    const attempt = await gv.classifyGrid({ cells, target, votes: Number(step?.gridVotes || 2) });
                    if (attempt && typeof attempt === 'object') r = attempt;
                    if (r.ok && Array.isArray(r.picked) && r.picked.length > 0) break;
                } catch (err) {
                    r = { ok: false, picked: [], reason: 'throw:' + String(err?.message || err).slice(0, 60) };
                }
            }
            if (!r.ok || !Array.isArray(r.picked) || r.picked.length === 0) {
                this.log(`[vision] 九宫格未选出目标格（${r.reason}），转人工`);
                return false;
            }
            this.log(`[vision] 九宫格选中 ${r.picked.length} 格: [${r.picked.join(',')}]`);

            const centers = cellCenters(cellsBox, r.picked, { rows: 3, cols: 3 });
            for (const c of centers) {
                await this.page.mouse.click(c.x, c.y);
                await this.page.waitForTimeout(220);
            }
            // reCAPTCHA 选完要点 Verify
            const verify = await this.find('captchaSubmit', { timeout: 3000 }).catch(() => null);
            if (verify) await this.clickEl(verify.el).catch(() => {});
            return this.verifyCaptchaCleared(step);
        }

        this.log(`[vision] ${kind || '未知类型'} 暂无对应视觉策略，转人工`);
        return false;
    }

/**
     * Arkose「coordinatesmatch」——六选一图比对，DigitalOcean 注册实测（waves=2）。
     *
     * 题目：服务端一张 1200x400，上排 6 块 200x200 同一机位、只差「人坐在哪个座位」，
     * 左下 200x200 是「一个行字母 + 一个列图标」。问的是哪块画面里的人正好坐在
     * 「该字母那一行」x「该图标那一列」。
     *
     * 分工（顺序是实测出来的，别调）：
     *   几何 → 确定性（farm/tools/arkose_coords.py）；身份 → 窄任务读出（投票/热交接）；
     *   落点 → 页面契约（候选图的 background-position = -200k px）。
     *
     * 三条硬门禁，任一不过都不提交：
     *   ① 几何不自洽（少了座位 / 字形数不对 / 六块占位碰撞）
     *   ② 身份未定（视觉投票未达标且没人回填）
     *   ③ bgp 没对齐（宁可不交，也不盲点）
     *
     * @returns {Promise<boolean>} 挑战是否已通过
     */
    async solveArkoseCoordinates(step = {}) {
        const fs = await import('node:fs');
        const path = await import('node:path');
        const { solveGeometryAsync, answerTile, geometryIsSound, selectTile, readCandidates } =
            await import('./adapters/arkose-coords.mjs');

        // 题目图必须靠抓 /rtig/image 的响应体拿。
        // 为什么不用 blob：实测在 game-core 那个 frame 里 fetch(blob:) 直接
        // NetworkError（跨 context 的 blob 取不到），而响应体是原始字节、零损耗。
        // 监听器要在点 Verify **之前**挂上，否则图早下完了、抓不到。
        if (!this.vars.arkoseHooked) {
            this.vars.arkoseHooked = true;
            this.vars.arkoseImages = { seq: 0, latest: null, used: 0 };
            const st = this.vars.arkoseImages;
            this.page.on('response', async (r) => {
                if (!/\/rtig\/image/.test(String(r.url()))) return;
                try {
                    const b = await r.body();
                    if (!b || b.length < 20000) return;
                    st.seq += 1;
                    st.latest = { seq: st.seq, buf: b, url: String(r.url()).slice(0, 80) };
                } catch { /* 拿不到响应体就算了，后面还有回退 */ }
            });
            this.log('[arkose] 已挂 /rtig/image 响应监听');
        }

        // 模板里提交前后各有一个 captcha 步。提交前那一屏根本没有 Arkose，
        // 如果也走「就绪等待」会把 150s 白等掉，所以在提交前只做一次廉价探测。
        if (this.vars.submitBlocked !== true) {
            const pre = await this.findArkoseFrame();
            if (!pre) { this.log('[arkose] 提交前无 Arkose frame，跳过'); return false; }
        }

        const maxWaves = Number(step?.arkoseMaxWaves ?? this.target.arkoseWaves ?? 3);
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        const dir = path.join(process.cwd(), 'farm', 'state', 'arkose', this.target.id + '-' + stamp);
        try { fs.mkdirSync(dir, { recursive: true }); } catch { /* 落盘失败不影响求解 */ }
        this.log('[arkose] 工作目录 ' + dir);

        for (let wave = 1; wave <= maxWaves; wave += 1) {
            // 提交之后 Arkose 不是立刻就在：实测要先等 Friendly Captcha 走完、
            // 页面跳到 /security/registrations，Arkose frame 才带着 Verify 按钮出现（30-60s）。
            // 所以必须有就绪等待，不能「一进去没图就判不是 Arkose」。
            const readyWait = Number(step?.arkoseReadyWaitMs || 150000);
            const rDeadline = Date.now() + readyWait;
            let frame = null;
            let armed = false;
            let dumped = false;
            // URL 轨迹：失败时最需要的证据是「页面到底有没有去过挑战页」。
            // do16 失败时主文档停在 /registrations/new 且 body 为空，
            // 但单看那一刻的快照分不清「没跳过去」还是「跳过去又弹回来了」——
            // 所以每变一次 URL 都记一行，事后能还原轨迹。
            let lastUrl = null;
            while (Date.now() < rDeadline) {
                const curUrl = (() => { try { return this.page.url(); } catch { return null; } })();
                if (curUrl && curUrl !== lastUrl) {
                    this.log('[arkose] URL 变化 → ' + String(curUrl).slice(0, 110));
                    lastUrl = curUrl;
                }
                frame = await this.findArkoseFrame();
                if (frame) {
                    this.vars.arkoseMark = this.vars.arkoseImages ? this.vars.arkoseImages.seq : 0;
                    armed = await this.armArkoseFrame(frame, step);
                    if (armed) break;
                }
                // 第一次没就绪就把现场盘点一次：「找不到 frame」和「frame 在但渲染的不是 Arkose」
                // 是两种完全不同的病，不给现场就只能靠猜。
                if (!armed && !dumped) {
                    dumped = true;
                    const inv = [];
                    for (const f of this.page.frames()) {
                        const info = await f.evaluate(() => ({
                            t: (document.body?.innerText || '').replace(/s+/g, ' ').slice(0, 80),
                            btn: [...document.querySelectorAll('button')].map((b) => (b.innerText || '').trim()).filter(Boolean).slice(0, 4),
                            img: document.querySelectorAll('img').length,
                        })).catch(() => null);
                        inv.push({ url: String(f.url()).slice(0, 70), ...(info || {}) });
                    }
                    this.log('[arkose] frame 盘点: ' + JSON.stringify(inv).slice(0, 900));
                    const main = await this.page.evaluate(() => (location.href + ' | ' + (document.body?.innerText || '')).replace(/s+/g, ' ').slice(0, 220)).catch(() => '?');
                    this.log('[arkose] 主文档: ' + main);
                }
                await this.page.waitForTimeout(2000);
            }
            if (!frame) {
                const urls = this.page.frames().map((f) => String(f.url()).slice(0, 90));
                this.log('[arkose] 等不到 Arkose frame，现有 frame: ' + JSON.stringify(urls));
                return false;
            }
            if (!armed) { this.log('[arkose] frame 在但题目始终没渲染出来'); return false; }
            this.vars.arkoseWaveStart = Date.now();
            await this.page.waitForTimeout(800);

            const shot = await this.captureArkoseImage(frame).catch(() => null);
            if (!shot) { this.log('[arkose] 取不到题目图（blob 与响应都没拿到）'); return false; }
            const imgPath = path.join(dir, 'w' + wave + '.jpg');
            try { fs.writeFileSync(imgPath, shot.buf); } catch { /* ignore */ }
            this.log('[arkose] W' + wave + ' 题目图 ' + shot.buf.length + 'B via=' + shot.via + ' bgp=' + shot.bgp);

            let geom;
            try {
                geom = await solveGeometryAsync(imgPath, { pairsDir: path.join(dir, 'pairs' + wave) });
            } catch (e) {
                this.log('[arkose] 求解失败: ' + String(e?.message || e).slice(0, 160));
                return false;
            }
            const sound = geometryIsSound(geom);
            if (!sound.ok) { this.log('[arkose] 几何不自洽(' + sound.reasons.join(',') + ')，不提交'); return false; }
            this.log('[arkose] W' + wave + ' 几何 ok 占位=' +
                geom.occupied.map((o) => o.tile + ':' + o.seat.join('')).join(' '));

            const id = await this.readArkoseIdentity(geom, dir, step, wave);
            if (!id?.ok) { this.log('[arkose] 身份未定（' + (id?.reason || '?') + '），不提交'); return false; }
            const tile = answerTile(geom, id.row, id.col);
            this.log('[arkose] W' + wave + ' 身份 row=' + id.row + ' col=' + id.col + ' via=' + id.via + ' → tile=' + tile);
            if (tile === null) { this.log('[arkose] 没有画面落在该座位，不提交'); return false; }

            const sel = await selectTile(frame, tile, { readCandidates, log: this.log });
            this.log('[arkose] W' + wave + ' 选中 ' + JSON.stringify(sel));
            if (!sel.ok) { this.log('[arkose] bgp 未对齐，不提交'); return false; }

            const before = await this.captureArkoseImage(frame).catch(() => null);
            const submit = await frame.$('button:has-text("Submit")').catch(() => null);
            if (!submit) { this.log('[arkose] 找不到 Submit 按钮'); return false; }
            await submit.click({ timeout: 8000 }).catch(() => {});
            this.log('[arkose] W' + wave + ' 已提交，等待下一波或通过');

            const deadline = Date.now() + Number(step?.arkoseWaveWaitMs || 25000);
            let next = false;
            while (Date.now() < deadline) {
                await this.page.waitForTimeout(1200);
                const f2 = await this.findCaptchaFrame();
                if (!f2) { this.log('[arkose] W' + wave + ' 后挑战已消失'); return true; }
                const now = await this.captureArkoseImage(f2).catch(() => null);
                if (now && (!before || now.url !== before.url)) { next = true; break; }
            }
            if (!next) { this.log('[arkose] W' + wave + ' 后未见下一波、也未见挑战消失'); return false; }
            this.log('[arkose] W' + wave + ' 已被接受，进入下一波');
        }
        this.log('[arkose] 波次用尽仍未通过');
        return false;
    }

    /**
     * 定位 Arkose 自己的 frame。
     * 不能直接用 findCaptchaFrame()：那一屏上可能同时挂着 Friendly Captcha 的
     * enforcement iframe，按顺序取「第一个像挑战的」会拿到 FC，于是永远找不到候选图。
     * 优先按 Arkose 特征匹配（eb15f / style-manager / funcaptcha / arkose）。
     */
    async findArkoseFrame() {
        // 实测（2026-12-08）同一屏上有三个 frame：
        //   ① cloud.digitalocean.com/security/registrations   挑战页本身
        //   ② eb15f.digitalocean.com/v2/4.9.0/enforcement.xxx Friendly Captcha，body 是空的
        //   ③ eb15f.digitalocean.com/fc/assets/ec-game-core/game-core/1.41.0
        //      ← 真正的 Arkose 载体，Verify / Audio 按钮和题目图都在这里
        // ② 和 ③ 域名相同，按 URL 取「第一个」会拿到 ②，于是永远找不到候选图。
        // 所以按**内容**打分：有 190px 候选图 = 2 分，有 Verify/Start/Submit 入口 = 1 分。
        const re = /eb15f|style-manager|funcaptcha|arkose|game-core/i;
        const frames = this.page.frames()
            .filter((f) => f !== this.page.mainFrame() && re.test(String(f.url())));
        let best = null;
        let bestScore = 0;
        for (const f of frames) {
            const s = await f.evaluate(() => {
                const hasImg = [...document.querySelectorAll('img')].some((e) => {
                    const r = e.getBoundingClientRect();
                    return r.width >= 190 && r.height >= 190;
                });
                const texts = [...document.querySelectorAll('button, [role="button"], a')]
                    .map((b) => (b.innerText || '').trim());
                const hasCta = texts.some((t) => /^(verify|start puzzle|begin|submit)$/i.test(t));
                return { score: (hasImg ? 2 : 0) + (hasCta ? 1 : 0) };
            }).catch(() => null);
            if (!s) continue;
            if (s.score > bestScore) { best = f; bestScore = s.score; }
            if (bestScore >= 2) break;
        }
        return bestScore > 0 ? best : null;
    }

    /**
     * 把题目「点出来」：Arkose 初始态只有一个 Verify / Start puzzle 的 CTA，
     * 不点它就拿不到 1200x400 那张图（实测点了之后 2s 内下发）。
     * 已经有候选图就直接返回，所以每一波都可以安全地调一次。
     */
    async armArkoseFrame(frame, step = {}) {
        const hasImage = () => frame.evaluate(() => [...document.querySelectorAll('img')].some((e) => {
            const r = e.getBoundingClientRect();
            return r.width >= 190 && r.height >= 190;
        })).catch(() => false);

        if (await hasImage()) return true;

        // Verify 只点一次：重复点会把刚下发的那一题重置掉。
        if (!this.vars.arkoseVerifyClicked) {
            for (const sel of [
                'button:has-text("Verify")', '[role="button"]:has-text("Verify")', 'a:has-text("Verify")',
                'button:has-text("Start puzzle")', '[role="button"]:has-text("Start puzzle")', 'button:has-text("Begin")'
            ]) {
                const h = await frame.$(sel).catch(() => null);
                if (!h) continue;
                this.log('[arkose] 点开题目：' + sel);
                await h.click({ timeout: 6000 }).catch(() => {});
                this.vars.arkoseVerifyClicked = true;
                break;
            }
        }
        // 既没图、也没有可点入口、而且从没点过 —— 说明这一屏还不是 Arkose
        // （比如提交前的 Friendly Captcha 阶段），立刻返回，别把等待白等掉。
        if (!this.vars.arkoseVerifyClicked) {
            this.log('[arkose] 当前 frame 里既无候选图也无 Verify/Start 入口，判定本屏不是 Arkose');
            return false;
        }
        const waitMs = Number(step?.arkoseArmWaitMs || 30000);
        const deadline = Date.now() + waitMs;
        while (Date.now() < deadline) {
            await this.page.waitForTimeout(800);
            if (await hasImage()) return true;
        }
        this.log('[arkose] 点了之后仍未见候选图（' + Math.round(waitMs / 1000) + 's）');
        return false;
    }

    /**
     * 从挑战 frame 里把那张 1200x400 取出来。
     * 主路径：候选 <img> 的 background-image 是 blob:，在 frame 内 fetch 再转 base64 ——
     * 这样每一波都能拿到当前那张，不依赖抓包时机。
     * 兜底：临时挂 /rtig/image 响应监听。
     */
    async captureArkoseImage(frame, mark = null) {
        const st = this.vars.arkoseImages;
        // 抓包里已经有「本波还没用过」的图就直接用。
        // 用 used 而不是单纯比较 seq：下一波的图可能在提交后立刻就到，
        // 等我们回头 mark 时它已经落地，只比 seq 会白等 20s。
        if (st && st.latest && st.latest.seq !== st.used) {
            st.used = st.latest.seq;
            return { buf: st.latest.buf, bgp: '', url: st.latest.url, via: 'response' };
        }
        if (st) {
            const baseline = Math.max(Number(mark) || 0, 0);
            const deadline = Date.now() + 25000;
            while (Date.now() < deadline) {
                if (st.latest && st.latest.seq > baseline) {
                    st.used = st.latest.seq;
                    return { buf: st.latest.buf, bgp: '', url: st.latest.url, via: 'response-wait' };
                }
                await this.page.waitForTimeout(400);
            }
        }
        const inPage = await frame.evaluate(async () => {
            const size = (e) => { const r = e.getBoundingClientRect(); return [r.width, r.height]; };
            const els = [...document.querySelectorAll('img')];
            const pick = els.find((e) => size(e)[0] >= 190 && size(e)[1] >= 190)
                || els.find((e) => size(e)[0] >= 40 && size(e)[1] >= 40);
            if (!pick) return null;
            const cs = getComputedStyle(pick);
            const m = /url\("?(.+?)"?\)/.exec(cs.backgroundImage || '');
            if (!m) return { err: 'no-background-image', bgp: cs.backgroundPosition };
            try {
                const res = await fetch(m[1]);
                const blob = await res.blob();
                const buf = new Uint8Array(await blob.arrayBuffer());
                let bin = '';
                const CH = 0x8000;
                for (let i = 0; i < buf.length; i += CH) {
                    bin += String.fromCharCode.apply(null, buf.subarray(i, i + CH));
                }
                return { b64: btoa(bin), bgp: cs.backgroundPosition, url: m[1] };
            } catch (e) {
                return { err: String(e), bgp: cs.backgroundPosition, url: m[1] };
            }
        }).catch(() => null);

        if (inPage?.b64) {
            const buf = Buffer.from(inPage.b64, 'base64');
            if (buf.length > 20000) return { buf, bgp: inPage.bgp, url: inPage.url, via: 'blob' };
        }
        const hit = { buf: null };
        const h = async (r) => {
            if (!/\/rtig\/image/.test(String(r.url()))) return;
            try { const b = await r.body(); if (b && b.length > 20000 && !hit.buf) hit.buf = b; } catch { /* ignore */ }
        };
        this.page.on('response', h);
        const t0 = Date.now();
        while (Date.now() - t0 < 8000 && !hit.buf) await this.page.waitForTimeout(400);
        this.page.off('response', h);
        if (hit.buf) return { buf: hit.buf, bgp: '', url: 'rtig:' + hit.buf.length, via: 'response-late' };
        if (inPage?.err) this.log('[arkose] blob 取图失败: ' + String(inPage.err).slice(0, 100));
        return null;
    }

    /**
     * 只有「目标字母属于哪一行、目标图标属于哪一列」这一个窄判断。
     * ① 先让视觉模型做三选一，采样取众数（跨渲染风格，像素相似度实测不可靠）；
     * ② 模型不可用/不稳定 → 把对比图落盘，等外部回填 answer.json（页面与出口不关）。
     */
    async readArkoseIdentity(geom, dir, step = {}, wave = 1) {
        const fs = await import('node:fs');
        const path = await import('node:path');
        const { readIdentity } = await import('./adapters/arkose-coords.mjs');

        if (this.deps.vision && geom?.pairs?.letters) {
            // 主模型读不出/不确定时，用备份模型串行补一次（不是并行互校：
            // 互校会把主模型的正确结论和备模型的错误结论摆成同等权重，实测更差）。
            const r = await readIdentity({
                vision: this.deps.vision,
                visionFallback: this.deps.visionFallback || null,
                geom,
                samples: Number(step?.arkoseVotes || 3),
                minAgree: Number(step?.arkoseMinAgree || 2)
            }).catch((e) => ({ ok: false, reason: 'vision-error:' + String(e?.message || e).slice(0, 60) }));
            if (r?.ok) {
                this.log('[arkose] 视觉投票通过 row=' + r.row + ' col=' + r.col +
                    ' 模型=' + (this.deps.vision?.name || '?') +
                    (this.deps.visionFallback ? '/备=' + (this.deps.visionFallback.name || '?') : '') +
                    ' verdict=' + (r.verdict || '-') + ' ' + JSON.stringify(r.detail));
                return { ok: true, row: r.row, col: r.col, via: 'vision-vote' };
            }
            this.log('[arkose] 视觉投票未达标: ' + JSON.stringify(r?.detail || r?.reason || 'n/a').slice(0, 200));
        } else {
            this.log('[arkose] 未配置可用视觉模型，转身份回填');
        }

        // 回填文件必须按波次隔离，否则第二波会读到第一波那份、把上一题的答案再交一次
        // （2026-12-08 实测踩到：W1 正确进下一波，W2 复用同一份答案被拒）。
        // 规则：优先 answer-w<N>.json；通用的 answer.json 只接受「本波开始之后写的」；
        // 读完立刻改名，保证一份答案只能用一次。
        const waveFile = path.join(dir, 'answer-w' + wave + '.json');
        const generic = path.join(dir, 'answer.json');
        const waveStart = Number(this.vars.arkoseWaveStart || 0);

        const pickAnswer = () => {
            if (fs.existsSync(waveFile)) return { file: waveFile, raw: fs.readFileSync(waveFile, 'utf8') };
            if (fs.existsSync(generic)) {
                let mt = 0;
                try { mt = fs.statSync(generic).mtimeMs; } catch { mt = 0; }
                if (mt >= waveStart) return { file: generic, raw: fs.readFileSync(generic, 'utf8') };
            }
            return null;
        };

        const waitMs = Number(step?.arkoseAnswerWaitMs || 240000);
        this.log('[arkose] 对比图: ' + (geom?.pairs?.letters || '-') + ' | ' + (geom?.pairs?.icons || '-'));
        this.log('[arkose] 等待身份回填: ' + waveFile + '（或本波内新写的 answer.json，最长 ' + Math.round(waitMs / 1000) + 's）');
        const deadline = Date.now() + waitMs;
        while (Date.now() < deadline) {
            const hit = pickAnswer();
            if (hit) {
                try {
                    const a = JSON.parse(hit.raw);
                    if (Number.isInteger(a.letter_index) && Number.isInteger(a.icon_index)) {
                        try { fs.renameSync(hit.file, hit.file + '.used'); } catch { /* ignore */ }
                        this.log('[arkose] 回填已消费: ' + path.basename(hit.file));
                        return { ok: true, row: a.letter_index, col: a.icon_index, via: 'handoff-file' };
                    }
                } catch { /* 半写状态（还没写完），下一轮再读 */ }
            }
            await this.page.waitForTimeout(3000);
        }
        return { ok: false, reason: 'identity-timeout' };
    }

    /**
     * 找九宫格的可裁切区域。
     * 优先用挑战 iframe 的 boundingBox；拿不到就退回容器元素本身。
     * 注意：reCAPTCHA 的九宫格在 iframe 内，页面坐标要用 iframe 元素自身的 box，
     * 不能进 frame 内部取 —— 截图 clip 用的是主页面视口坐标系。
     */
    async findCaptchaTargetBox(step) {
        const sel = step?.gridSelector;
        if (sel) {
            const el = await this.page.$(sel).catch(() => null);
            const box = el ? await el.boundingBox().catch(() => null) : null;
            if (box) return box;
        }
        const container = await this.find('captchaFrames', { timeout: 2000 }).catch(() => null);
        if (container?.el) {
            const box = await container.el.boundingBox().catch(() => null);
            if (box && box.width > 60 && box.height > 60) return box;
        }
        return null;
    }

    /** 验收：挑战容器消失 + （若在提交后）出现业务回执，两者都满足才算过 */
    async verifyCaptchaCleared(step) {
        const waitMs = Number(step?.verifyMs || 12000);
        const deadline = Date.now() + waitMs;
        while (Date.now() < deadline) {
            await this.page.waitForTimeout(1200);
            const still = await this.find('captchaFrames', { timeout: 800 }).catch(() => null);
            if (still) continue;
            const receipts = [...(this.vars.submitReceipts || []), ...(this.vars.lastEffectPosts || [])];
            const receipt = receipts.some((p) => p.status >= 200 && p.status < 400
                && !/arkose|recaptcha|hcaptcha|turnstile|captcha|friendly/i.test(String(p.url || '')));
            if (receipt || !this.vars.submitBlocked) {
                this.log('[vision] 挑战已消失' + (receipt ? '且收到业务回执' : ''));
                return true;
            }
        }
        this.log('[vision] 挑战未消失，判定未通过');
        return false;
    }

    /**
     * 步间就绪：字段出现 / URL 进入下一步 / 页面报错，三选一。
     * 返回 { ready: 'field'|'url', sel?, url? }；超时抛 SELECTOR_MISS，报错抛 ASSERT_FAILED。
     */
    async waitVisible(step = {}) {
        // 契约（外部评审）：ready 分支竞速 —— [{key}|{urlPattern}]；abortOn 提前终止 —— [{key,reason}]
        // 兼容旧写法：to / url / errorText
        const branches = [];
        if (Array.isArray(step.ready)) {
            for (const b of step.ready) {
                if (b && b.key) branches.push({ kind: 'key', key: b.key });
                else if (b && b.urlPattern) branches.push({ kind: 'url', pattern: b.urlPattern });
            }
        }
        if (!branches.length && step.to) {
            for (const k of (Array.isArray(step.to) ? step.to : [step.to])) branches.push({ kind: 'key', key: k });
        }
        if (!branches.length && step.url) branches.push({ kind: 'url', pattern: step.url });

        const aborts = [];
        if (Array.isArray(step.abortOn)) {
            for (const a of step.abortOn) if (a && a.key) aborts.push({ key: a.key, reason: a.reason || 'FORM_VALIDATION_ERROR' });
        }
        const compileSafeRegExp = (pattern, flags = '') => this._compileSafeRegExp(pattern, flags);
        const errorRe = step.errorText
            ? compileSafeRegExp(step.errorText, 'i')
            : null;
        const timeout = step.timeout || step.timeoutMs || 20000;
        const startedAt = Date.now();
        let deadline = startedAt + timeout;
        // 超时后先清一次遮挡再等一轮：Cookie/隐私弹层的出现时机不稳定
        // （2026-12-07 实测 spotify 同一流程有时 4s 就弹、有时 6s 后才弹）。
        let dismissed = false;

        while (Date.now() < deadline) {
            // ① 提前终止分支
            for (const a of aborts) {
                let cands = [];
                try { cands = this.resolve(a.key); } catch { continue; }
                for (const sel of cands) {
                    try {
                        const l = this.page.locator(sel).first();
                        if ((await l.count()) > 0 && await l.isVisible().catch(() => false)) {
                            const code = a.reason === 'CAPTCHA_BLOCKED' ? FAILURE.CAPTCHA_BLOCKED : FAILURE.FORM_VALIDATION_ERROR;
                            throw new FarmError(code, `就绪等待被中止: ${a.key}`, { key: a.key, sel });
                        }
                    } catch (err) {
                        if (err instanceof FarmError) throw err;
                    }
                }
            }
            // ② ready 分支竞速
            for (const b of branches) {
                if (b.kind === 'url') {
                    // registry 里 urlPattern 写的是正则意图（如 'canva\\.com/(projects|templates)'）。
                    // 早期这里做了全量元字符转义，把 | ( ) ? 都当字面量，正则退化成子串匹配 →
                    // 永远命中不了。2026-12-09 canva 连续 5 次 SELECTOR_MISS 即此因，去掉转义后通过。
                    const re = compileSafeRegExp(b.pattern);
                    if (re.test(this.page.url())) {
                        return { matched: 'ready', branch: 'url', url: this.page.url(), elapsedMs: Date.now() - startedAt };
                    }
                    continue;
                }
                let cands = [];
                try { cands = this.resolve(b.key); } catch { continue; }
                for (const sel of cands) {
                    try {
                        const l = this.page.locator(sel);
                        if ((await l.count()) > 0 && await l.first().isVisible().catch(() => false)) {
                            return { matched: 'ready', branch: 'key', key: b.key, sel, elapsedMs: Date.now() - startedAt };
                        }
                    } catch { /* 下一个候选 */ }
                }
            }
            if (errorRe) {
                const body = await this.page.evaluate(() => (document.body ? document.body.innerText.slice(0, 1200) : '')).catch(() => '');
                if (errorRe.test(body)) {
                    throw new FarmError(FAILURE.FORM_VALIDATION_ERROR, `页面报错命中: ${errorRe}`, { sample: body.slice(0, 200) });
                }
            }
            await this.page.waitForTimeout(250);
        }
        if (step.dismissOnStall && !dismissed) {
            dismissed = true;
            const clicked = await this.dismissOverlays({ timeout: step.dismissTimeout || 4000, maxClicks: 2 });
            this.log('waitVisible:stall-dismiss', { clicked });
            deadline = Date.now() + timeout;
            // 再等一轮（返回后由上层判断）
            return this.waitVisible({ ...step, dismissOnStall: false, timeout });
        }
        const onlyUrl = branches.length && branches.every((b) => b.kind === 'url');
        throw new FarmError(onlyUrl ? FAILURE.TRANSITION_TIMEOUT : FAILURE.SELECTOR_MISS,
            `等待就绪超时: ${branches.map((b) => b.key || b.pattern).join(',') || 'n/a'}${await this.debugSnapshot()}`);
    }

    _compileSafeRegExp(pattern, flags = '') {
        if (pattern instanceof RegExp) {
            const cleanFlags = pattern.flags.replace(/[gy]/g, '');
            return cleanFlags === pattern.flags ? pattern : new RegExp(pattern.source, cleanFlags);
        }
        const cleanFlags = String(flags || '').replace(/[gy]/g, '');
        const rawSrc = String(pattern ?? '');
        let trimmedSrc = rawSrc.replace(/^\|+/, '');
        while (trimmedSrc.endsWith('|')) {
            let backslashes = 0;
            for (let i = trimmedSrc.length - 2; i >= 0 && trimmedSrc[i] === '\\'; i -= 1) {
                backslashes += 1;
            }
            if (backslashes % 2 === 1) break;
            trimmedSrc = trimmedSrc.slice(0, -1);
        }
        if (!trimmedSrc.trim()) return /(?!)/;
        try {
            return new RegExp(trimmedSrc, cleanFlags);
        } catch {
            this.log(`[waitVisible] 正则语法非法，回退字面量匹配: ${rawSrc.slice(0, 80)}`);
            return new RegExp(rawSrc.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), cleanFlags);
        }
    }

    /** 旧签名保留（to/url/errorText），内部走新契约 */
    async waitVisibleLegacy(step = {}) {
        const compileSafeRegExp = (pattern, flags = '') => this._compileSafeRegExp(pattern, flags);
        const keys = step.to ? (Array.isArray(step.to) ? step.to : [step.to]) : [];
        const urlPattern = step.url
            ? compileSafeRegExp(step.url)
            : null;
        const errorRe = step.errorText ? compileSafeRegExp(step.errorText, 'i') : null;
        const timeout = step.timeout || 20000;
        const deadline = Date.now() + timeout;

        while (Date.now() < deadline) {
            for (const key of keys) {
                try {
                    const loc = this.page.locator((this.resolve(key) || [])[0] || '');
                    // 逐候选判断可见性（不能用 find，它会吞掉等待时间）
                    for (const sel of this.resolve(key)) {
                        try {
                            const l = this.page.locator(sel);
                            if ((await l.count()) > 0 && await l.first().isVisible().catch(() => false)) {
                                return { ready: 'field', key, sel };
                            }
                        } catch { /* 下一个候选 */ }
                    }
                    void loc;
                } catch { /* 未定义的键，跳过 */ }
            }
            if (urlPattern && urlPattern.test(this.page.url())) {
                return { ready: 'url', url: this.page.url() };
            }
            if (errorRe) {
                const body = await this.page.evaluate(() => (document.body ? document.body.innerText.slice(0, 1200) : '')).catch(() => '');
                if (errorRe.test(body)) {
                    throw new FarmError(FAILURE.ASSERT_FAILED, `页面报错命中: ${errorRe}`, { sample: body.slice(0, 200) });
                }
            }
            await this.page.waitForTimeout(250);
        }
        throw new FarmError(FAILURE.SELECTOR_MISS, `等待就绪超时: ${keys.join(',') || urlPattern || 'n/a'}${await this.debugSnapshot()}`);
    }

    /**
     * 带效果门禁的点击（外部复核 2026-12-07 采纳）：
     * 「click 没抛错」不等于点击生效。站点常把按钮画成 div、被父级 form/遮罩覆盖、
     * 或把监听挂在 onPointerDown 上 —— 纯 el.click() 会静默点空。
     *
     * 四级递增 + 效果观察，任何一级命中效果立刻停止升级（避免慢响应被重复提交）：
     *   ① 普通 locator click
     *   ② 对元素 focus() 后按 Enter（React 的 role=button 会绑 onKeyDown，且绕过 pointer-events 遮挡）
     *   ③ 在页面按 Enter（表单默认提交）
     *   ④ force click + 派发完整指针序列（pointerdown/mousedown/pointerup/mouseup/click）
     * 效果判据（任一即可）：发出新请求 / URL 变化 / 元素进入 busy·disabled / 出现 alert·aria-invalid
     */
    async clickWithEffectGate(key, step = {}, internal = {}) {
        const receiptMs = Number(step.receiptMs || 2000);
        const found = await this.find(key, { timeout: step.timeout || 8000 });
        if (!found) throw new FarmError(FAILURE.SELECTOR_MISS, `找不到按钮: ${key}`);
        const el = found.el;

        // 点前验遮挡：挡路的是不是它自己（或自身祖先）
        const blocker = await el.evaluate((node) => {
            const r = node.getBoundingClientRect();
            const cx = r.left + r.width / 2;
            const cy = r.top + r.height / 2;
            const top = document.elementFromPoint(cx, cy);
            if (!top) return { occluded: true, by: 'none' };
            const same = top === node || node.contains(top) || top.contains(node);
            return same ? { occluded: false } : { occluded: true, by: top.tagName + (top.id ? '#' + top.id : '') };
        }).catch(() => ({ occluded: false }));

        const urlBefore = this.page.url();
        let netCount = 0;
        // 顺带把响应回执收集起来，供 requireSignupPost 判定使用。
        // 支持与外层 onLateRes 共享 effPosts 数组与 seenResponses WeakSet，实现零盲窗不丢不重。
        const effPosts = Array.isArray(internal?.effPosts) ? internal.effPosts : [];
        const seenResponses = internal?.seenResponses instanceof WeakSet ? internal.seenResponses : new WeakSet();
        this.vars.lastEffectPosts = effPosts;
        const onReq = () => { netCount += 1; };
        const onRes = (res) => {
            try {
                if (res && (typeof res === 'object' || typeof res === 'function')) {
                    if (seenResponses.has(res)) return;
                    seenResponses.add(res);
                }
                const req = typeof res?.request === 'function' ? res.request() : null;
                const method = typeof req?.method === 'function' ? req.method() : 'POST';
                if (method === 'GET') return;
                const rawUrl = typeof res?.url === 'function'
                    ? res.url()
                    : (typeof req?.url === 'function' ? req.url() : '');
                effPosts.push({ status: res.status(), method, url: String(rawUrl).slice(0, 140) });
                this.vars.lastEffectPosts = effPosts;
            } catch { /* 忽略 */ }
        };
        this.page.on('request', onReq);
        this.page.on('response', onRes);

        // 早退式观察：只要命中任一前端即时信号立刻返回，不等满窗口。
        // 注意「新请求」用的是 request 发出事件 —— 它的延迟只取决于本地 JS（<100ms），
        // 与越南蜂窝隧道 1-3s 的 RTT 无关，所以慢站也不会被误判成"点了没反应"。
        const observe = async () => {
            const deadline = Date.now() + receiptMs;
            while (Date.now() < deadline) {
                if (netCount > 0) return 'network';
                if (this.page.url() !== urlBefore) return 'url';
                const busy = await el.evaluate((n) => n.getAttribute('aria-busy') === 'true' || n.disabled === true)
                    .catch(() => false);
                if (busy) return 'busy';
                const alerted = await this.page.locator('[role="alert"],[aria-invalid="true"]').count().catch(() => 0);
                if (alerted > 0) return 'alert';
                await this.page.waitForTimeout(80);
            }
            return null;
        };

        // 点前 0ms 预判：被 form/遮罩压住时，普通 click 只会吃满 Playwright 的 actionability 重试
        // （notion 实测每次卡 10s+），直接从「元素键盘」这一级起手。
        const startIndex = blocker.occluded ? 1 : 0;
        if (blocker.occluded) this.log(`[effectGate] ${key} 点前有遮挡（${blocker.by}），跳过普通 click`);

        const levels = [
            ['click', async () => { await el.click({ timeout: 4000 }); }],
            ['elementEnter', async () => {
                await el.focus().catch(() => {});
                await this.page.keyboard.press('Enter');
                await this.page.waitForTimeout(300);
                await this.page.keyboard.press('Space').catch(() => {});
            }],
            ['formEnter', async () => { await this.page.keyboard.press('Enter'); }],
            ['forceSequence', async () => {
                await el.click({ force: true, timeout: 3000 }).catch(() => {});
                await el.evaluate((n) => {
                    for (const t of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) {
                        n.dispatchEvent(new MouseEvent(t, { bubbles: true, cancelable: true, view: window }));
                    }
                }).catch(() => {});
            }],
        ];

        try {
            for (const [name, act] of levels.slice(startIndex)) {
                netCount = 0;
                try { await act(); } catch (e) { this.log(`[effectGate] ${key} 第 ${name} 级抛错: ${String(e?.message || e).slice(0, 60)}`); }
                const eff = await observe();
                if (eff) {
                    this.log(`[effectGate] ${key} 命中: 级别=${name} 效果=${eff}${blocker.occluded ? `（点前遮挡: ${blocker.by}）` : ''}`);
                    return { level: name, effect: eff, blocker };
                }
            }
        } finally {
            try { this.page.off('request', onReq); } catch { /* 已卸载 */ }
            try { this.page.off('response', onRes); } catch { /* 已卸载 */ }
            this.vars.lastEffectPosts = effPosts;
        }

        throw new FarmError(FAILURE.CLICK_NO_EFFECT,
            `点击无效果（四级全过）: ${key}${blocker.occluded ? `，点前遮挡元素=${blocker.by}` : ''}`,
            { key, blocker });
    }

    /** 失败时附带的现场快照：只看错误名永远不知道页面停在哪一步 */
    /**
     * 超时现场的自动取证。
     * 2026-12-07 教训：outlook 在「生日页点 Next」之后反复超时，
     * 但每次都要另写诊断脚本才知道下一页长什么样，而诊断脚本又常被隧道抖动打断。
     * 所以把「超时那一刻的页面结构」直接塞进错误信息 —— 一次失败就带回够用的证据。
     * 只输出可见元素，并限制条目数，避免日志爆量。
     */
    async debugSnapshot() {
        try {
            const s = await this.page.evaluate(() => {
                const vis = (el) => {
                    const r = el.getBoundingClientRect();
                    if (!(r.width > 2 && r.height > 2)) return false;
                    if (el.getAttribute('aria-hidden') === 'true') return false;
                    if (el.getAttribute('tabindex') === '-1') return false;
                    return true;
                };
                const inputs = [...document.querySelectorAll('input,textarea')].filter(vis)
                    .map((el) => `${el.type || 'text'}#${el.id || el.name || '?'}`).slice(0, 8);
                const buttons = [...document.querySelectorAll('button,[role="button"]')].filter(vis)
                    .map((el) => (el.innerText || el.getAttribute('aria-label') || el.id || '').trim()).filter(Boolean).slice(0, 8);
                const alerts = [...document.querySelectorAll('[role="alert"],[aria-invalid="true"]')]
                    .map((n) => (n.innerText || '').trim()).filter(Boolean).slice(0, 2);
                return {
                    url: location.href,
                    title: document.title,
                    inputs, buttons, alerts,
                    body: (document.body.innerText || '').replace(/\s+/g, ' ').slice(0, 160),
                };
            });
            this.log('[debugSnapshot] ' + JSON.stringify(s));
            return `\n  现场: url=${s.url} title="${s.title}" inputs=${JSON.stringify(s.inputs)} buttons=${JSON.stringify(s.buttons)}`
                + (s.alerts.length ? ` alerts=${JSON.stringify(s.alerts)}` : '')
                + ` body="${s.body.slice(0, 100)}"`;
        } catch { return ''; }
    }

    /** 等元素「可见且非 disabled」；超时抛 ELEMENT_DISABLED，不盲点后空等 */
    async waitClickable(key, budgetMs = 2500) {
        const keys = Array.isArray(key) ? key : [key];
        const deadline = Date.now() + budgetMs;
        let lastDisabled = false;
        let sawAny = false;
        while (Date.now() < deadline) {
            for (const k of keys) {
                let cands = [];
                try { cands = this.resolve(k); } catch { continue; }
                for (const sel of cands) {
                    try {
                        const loc = this.page.locator(sel).first();
                        if ((await loc.count()) === 0) continue;
                        if (!(await loc.isVisible().catch(() => false))) continue;
                        sawAny = true;
                        const state = await loc.evaluate((el) => ({
                            disabled: el.disabled === true,
                            ariaDisabled: el.getAttribute('aria-disabled') === 'true'
                        })).catch(() => ({ disabled: false, ariaDisabled: false }));
                        lastDisabled = state.disabled || state.ariaDisabled;
                        if (!lastDisabled) return { key: k, sel };
                    } catch { /* 下一个候选 */ }
                }
            }
            await this.page.waitForTimeout(200);
        }
        if (process.env.FARM_DEBUG_FILL) {
            const dump = [];
            for (const k of keys) {
                let cands = [];
                try { cands = this.resolve(k); } catch { continue; }
                for (const sel of cands) {
                    try {
                        const loc = this.page.locator(sel).first();
                        if ((await loc.count()) === 0) { dump.push({ sel, count: 0 }); continue; }
                        const info = await loc.evaluate((el) => ({
                            tag: el.tagName,
                            disabled: el.disabled === true,
                            aria: el.getAttribute('aria-disabled'),
                            html: String(el.outerHTML).slice(0, 200),
                            parent: String(el.parentElement?.outerHTML || '').slice(0, 260),
                        })).catch(() => null);
                        dump.push({ sel, visible: await loc.isVisible().catch(() => false), info });
                    } catch { dump.push({ sel, err: true }); }
                }
            }
            this.log('[debugClick] ' + JSON.stringify(dump));
        }
        // 区分「一直没出现」与「出现但 disabled」：混在一起会把「按钮被站点移走」
        // 误报成「按钮不可点」，排查方向直接跑偏（2026-12-07 实测踩过）。
        if (!sawAny) {
            // 失败时带页面快照：「等不到元素」最常见的原因是页面压根没渲染出东西
            // （客户端渲染没跑完 / 被降级成空壳 / 地区变体），只报「找不到」会把人引去改选择器。
            this.log(`[waitClickable] ${keys.join(',')} 未命中${await this.debugSnapshot()}`);
            throw new FarmError(FAILURE.SELECTOR_MISS,
                `等待出现超时: ${keys.join(',')}（${budgetMs}ms 内未找到可见元素）`, { lastDisabled });
        }
        throw new FarmError(FAILURE.ELEMENT_DISABLED,
            `元素存在但不可点: ${keys.join(',')}（等待 ${budgetMs}ms）`, { lastDisabled });
    }

    /** 环境清障：Cookie 横幅/地区提示，最多点 maxClicks 次，任何异常都不阻断 */
    async dismissOverlays(step = {}) {
        const maxClicks = Number(step.maxClicks || 2);
        const budget = Number(step.timeout || 1200);
        let clicked = 0;
        const deadline = Date.now() + budget;
        while (clicked < maxClicks && Date.now() < deadline) {
            let hit = false;
            for (const sel of (this.target.selectors?.overlayClose || SELECTORS.overlayClose || [])) {
                try {
                    const loc = this.page.locator(sel).first();
                    if ((await loc.count()) === 0) continue;
                    // 图标类关闭按钮（如 OneTrust 的 ot-close-icon）尺寸可能为 0，
                    // isVisible() 会判 false，所以这里只要求存在，点击用 force。
                    await loc.click({ force: true, timeout: 1500 }).catch(() => {});
                    clicked += 1;
                    hit = true;
                    this.log('dismissOverlays:hit', { sel });
                    break;
                } catch { /* 下一个 */ }
            }
            // 没命中不能立刻退出：弹层出现时机不稳定（实测 spotify 点完 Next 约 6 秒才弹），
            // 必须轮询到预算用完再放弃。
            if (!hit) await this.page.waitForTimeout(300);
        }
        if (!clicked) this.log('dismissOverlays:miss', { budgetMs: budget });
        return clicked;
    }

    /** 可选点击：命中即点，不命中直接放过，永不抛错 */
    async clickIfPresent(step = {}) {
        const keys = step.to ? (Array.isArray(step.to) ? step.to : [step.to]) : [];
        const timeout = step.timeout || 2500;
        const deadline = Date.now() + timeout;
        while (Date.now() < deadline) {
            for (const key of keys) {
                let candidates = [];
                try { candidates = this.resolve(key); } catch { continue; }
                for (const sel of candidates) {
                    try {
                        const loc = this.page.locator(sel).first();
                        if ((await loc.count()) > 0 && await loc.isVisible().catch(() => false)) {
                            await loc.click({ timeout: 3000 }).catch(() => {});
                            this.log('clickIfPresent:hit', { key, sel });
                            return true;
                        }
                    } catch { /* 下一个候选 */ }
                }
            }
            await this.page.waitForTimeout(200);
        }
        this.log('clickIfPresent:miss', { keys });
        return false;
    }

    /**
     * 取号 → 填号 → 等码 → 填码
     *
     * 2026-12-07 外部复核指出：原实现没有 finally 释放，只要 waitCode 超时或
     * 找不到验证码输入框就 throw，号码租约就永久挂在池里（号池泄漏）。
     * 现在用 try/finally 保证「无论成败都 release」，并把成功与否作为 ok 传下去。
     */
    async handleSms(step) {
        const sms = this.deps.sms;
        if (!sms?.acquire) throw new FarmError(FAILURE.SMS_UNAVAILABLE, '未注入 sms 适配器');
        const lease = await sms.acquire({ target: this.target.id, country: this.env.country });
        if (!lease?.msisdn) throw new FarmError(FAILURE.SMS_UNAVAILABLE, '号码池未返回号码');
        this.vars.phone = lease.msisdn;

        let ok = false;
        try {
            const found = await this.find(step.to, { timeout: 15000 });
            if (!found) throw new FarmError(FAILURE.SELECTOR_MISS, `找不到手机号输入框: ${step.to}`);
            await this.typeInto(found.el, this.vars.phone);
            const submit = await this.find('submitButton', { timeout: 6000 });
            if (submit) await this.clickEl(submit.el);

            const code = await sms.waitCode({ lease, timeoutMs: step.timeout || 180000 });
            if (!code) throw new FarmError(FAILURE.SMS_TIMEOUT, '未收到短信验证码');
            this.vars.code = code;

            const codeEl = await this.find(step.codeTo || 'codeInput', { timeout: 20000 });
            if (!codeEl) throw new FarmError(FAILURE.SELECTOR_MISS, '找不到验证码输入框');
            await this.typeInto(codeEl.el, code);
            ok = true;
            return lease;
        } finally {
            // 号池纪律：拿过就必须还。失败的租约带 ok:false 让池子判死/回收
            try { await sms.release?.(lease, { ok }); } catch (e) {
                this.log(`[sms] release 失败（租约可能残留）: ${String(e?.message || e).slice(0, 80)}`);
            }
        }
    }

    /**
     * magic-link 验证：从邮件里取验证链接并在当前浏览器上下文打开。
     * figma 实测只发「Verify your email address」链接（不含 6 位码），走 emailOtp 会一直等空。
     */
    async handleEmailLink(step) {
        const mailbox = this.deps.mailbox;
        if (!mailbox?.readLink) throw new FarmError(FAILURE.EMAIL_CODE_REQUIRED, '未注入 mailbox.readLink');
        const skew = Number(step.clockSkewMs ?? 10000);
        const sinceTs = Number(
            step.since
            || (this.vars.emailRequestedAt ? this.vars.emailRequestedAt - skew : Date.now() - (step.lookbackMs || 15 * 60 * 1000))
        );
        const res = await mailbox.readLink({
            address: this.vars.email,
            sinceTs,
            linkMatch: step.linkMatch || this.target.linkMatch || null,
            excludeIds: this.vars.emailSeenIds || [],
            timeoutMs: step.timeout || 180000,
        });
        if (!res?.link) {
            const err = new FarmError(FAILURE.EMAIL_CODE_REQUIRED, `邮箱未收到验证链接（${res?.reason || 'unknown'}）`);
            err.evidence = res?.evidence || null;
            err.reason = res?.reason || 'unknown';
            throw err;
        }
        // landOn：链接打开后的落地判据，与其他步骤共用同一套三路竞速
        // （figma 落 /files、notion 落 /onboarding，硬编码在步骤里会把同一逻辑复制两份）
        this.vars.emailLink = res.link;
        this.log(`[emailLink] 打开 ${res.link.slice(0, 110)}`);
        await this.page.goto(res.link, { waitUntil: 'domcontentloaded', timeout: step.gotoTimeout || this.deps.gotoTimeoutMs || 120000 });
        await this.page.waitForLoadState('networkidle', { timeout: 15000 }).catch(() => {});
        const landOn = step.landOn || this.target.landOn;
        if (Array.isArray(landOn) && landOn.length) {
            await this.waitVisible({
                ready: landOn,
                timeout: step.landTimeout || 45000,
                dismissOnStall: true,
            });
        }
        return res.link;
    }

    /** 找分格验证码输入框组：id 形如 <prefix>-0 … <prefix>-N，必须凑齐 count 个可见框 */
    /** 发码动作之前打点：记录时刻 + 快照邮箱里已有邮件的 id，供 readCode 过滤旧信 */
    async markEmailRequested() {
        this.vars.emailRequestedAt = Date.now();
        this.vars.emailSeenIds = [];
        if (this.deps.mailbox?.snapshot) {
            try {
                this.vars.emailSeenIds = await this.deps.mailbox.snapshot({ address: this.vars.email });
            } catch { /* 快照失败不阻断，只是少一层去重 */ }
        }
        this.log(`[requestsEmail] ${this.vars.email} at=${this.vars.emailRequestedAt} seen=${this.vars.emailSeenIds.length}`);
    }

    /**
     * 找分格验证码的 input。
     * prefix 模式：按 `#<prefix>-0 …` 逐个找（微软 outlook 实测 #codeEntry-0…5）。
     * prefix 为空（perplexity 实测）：格子没有 id/name/autocomplete，只能按「可见 + maxLength===1」兜底，
     *   取前 count 个；不足 count 个视为没渲染出来。
     */
    async findCodeCells(prefix, count) {
        const out = [];
        if (!prefix) {
            const all = await this.page.$$('input').catch(() => []);
            for (const h of all) {
                const ok = await h.evaluate((n) => {
                    const r = n.getBoundingClientRect();
                    return r.width > 2 && r.height > 2 && n.maxLength === 1 && n.disabled !== true && n.getAttribute('aria-hidden') !== 'true';
                }).catch(() => false);
                if (ok) out.push(h);
                if (out.length === count) break;
            }
            return out.length === count ? out : null;
        }
        for (let i = 0; i < count; i += 1) {
            const sel = `input[id="${prefix}-${i}"]`;
            const handle = await this.page.waitForSelector(sel, { state: 'visible', timeout: i === 0 ? 12000 : 2000 }).catch(() => null);
            if (!handle) { out.length = 0; break; }
            const usable = await handle.evaluate((n) => n.getAttribute('aria-hidden') !== 'true' && n.disabled !== true).catch(() => false);
            if (!usable) { out.length = 0; break; }
            out.push(handle);
        }
        return out.length === count ? out : null;
    }

    /**
     * 自动跳焦模式填码（perplexity 实测）：focus 第一格后用 page.keyboard.type 整串，
     * 站点自己把字符分到各格并自动提交。逐格 click+type 在它上面会稳定丢第一位（三次复现），
     * 且 Confirm 按钮始终 disabled（受控组件 state 未更新），但六格满后站点已自动校验跳转。
     * 所以这个模式的成功判据不是「Confirm 可点」而是「弹层消失 / URL 变化」。
     */
    async fillCodeAutoAdvance(cells, code) {
        await this.page.waitForTimeout(1500); // 等弹层动画结束，否则第一个字符被吃掉
        await cells[0].focus();
        await this.page.waitForTimeout(300);
        await this.page.keyboard.type(String(code), { delay: 90 });
        await this.page.waitForTimeout(300);
        const readback = [];
        for (const c of cells) readback.push(String(await c.inputValue().catch(() => '')).trim());
        return readback.join('');
    }

    /** 逐格填码：分格输入对 React 受控组件要求逐框派发 input 事件，整串塞进去会被截断 */
    async fillCodeCells(cells, code) {
        const chars = Array.from(String(code));
        for (let i = 0; i < cells.length && i < chars.length; i += 1) {
            await cells[i].click({ timeout: 4000 }).catch(() => {});
            await cells[i].type(chars[i], { delay: 40 }).catch(async () => {
                await this.setInputValue(cells[i], chars[i]);
            });
            await this.page.waitForTimeout(60);
        }
        // 回读校验：分格框常在键入后自动跳焦，逐格 click 可能与自动跳焦打架导致某格没进 React state。
        // 不回读就会出现「以为填了 6 位、其实只有 5 位」，下游报的是密码框超时，方向完全跑偏。
        await this.page.waitForTimeout(150);
        const readback = [];
        for (const c of cells) readback.push(String(await c.inputValue().catch(() => '')).trim());
        const got = readback.join('');
        if (got !== chars.slice(0, cells.length).join('')) {
            this.log(`[emailOtp] 分格回读不符：期望 ${code} 实际 "${got}"，逐格重填`);
            for (let i = 0; i < cells.length; i += 1) {
                await this.setInputValue(cells[i], chars[i] ?? '').catch(() => {});
                await this.page.waitForTimeout(40);
            }
            const again = [];
            for (const c of cells) again.push(String(await c.inputValue().catch(() => '')).trim());
            this.log(`[emailOtp] 重填后回读: "${again.join('')}"`);
        } else {
            this.log(`[emailOtp] 已按分格填入并回读确认 ${got.length} 位`);
        }
    }

    /**
     * 热接管：把挑战交给人工，但保持当前页签与出口不关。
     * 判定链：挑战消失 → 自动重试一次提交 → 只认非挑战类 2xx 业务回执。
     */
    async handoffToHuman(step) {
        const handoff = this.deps.handoff;
        // 把人叫过来：窗口不置前，人工很容易错过（实测有一单 300s TTL 全程没人动）
        try { await this.page.bringToFront(); } catch { /* 无头环境忽略 */ }
        // 接管期间重新挂回执监听：click 阶段的监听已经卸掉了，
        // 而人工过完挑战后触发的那次提交才是要认的证据。
        const posts = [];
        const onResponse = (res) => {
            try {
                const req = res.request();
                if (req.method() !== 'POST') return;
                posts.push({ url: String(res.url()).slice(0, 140), status: res.status() });
            } catch { /* 忽略 */ }
        };
        try { this.page.on('response', onResponse); } catch { /* 忽略 */ }

        let result;
        try {
            result = await handoff.awaitHuman({
                meta: {
                    jobId: this.vars.jobId || '',
                    targetId: this.target.id,
                    country: this.env?.country || '',
                    profileId: this.vars.profileId || '',
                    email: this.vars.email,
                    exitProxy: this.vars.exitProxy || '',
                    url: this.page.url(),
                    challengeType: this.target.captcha,
                },
                isChallengePresent: async () => Boolean(await this.find('captchaFrames', { timeout: 800 })),
                retrySubmit: step.handoffRetrySubmit
                    ? async () => {
                        const btn = await this.find(step.handoffRetrySubmit, { timeout: 8000 });
                        if (btn) await this.clickEl(btn.el);
                    }
                    : null,
                hasSuccessReceipt: async () => handoff.isBusinessReceipt(posts),
            });
        } finally {
            try { this.page.off('response', onResponse); } catch { /* 忽略 */ }
        }

        if (!result?.resumed) {
            throw new FarmError(FAILURE.CAPTCHA_BLOCKED, `人工接管未完成（${result?.evidence || 'unknown'}）`);
        }
        return result;
    }

    /** 从邮箱读验证码 */
    async handleEmailOtp(step) {
        // 条件执行：站点可能「有验证码」也可能「提交后直接进工作区」，由前一个 waitAny 的分支决定
        if (step.onlyIfWaitAny && this.vars.lastWaitAny !== step.onlyIfWaitAny) {
            this.log(`[emailOtp] 跳过：上一处等待命中 ${this.vars.lastWaitAny || '(无)'}，不是 ${step.onlyIfWaitAny}`);
            return null;
        }
        const mailbox = this.deps.mailbox;
        if (!mailbox?.readCode) throw new FarmError(FAILURE.EMAIL_CODE_REQUIRED, '未注入 mailbox 适配器');
        // sinceTs 三档回退：步骤显式 since > (发码点击时刻 - 时钟冗余) > 回溯窗口起点。
        // 减冗余是因为本机与边缘节点时钟有秒级偏差，且站点可能秒发信；
        // 缺了 sinceTs，适配器默认取 Date.now()，会把已到达的信全部过滤掉。
        const skew = Number(step.clockSkewMs ?? 10000);
        const sinceTs = Number(
            step.since
            || (this.vars.emailRequestedAt ? this.vars.emailRequestedAt - skew : Date.now() - (step.lookbackMs || 15 * 60 * 1000))
        );
        const excludeIds = this.vars.emailSeenIds || [];
        this.log(`[emailOtp] ${this.vars.email} sinceTs=${sinceTs} exclude=${excludeIds.length}`);
        const res = await mailbox.readCode({
            address: this.vars.email,
            sinceTs,
            matcher: step.matcher || null,
            excludeIds,
            fromMatch: step.fromMatch ? new RegExp(step.fromMatch, 'i') : null,
            timeoutMs: step.timeout || 120000
        });
        const code = typeof res === 'string' ? res : res?.code;
        if (!code) {
            const err = new FarmError(FAILURE.EMAIL_CODE_REQUIRED, `邮箱未收到验证码（${res?.reason || 'unknown'}）`);
            // 把证据带出去：池子靠它区分「链路异常 / 有信没提出码 / 真没收到信」，避免误判死亡
            err.evidence = res?.evidence || null;
            err.reason = res?.reason || 'unknown';
            throw err;
        }
        this.vars.code = code;

        // 两种输入形态都要支持：
        //  ① 单个 6 位框（figma/notion 那一类）
        //  ② 分格输入：微软实测是 #codeEntry-0 … #codeEntry-5 六个独立 input，
        //     往第一个框里塞整串码会被截成一位。
        const single = await this.find(step.codeTo || 'emailCodeInput', { timeout: 8000 });
        if (single) {
            await this.typeInto(single.el, code);
            return code;
        }
        // cellPrefix: null/'' → 无前缀模式（perplexity 这类格子没 id 的站）
        // cellMode: 'auto-advance' → focus 第一格后整串 type，靠站点自动跳焦
        const prefix = step.cellPrefix === undefined ? 'codeEntry' : step.cellPrefix;
        const cells = await this.findCodeCells(prefix, code.length);
        if (cells) {
            if (step.cellMode === 'auto-advance') {
                const got = await this.fillCodeAutoAdvance(cells, code);
                if (got !== String(code).slice(0, cells.length)) {
                    this.log(`[emailOtp] 自动跳焦回读不符：期望 ${code} 实际 "${got}"，重试一次`);
                    for (const c of cells) await c.fill('').catch(() => {});
                    const got2 = await this.fillCodeAutoAdvance(cells, code);
                    if (got2 !== String(code).slice(0, cells.length)) {
                        throw new FarmError(FAILURE.SELECTOR_MISS, `分格填码回读不符：期望 ${code} 实际 "${got2}"`);
                    }
                }
                return code;
            }
            await this.fillCodeCells(cells, code);
            return code;
        }
        throw new FarmError(FAILURE.SELECTOR_MISS, '找不到邮箱验证码输入框（单框与分格都没命中）');
    }
}

export default { FlowRunner, FarmError, FAILURE, classifyError };
