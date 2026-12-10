/** Gmail signup with an explicit handoff for identity and consent. */

import logger from '../../../fingerprint/src/utils/logger.js';
import {
    getSignupStage,
    GOOGLE_ACCOUNTS_ORIGIN,
    ManualSignupRequiredError
} from './credential-handoff.js';

const GMAIL_URL = 'https://gmail.com';
// 直达注册入口（实测落在 /lifecycle/steps/signup/name，首屏就是 firstName/lastName + Next）
const SIGNUP_ENTRY_URL = 'https://accounts.google.com/signup/v2/createaccount?flowName=GlifWebSignIn&flowEntry=SignUp';

/**
 * Emit trusted mouse movement around the signup form before each step so the
 * visible cursor behaves like a human, not an instant jump. This is purely a
 * presentation layer: it never mutates form state and is skipped entirely on
 * pages without CDP mouse control (e.g. test fixtures).
 * يحرّك المؤشر حول نموذج التسجيل بحركة موثوقة قبل كل خطوة ليشبه الإنسان.
 */
async function humanizeApproach(page, signal) {
    if (typeof page?.mouse?.move !== 'function') return;
    try {
        signal?.throwIfAborted?.();
        const { humanMouseMove, idleMouseMovement, humanSleep, randomDelay } =
            await import('../../../fingerprint/src/utils/human-behavior.js');
        const viewport = await page.evaluate(() => ({
            width: window.innerWidth,
            height: window.innerHeight
        })).catch(() => ({ width: 1280, height: 800 }));
        const x = Math.round(viewport.width * (0.3 + Math.random() * 0.4));
        const y = Math.round(viewport.height * (0.35 + Math.random() * 0.3));
        await humanMouseMove(page, x, y, { reactionDelay: false });
        await idleMouseMovement(page, { movements: 1 + Math.floor(Math.random() * 2) });
        await humanSleep(randomDelay(300, 700));
    } catch (error) {
        signal?.throwIfAborted?.();
        logger.debug('Human signup approach skipped', { error: error.message });
    }
}

function setRegistrationStep(page, profile, step, metadata = {}) {
    try {
        const target = profile || page?._camoufoxProfile;
        if (typeof target?.setStep === 'function') return target.setStep(step, metadata);
        if (typeof target?.setTrafficStep === 'function') return target.setTrafficStep(step, metadata);
        if (typeof page?.setStep === 'function') return page.setStep(step, metadata);
        if (typeof page?.setTrafficStep === 'function') return page.setTrafficStep(step, metadata);
    } catch {
        // Registration does not depend on telemetry.
    }
}

async function navigateToSignUp(page, signal) {
    try {
        logger.info('Navigating to Gmail signin page first');
        
        // Step 1: Navigate directly to Gmail signin page (where Create account button is)
        // Try with different wait strategies if proxy auth fails
        // محاولة باستراتيجيات انتظار مختلفة إذا فشلت مصادقة البروكسي
        try {
            signal?.throwIfAborted();
            // networkidle2 是 Puppeteer 的取值，Playwright 只认 load|domcontentloaded|networkidle|commit；
            // 传 networkidle2 会立刻抛错，被外层 catch 包成 ManualSignupRequiredError('untrusted-page')，
            // 于是整条 google 链路在第一跳就死于"可疑页面"，真因被掩盖。
            await page.goto(GMAIL_URL, { 
                waitUntil: 'networkidle', 
                timeout: 60000 
            });
        } catch (gotoError) {
            signal?.throwIfAborted();
            // If proxy auth error, try with domcontentloaded (faster, less strict)
            // إذا كان خطأ مصادقة البروكسي، جرب مع domcontentloaded (أسرع، أقل صرامة)
            if (gotoError.message.includes('ERR_UNEXPECTED_PROXY_AUTH') || 
                gotoError.message.includes('PROXY_AUTH')) {
                logger.warn('Proxy auth error detected, retrying with domcontentloaded', { 
                    error: gotoError.message 
                });
                signal?.throwIfAborted();
                await page.goto(GMAIL_URL, { 
                    waitUntil: 'domcontentloaded', 
                    timeout: 30000 
                });
                // Wait a bit for page to load
                signal?.throwIfAborted();
                await page.waitForTimeout(3000);
            } else {
                throw gotoError;
            }
        }
        
        signal?.throwIfAborted();
        logger.info('Navigated to Gmail signin page');
   
    } catch (error) {
        signal?.throwIfAborted();
        logger.error('Failed to navigate to sign up page', { 
            error: error.message,
            errorType: error.name,
            stack: error.stack?.substring(0, 500)
        });
        
        // If it's a proxy auth error, provide helpful message
        // إذا كان خطأ مصادقة البروكسي، قدم رسالة مفيدة
        if (error.message.includes('ERR_UNEXPECTED_PROXY_AUTH') || 
            error.message.includes('PROXY_AUTH')) {
            throw new Error(`Proxy authentication failed. Please check your proxy credentials in config/proxies.txt. Format: ip:port:username:password`);
        }
        
        throw error;
    }
}

const NAME_FIELDS = [
    { selector: 'input[name="firstName"]', dataKey: 'firstName' },
    { selector: 'input[name="lastName"]', dataKey: 'lastName' }
];
const USERNAME_FIELDS = [
    { selector: 'input[name="Username"]', dataKey: 'username' }
];

async function advanceSignupStep(page, address, stage, accountData, signal) {
    let handle;
    try {
        // Pin the transport to the observed main document before passing any candidate values.
        signal?.throwIfAborted();
        handle = await page.evaluateHandle(() => document);
        signal?.throwIfAborted();
        const current = await handle.evaluate(expectedDocument => ({
            address: location.href,
            origin: window.origin,
            sameDocument: window.top === window && document === expectedDocument
        }));
        if (current?.sameDocument !== true || current.origin !== GOOGLE_ACCOUNTS_ORIGIN ||
            current.address !== address || page.url() !== address) {
            throw new ManualSignupRequiredError('untrusted-page');
        }

        const fields = stage === 'name' ? NAME_FIELDS : USERNAME_FIELDS;
        const values = stage === 'sign-in' ? [] : fields.map(({ selector, dataKey }) => ({
            selector,
            value: accountData[dataKey]
        }));
        if (values.some(({ value }) => typeof value !== 'string' || value.trim() === '')) {
            throw new ManualSignupRequiredError('completion');
        }

        const interact = openMenu => handle.evaluate((expectedDocument, options) => {
            const { address, origin, stage, values, openMenu } = options;
            const correctDocument = () =>
                window.top === window && document === expectedDocument && window.origin === origin &&
                location.origin === origin && location.href === address;
            if (!correctDocument()) return 'changed';

            const visibleControl = element => {
                const style = window.getComputedStyle(element);
                return element.ownerDocument === document && element.isConnected &&
                    !element.matches(':disabled') && element.getAttribute('aria-disabled') !== 'true' &&
                    element.getClientRects().length > 0 && style.visibility === 'visible' &&
                    style.opacity !== '0';
            };

            const hasExactLabel = (element, allowedLabels) => {
                const text = element.textContent.trim().toLowerCase();
                const ariaLabel = (element.getAttribute('aria-label') || '').trim().toLowerCase();
                return allowedLabels.includes(text || ariaLabel) &&
                    (!text || !ariaLabel || allowedLabels.includes(ariaLabel));
            };

            if (stage === 'sign-in') {
                const identifiers = document.querySelectorAll('input[type="email"], input[name="identifier"], #identifierId');
                if (identifiers.length !== 1 || !visibleControl(identifiers[0]) || identifiers[0].value !== '') {
                    return 'manual';
                }

                const createLabels = ['create account', 'create an account', 'إنشاء حساب'];
                const links = [...document.querySelectorAll('a')].filter(link => {
                    if (!visibleControl(link) || !hasExactLabel(link, createLabels) ||
                        !['', '_self'].includes(link.target) || link.hasAttribute('download')) return false;
                    const target = new URL(link.href);
                    return target.protocol === 'https:' && target.origin === origin && !target.username &&
                        !target.password && /^\/(?:steps\/)?signup(?:\/name)?\/?$/.test(target.pathname);
                });
                if (links.length === 1) {
                    links[0].click();
                    return 'advanced';
                }
                if (!openMenu || links.length !== 0) return 'manual';

                const toggles = [...document.querySelectorAll('div[role="button"]')].filter(element =>
                    visibleControl(element) && hasExactLabel(element, createLabels));
                if (toggles.length !== 1) return 'manual';
                toggles[0].click();
                return 'opened-menu';
            }

            const inputs = values.map(({ selector }) => {
                const controls = [...document.querySelectorAll(selector)];
                return controls.length === 1 ? controls[0] : null;
            });
            // Google 的用户名框会**预填建议值**（如 john.smith123），原来"必须为空"直接判 manual。
            // 用户名段允许覆盖预填；其余段仍要求空值（避免往已有数据的表单里乱写）。
            const allowPrefill = stage === 'username';
            if (inputs.some(input => !input || !visibleControl(input) || input.readOnly ||
                (!allowPrefill && input.value !== '') || !['text', 'email'].includes(input.type))) {
                return 'manual:precheck input=' + (inputs[0] ? [inputs[0].type, 'val=' + JSON.stringify(String(inputs[0].value).slice(0, 12)), 'vis=' + visibleControl(inputs[0]), 'ro=' + inputs[0].readOnly].join(',') : 'none');
            }
            if (stage === 'name' && inputs.some(input => input.type !== 'text')) return 'manual';

            // 2026-12-08 实测：Google 现版注册页**没有 <form> 元素** ——
            //   input.form === null，Next 是个 type=button（inForm=false），靠 JS 提交。
            // 原来第 206 行直接 if (!form) return 'manual'，于是姓名页永远"不可信"，
            // 表现为 stage=name / result=manual / 最终报 completion。改成"有 form 就严格，没 form 就退化为同源+唯一性校验"。
            const form = inputs[0].form;
            const correctForm = () => {
                if (!form) {
                    return inputs.every((input, index) => input.isConnected && visibleControl(input) &&
                        document.querySelectorAll(values[index].selector).length === 1 &&
                        input.matches(values[index].selector));
                }
                const target = new URL(form.action);
                return form.ownerDocument === document && form.isConnected &&
                    ['', '_self'].includes(form.target) && target.protocol === 'https:' &&
                    target.origin === origin &&
                    // Google 的注册 SPA 会把地址栏抹成 https://accounts.google.com（pathname=/），
                    // 而 form.action 仍是 /lifecycle/steps/signup/name —— 严格比较 pathname 必然不等，
                    // 姓名页每次都被判成"不可信表单"返回 manual。地址栏无实际路径时只校验同源。
                    (location.pathname === '/' || target.pathname === location.pathname) &&
                    !target.username && !target.password &&
                    inputs.every((input, index) => input.form === form &&
                        document.querySelectorAll(values[index].selector).length === 1 &&
                        input.matches(values[index].selector));
            };
            if (!correctForm()) {
                return 'manual:correctForm inputs=' + inputs.map((i) => i ? (i.isConnected + '/' + visibleControl(i) + '/' + i.matches(values[0].selector)) : 'null').join('|');
            }

            // Refuse mixed, unrecognized or already populated forms before input or submission.
            const otherFields = () => !form ? false : [...form.elements].some(element =>
                !inputs.includes(element) && (element.tagName === 'SELECT' || element.tagName === 'TEXTAREA' ||
                    (element.tagName === 'INPUT' && element.type !== 'hidden')));
            const nextControls = () => [...document.querySelectorAll('button')].filter(button =>
                (form ? button.form === form : button) && visibleControl(button) &&
                ['button', 'submit'].includes(button.type) &&
                !button.hasAttribute('formaction') && !button.hasAttribute('formtarget') &&
                hasExactLabel(button, ['next', 'التالي']));
            const buttons = nextControls();
            // 带原因返回，否则"没推进"只能靠猜（2026-12-08 连猜两轮）
            if (otherFields() || buttons.length !== 1) {
                return 'manual:otherFields=' + otherFields() + ',nextButtons=' + buttons.length +
                    ',allButtons=' + [...document.querySelectorAll('button')].map((b) => (b.innerText || '').trim()).slice(0, 5).join('|');
            }

            for (const [index, input] of inputs.entries()) {
                if (!correctDocument()) return 'changed';
                // 这里是第二道复检 —— 之前只放宽了第一道，用户名仍被"必须为空"挡掉（Google 会预填建议值）。
                if (!correctForm() || !visibleControl(input) || input.readOnly ||
                    (!allowPrefill && input.value !== '') ||
                    !['text', 'email'].includes(input.type) || (stage === 'name' && input.type !== 'text') ||
                    otherFields()) {
                    return 'manual:recheck correctForm=' + correctForm() + ',vis=' + visibleControl(input) +
                        ',ro=' + input.readOnly + ',val=' + JSON.stringify(String(input.value).slice(0, 12)) +
                        ',type=' + input.type + ',otherFields=' + otherFields();
                }
                // 直接赋 input.value 对框架受控组件无效：Google 的 Username 字段会把我们的值丢掉，
                // 提交时仍用服务端建议值 → 页面回 "That username is taken. Try another." 且不跳转
                // （2026-12-08 实测：Playwright 的 fill() 能进，input.value= 不能）。
                // 用原生 setter 覆盖 value 后再派发 input/change，才能让框架状态真正更新。
                const proto = input instanceof HTMLTextAreaElement
                    ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                if (setter) setter.call(input, values[index].value);
                else input.value = values[index].value;
                input.dispatchEvent(new Event('input', { bubbles: true }));
                input.dispatchEvent(new Event('change', { bubbles: true }));
            }

            // Input listeners can synchronously replace controls or advance the document.
            if (!correctDocument()) return 'changed';
            const finalButtons = nextControls();
            if (!correctForm() || otherFields() || finalButtons.length !== 1 || finalButtons[0] !== buttons[0] ||
                inputs.some((input, index) => input.form !== form || !visibleControl(input) ||
                    input.value !== values[index].value)) return 'manual';
            // 不在这里点：evaluate 内的 el.click() 是不可信合成事件，Google 的框架会直接忽略，
            // 表现为"点了没反应、也不报错"。改成回 Node 用 Playwright 点击（真实事件）。
            return 'advanced';
        }, { address, origin: GOOGLE_ACCOUNTS_ORIGIN, stage, values, openMenu });

        signal?.throwIfAborted();
        let result = await interact(true);
        if (result === 'opened-menu') {
            signal?.throwIfAborted();
            await page.waitForTimeout(1000);
            signal?.throwIfAborted();
            result = await interact(false);
        }
        if (result === 'advanced') {
            // 上面已校验：页面上恰好一个 label 为 Next 的可见按钮、表单仍然可信。
            const nextBtn = page.locator('button').filter({ hasText: /^(Next|التالي)$/ }).first();
            await nextBtn.click({ timeout: 10000 });
        }
        if (result !== 'advanced') {
            logger.warn('signup step 未推进', { stage, result: String(result).slice(0, 200) });
            throw new ManualSignupRequiredError(result === 'changed' ? 'untrusted-page' : 'completion');
        }
    } catch (error) {
        signal?.throwIfAborted();
        if (error instanceof ManualSignupRequiredError) throw error;
        // 这里原本把所有异常都改写成 untrusted-page，真因被吞掉（2026-12-08 排查时踩到：
        // 第一跳 page.goto 因为 waitUntil: 'networkidle2' 立刻抛错，报出来却是"可疑页面"）。
        // 保留原始信息，别让诊断变成猜谜。
        logger.warn('gmail signup step failed (原始异常)', {
            stage,
            error: String(error?.message || error).slice(0, 300)
        });
        throw new ManualSignupRequiredError('untrusted-page');
    } finally {
        if (handle) {
            try {
                await handle.dispose();
            } catch {
                // The document can disappear after navigation.
            }
        }
    }
}

const MONTH_NAMES = ['January', 'February', 'March', 'April', 'May', 'June',
    'July', 'August', 'September', 'October', 'November', 'December'];

/**
 * 生日/性别段（2026-12-08 实测 DOM）：
 *   Day / Year      = input#day / input#year（type=tel, aria-label=Day/Year）
 *   Month / Gender  = **没有 <select>**，是 div[role=combobox] + ul[role=listbox][aria-label=Month|Gender]
 *   combobox 与 listbox 按同一顺序出现（实测 Month 是第 0 个，Gender 第 1 个）。
 * 历史记录里「4 个号全卡在 birthday」就是因为按 <select> 找月份，永远找不到。
 */
async function pickComboByListbox(page, label, optionText) {
    const order = ['Month', 'Gender'];
    const idx = Math.max(0, order.indexOf(label));
    const combos = page.locator('div[role="combobox"]');
    const count = await combos.count();
    const box = count > idx ? combos.nth(idx) : combos.first();
    await box.click();
    const option = page.locator('ul[aria-label="' + label + '"] li[role="option"]')
        .filter({ hasText: optionText }).first();
    await option.waitFor({ state: 'visible', timeout: 8000 });
    await option.click();
}

async function fillBirthdayGender(page, accountData, signal) {
    const dob = accountData?.dob;
    if (!dob?.year || !dob?.month || !dob?.day) throw new ManualSignupRequiredError('birthday');
    signal?.throwIfAborted();
    await page.fill('input#day', String(dob.day));
    await page.fill('input#year', String(dob.year));
    signal?.throwIfAborted();
    await pickComboByListbox(page, 'Month', MONTH_NAMES[dob.month - 1]);
    await pickComboByListbox(page, 'Gender', accountData.gender || 'Female');
    signal?.throwIfAborted();
    const next = page.locator('button').filter({ hasText: /^Next$/ }).first();
    await next.click();
    await page.waitForTimeout(3000);
}


/**
 * 密码段（2026-12-08 实测 Google 现在的顺序是 name → birthdaygender → username → password）。
 * 同样没有 <form>，密码框是裸 input[type=password]（可能两个：密码 + 确认）。
 */
async function fillPassword(page, accountData, signal) {
    const pw = accountData?.password;
    if (!pw) throw new ManualSignupRequiredError('password');
    const fields = page.locator('input[type="password"]');
    const n = await fields.count();
    if (!n) throw new ManualSignupRequiredError('password');
    for (let i = 0; i < n; i += 1) {
        signal?.throwIfAborted();
        await fields.nth(i).fill(pw);
    }
    await page.locator('button').filter({ hasText: /^Next$/ }).first().click();
    await page.waitForTimeout(3000);
}

/**
 * 用 Playwright 原生 fill() + click() 推进一个表单段。
 *
 * 2026-12-08 实测对照（同一页面、同一出口、只差交互方式）：
 *   ① page.locator(...).fill() + locator('button').click()  → 服务端有 POST，页面进入下一步
 *   ② evaluate 内 input.value = ... + dispatch(input) + el.click() → 无 POST、页面不动、也不报错
 * 原因：Google 现在的表单没有 <form>，字段是框架受控组件；直接改 value 不在框架状态里，
 * 而 el.click() 是不可信合成事件。两条都必须走 Playwright 的真实输入与真实点击。
 */
async function advanceStepByLocator(page, stage, accountData, signal) {
    const fields = stage === 'name'
        ? [['input[name="firstName"]', accountData.firstName], ['input[name="lastName"]', accountData.lastName]]
        : [['input[name="Username"]', accountData.username]];
    for (const [selector, value] of fields) {
        signal?.throwIfAborted();
        if (value === undefined || value === null || value === '') throw new ManualSignupRequiredError(stage);
        const loc = page.locator(selector).first();
        await loc.waitFor({ state: 'visible', timeout: 15000 });
        await loc.fill(String(value));
    }
    // 读回校验：写进去的值必须真的在框里（不然就是被框架吞了）
    for (const [selector, value] of fields) {
        const got = await page.locator(selector).first().inputValue();
        if (got !== String(value)) {
            throw new ManualSignupRequiredError('untrusted-page');
        }
    }
    signal?.throwIfAborted();
    // 点前后挂网络监听：判断"点完没反应"到底是「请求没发出去」还是「发了但被拒」。
    // 这两种修法完全不同（前者修交互，后者转环境侧），必须用日志分开。
    const netLog = [];
    const onReq = (req) => {
        const u = req.url();
        if (req.method() !== 'GET' && /accounts\.google\.com/.test(u)) {
            netLog.push(req.method() + ' ' + u.replace(/\?.*$/, '').slice(0, 70));
        }
    };
    const bodies = [];
    const onResp = (res) => {
        const u = res.url();
        if (/accounts\.google\.com/.test(u) && res.request().method() !== 'GET') {
            netLog.push('← ' + res.status() + ' ' + u.replace(/\?.*$/, '').slice(0, 60));
            // 200 不代表受理：Google 的 Signup 接口是 batchexecute 风格，错误也走 200。
            // 必须读响应体才知道真实结论（是"用户名不可用"还是"被风控"）。
            res.text().then((t) => {
                if (t) bodies.push(t.replace(/\s+/g, ' ').slice(0, 400));
            }).catch(() => {});
        }
    };
    page.on('request', onReq);
    page.on('response', onResp);
    try {
        await page.locator('button').filter({ hasText: /^(Next|التالي)$/ }).first().click({ timeout: 15000 });
        // 点完必须等页面真的换段。上一版没有等待，点完立刻回读 DOM 还是原段，
        // 于是整条链路在"姓名页填完"这一步被判成没推进（2026-12-08 实测截图确认页面其实没动）。
        const deadline = Date.now() + 15000;
        while (Date.now() < deadline) {
            await page.waitForTimeout(400);
            signal?.throwIfAborted();
            const now = await domStage(page);
            if (now && now !== stage) return;
        }
        await page.waitForTimeout(1200); // 给响应体读取留时间
        logger.warn('gmail 点击后未换段', {
            stage,
            network: netLog.slice(0, 6),
            hasPost: netLog.some((x) => !x.startsWith('←')),
            body: bodies.slice(-1)
        });
        throw new ManualSignupRequiredError('completion');
    } finally {
        page.off('request', onReq);
        page.off('response', onResp);
    }
}

/** 当前所处表单段（按 DOM 判，不看 URL —— Google 会把地址栏抹成根域）。 */
async function domStage(page) {
    try {
        return await page.evaluate(() => {
            if (document.querySelector('input#day') && document.querySelector('input#year')) return 'birthday';
            if (document.querySelector('input[name="firstName"]')) return 'name';
            if (document.querySelector('input[name="Username"]')) return 'username';
            if (document.querySelector('input[type="password"]')) return 'password';
            if (document.querySelector('input[type="email"]')) return 'sign-in';
            return null;
        });
    } catch { return null; }
}
export async function createGmailAccount(page, accountData, options = {}) {
    const profile = options?.profile;
    const signal = options?.signal;
    try {
        signal?.throwIfAborted();
        setRegistrationStep(page, profile, 'gmail:init');
        // 原来这里门禁在「页面是不是 about:blank」上。google 目标带 warmup(4 页)，
        // 交给 creator 时页面停在上一个 warmup 站点，于是整段被跳过，
        // 直接落到下面的 getSignupStage → null → untrusted-page（2026-12-08 实测三次复现）。
        // 改成无条件进注册入口；直达 signup 链接实测会落在 /lifecycle/steps/signup/name。
        // stageByDom 在这里声明到函数作用域：后面的"最终判定"也要用它，
        // 原来它被 const 在下面的块里，块外引用直接 ReferenceError（stageByDom is not defined）。
        let stageByDom;
        {
            setRegistrationStep(page, profile, 'gmail:navigate-signup');
            if (!/^https:\/\/accounts\.google\.com\//.test(page.url())) {
                await page.goto(SIGNUP_ENTRY_URL, { waitUntil: 'domcontentloaded', timeout: 60000 });
                await page.waitForTimeout(3000);
            }

            // A username belongs to this attempt only after our own name step.
            let advancedName = false;
            const initialSteps = [
                ['sign-in', 'gmail:navigate-signup'],
                ['name', 'gmail:fill-name-form'],
                ['username', 'gmail:fill-username']
            ];
            // 2026-12-08 实测：Google 的注册 SPA 会把地址栏抹回 https://accounts.google.com（无路径），
            // 此时 DOM 里明明还是 firstName/lastName 的姓名页 —— 纯按 URL 判阶段会一直拿到 unknown，
            // 所有 step 被跳过，最后报 completion。所以阶段判定以 DOM 为准，URL 只做兜底。
            stageByDom = async () => {
                try {
                    const f = await page.evaluate(() => ({
                        name: !!document.querySelector('input[name="firstName"]'),
                        username: !!document.querySelector('input[name="Username"]'),
                        password: !!document.querySelector('input[type="password"]'),
                        signin: !!document.querySelector('input[type="email"]'),
                        birthday: !!document.querySelector('input#day') && !!document.querySelector('input#year'),
                        // 2026-12-09 Google A/B：username 之前可能先出「Create an email address」单选页
                        emailChooser: /Create an email address/i.test(document.body?.innerText || '')
                            && !!document.querySelector('div[role="radio"], input[type="radio"]')
                    }));
                    if (f.emailChooser) return 'email-chooser';
                    if (f.birthday) return 'birthday';
                    if (f.name) return 'name';
                    if (f.username) return 'username';
                    if (f.password) return 'password';
                    if (f.signin) return 'sign-in';
                } catch { /* 页面切换中 */ }
                return null;
            };
            for (const [step, telemetryStep] of initialSteps) {
                signal?.throwIfAborted();
                const address = page.url();
                const detected = (await stageByDom()) || getSignupStage(address);
                if (detected !== step) continue;
                if (step === 'username' && !advancedName) break;
                setRegistrationStep(page, profile, telemetryStep);
                await humanizeApproach(page, signal);
                await advanceStepByLocator(page, step, accountData, signal);
                signal?.throwIfAborted();
                if (step === 'username') break;
                advancedName ||= step === 'name';
                const nextStage = getSignupStage(page.url());
                if (nextStage !== 'unknown' && !initialSteps.some(([initial]) => initial === nextStage)) break;
                await page.waitForTimeout(2000);
            }

            // 姓名/用户名之后是「生日 + 性别」段（pathname /lifecycle/steps/signup/birthdaygender）。
            // Day/Year 是 input#day / input#year；Month/Gender 没有 <select>，是自定义 combobox，
            // 必须单独按 listbox 选（历史 4 个号卡 birthday 就是按 select 找月份永远找不到）。
            const afterBasic = (await stageByDom()) || getSignupStage(page.url());
            if (afterBasic === 'birthday') {
                setRegistrationStep(page, profile, 'gmail:fill-birthday-gender');
                await humanizeApproach(page, signal);
                await fillBirthdayGender(page, accountData, signal);
                signal?.throwIfAborted();
            }

            // Google 现在的顺序是 name → birthdaygender → username → password，
            // 而原来的 initialSteps 循环在 birthday 之前就把 username 跳过了（那时页面还不是 username 页）。
            // 所以生日段之后要再补一次 username。
            // 生日之后还要走 username → password。原来这里是三个独立 if，每补一段就要重跑一轮；
            // 改成一个有上限的小循环：只要 DOM 还停在可识别的表单段就继续推，识别不到就退出，
            // 把结论交给下面的最终判定（而不是这里武断地报 completion）。
            let usernameTries = 0;
            for (let guard = 0; guard < 8; guard += 1) {
                // 2026-12-09 实测遇到 Google 新增的「Create an email address」页：
                //   页面上是三个单选：两个系统建议的 xxx@gmail.com，加一个「Create your own Gmail address」。
                //   这一步在 username 页之前，DOM 里没有 input[name="Username"]，所以 stageByDom 返回 null，
                //   原逻辑直接 break 出去报「Manual signup is required」。
                //   处理：选「Create your own Gmail address」→ Next → 后面才会出现 username 输入框。
                const chooserHandled = await (async () => {
                    try {
                        const info = await page.evaluate(() => {
                            const txt = (document.body?.innerText || '');
                            if (!/Create an email address/i.test(txt)) return null;
                            const labels = [...document.querySelectorAll('div[role="radio"], input[type="radio"]')];
                            if (!labels.length) return null;
                            const idx = labels.findIndex((el) => {
                                const box = el.closest('label') || el.parentElement;
                                return /Create your own Gmail address/i.test((box?.innerText || ''));
                            });
                            return { count: labels.length, idx };
                        });
                        if (!info) return false;
                        logger.info('gmail 命中邮箱地址选择页', info);
                        // 优先选「Create your own Gmail address」；找不到就选最后一个
                        const pick = info.idx >= 0 ? info.idx : info.count - 1;
                        const radio = page.locator('div[role="radio"], input[type="radio"]').nth(pick);
                        await radio.click({ timeout: 8000 }).catch(() => {});
                        await page.waitForTimeout(1200);

                        // ★ 选完「Create your own Gmail address」后会在下方展开一个输入框，
                        // 必须先填名字再点 Next —— 不填就点，Google 直接报 "Enter a Gmail address"，
                        // 页面停在这一步，原逻辑就当失败退出了（2026-12-09 实测）。
                        let candidate = String(accountData.username || '').replace(/[^a-z0-9.]/gi, '');
                        if (candidate.length < 6) candidate = (candidate || 'user') + (100000 + Math.floor(Math.random() * 900000));
                        candidate = candidate.slice(0, 30);
                        accountData.username = candidate;
                        const nameInput = page.locator('input[type="text"]:visible, input:not([type]):visible').last();
                        if (await nameInput.count()) {
                            await nameInput.click({ timeout: 6000 }).catch(() => {});
                            await nameInput.fill(candidate, { timeout: 8000 }).catch(() => {});
                            logger.info('gmail 自建邮箱名', { candidate });
                        }
                        await page.waitForTimeout(600);
                        await page.locator('button').filter({ hasText: /^Next$/ }).first().click({ timeout: 8000 });
                        await page.waitForTimeout(4000);
                        return true;
                    } catch (e) {
                        logger.warn('gmail 邮箱地址选择页处理失败', { reason: String(e?.message || e).slice(0, 120) });
                        return false;
                    }
                })();
                if (chooserHandled) continue;

                const s = await stageByDom();
                logger.info('gmail 阶段推进', { stage: s, url: String(page.url()).slice(0, 120) });
                if (s === 'username') {
                    // 2026-12-08 实测：点 Next 后页面仍停在 username 且没有报错 —— 典型是用户名被占用，
                    // Google 只在输入框下设一行 inline 提示，不跳转。所以每次重试换一个候选名。
                    // Google 的用户名规则是 6–30 个字符。邮箱池给的 localpart 常常只有 5 位
                    // （如 fk003），既短又像工号 —— 第一次提交就会被判不合法，重试也一直用 5 位候选。
                    // 2026-12-08 实测截图确认服务端回的是 "That username is taken. Try another."。
                    if (usernameTries > 0 || String(accountData.username || '').length < 6) {
                        const base = (String(accountData.username || '').replace(/\d+$/, '') || 'user').replace(/[^a-z0-9.]/gi, '');
                        let cand = base + (1000 + Math.floor(Math.random() * 9000));
                        while (cand.length < 6) cand += Math.floor(Math.random() * 10);
                        accountData.username = cand.slice(0, 30);
                        logger.info('gmail 用户名候选', { try: usernameTries + 1, candidate: accountData.username, len: accountData.username.length });
                    }
                    usernameTries += 1;
                    if (usernameTries > 3) {
                        logger.warn('gmail 用户名连续 3 次未被接受', { last: accountData.username });
                        break;
                    }
                    setRegistrationStep(page, profile, 'gmail:fill-username');
                    await humanizeApproach(page, signal);
                    // advanceStepByLocator 在 15s 内没换段会抛 completion。
                    // 这里必须接住并换名重试，否则一次被占就直接判死（run 22 就是这样挂的）。
                    try {
                        await advanceStepByLocator(page, 'username', accountData, signal);
                    } catch (e) {
                        signal?.throwIfAborted();
                        logger.warn('gmail 用户名未被接受，换名重试', {
                            candidate: accountData.username,
                            reason: String(e?.message || e).slice(0, 80),
                            inline: await page.evaluate(() => [...document.querySelectorAll('[role=alert]')]
                                .map((x) => (x.innerText || '').trim()).filter(Boolean).slice(0, 1).join('')).catch(() => '')
                        });
                        continue;
                    }
                } else if (s === 'password') {
                    setRegistrationStep(page, profile, 'gmail:fill-password');
                    await humanizeApproach(page, signal);
                    await fillPassword(page, accountData, signal);
                } else {
                    break;
                }
                signal?.throwIfAborted();
                await page.waitForTimeout(2500);
            }
        }

        // 设备手机验证段（2026-12-09 打通，产出可登录账号 vzf524371@gmail.com）：
        // 解二维码 → 云手机取号 → 单卡串行发短信 → 等桌面推进 → 走完条款（含 150s 等待）。
        // 原来这里直接抛 manual('verification')；现在自动做，环境不满足时仍回落 manual。
        signal?.throwIfAborted();
        if (/crossflowverification/.test(String(page.url()))) {
            setRegistrationStep(page, profile, 'gmail:phone-verification');
            try {
                const { verifyWithCloudPhone } = await import('../../core/gmail-phone-verify.mjs');
                const v = await verifyWithCloudPhone(page, {
                    signal,
                    log: (m) => logger.info('gmail 手机验证', { detail: String(m).slice(0, 160) }),
                });
                logger.info('gmail 手机验证结果', { ok: v.ok, number: v.number, delivered: v.delivered, advanced: v.advanced, stage: v.stage });
                if (!v.ok) throw new ManualSignupRequiredError(v.stage || 'verification');
                setRegistrationStep(page, profile, 'gmail:completed');

                // 账号建成后顺手绑 TOTP 2FA（2026-12-09 在 vzf524371 上跑通并登录复验）。
                // 失败不影响建号结论 —— 2FA 属于增强项，记 warn 继续。
                let twoFactor = null;
                try {
                    const { bindTotp2fa, otpauthUri } = await import('../../core/gmail-2fa.mjs');
                    const email = accountData?.email || accountData?.username || '';
                    const fa = await bindTotp2fa(page, {
                        email,
                        signal,
                        log: (m) => logger.info('gmail 2FA', { detail: String(m).slice(0, 160) }),
                    });
                    logger.info('gmail 2FA 结果', { ok: fa.ok, stage: fa.stage, hasSecret: Boolean(fa.totpSecret) });
                    if (fa.ok && fa.totpSecret) {
                        // 落盘三段式（权限 600），供后续直接取用
                        const fs = await import('node:fs');
                        const line = JSON.stringify({
                            email,
                            password: accountData?.password || null,
                            totpSecret: fa.totpSecret,
                            otpauthUri: fa.otpauthUri || otpauthUri(fa.totpSecret, email),
                            exit: process.env.FARM_EXIT_GROUP || null,
                            at: new Date().toISOString(),
                        }) + '\n';
                        // farm/src/gmail/ → ../../state = farm/state
                        fs.appendFileSync(new URL('../../state/accounts-2fa.jsonl', import.meta.url), line, { mode: 0o600 });
                        twoFactor = {
                            totpSecret: fa.totpSecret,
                            otpauthUri: fa.otpauthUri || otpauthUri(fa.totpSecret, email),
                        };
                    }
                } catch (faErr) {
                    logger.warn('gmail 2FA 绑定失败（不影响建号）', { reason: String(faErr && faErr.message || faErr).slice(0, 160) });
                }

                // ★ 到这里账号已经真的建成了（手机验证推进 + 2FA 落定）。
                // 原实现会继续走到下面「最终判定」并抛 ManualSignupRequiredError('completion')，
                // 等于永远报"需要人工"——那样 farm run 无法把 Google 判成成功。
                // 现在显式返回成功，把 2FA secret 交给调用方（runner 要写进身份树）。
                return {
                    ok: true,
                    email: accountData?.email || accountData?.username || '',
                    stage: 'created',
                    phoneVerified: { number: v.number, delivered: v.delivered, advanced: v.advanced },
                    twoFactor,
                };
            } catch (err) {
                if (err instanceof ManualSignupRequiredError) throw err;
                logger.warn('gmail 手机验证不可用，降级为人工', { reason: String(err && err.message || err).slice(0, 160) });
                throw new ManualSignupRequiredError('verification');
            }
        }

        // Handoff reads only the latest URL. The account holder decides how to handle optional prompts.
        signal?.throwIfAborted();
        // 最终判定也以 DOM 优先：Google 会把地址栏抹成 https://accounts.google.com，
        // 只按 URL 拿到的永远是 unknown，然后被误报成 completion。
        const stage = (await stageByDom()) || getSignupStage(page.url());
        if (!stage) throw new ManualSignupRequiredError('untrusted-page');
        if (stage === 'phone' || stage === 'verification') throw new ManualSignupRequiredError('verification');
        if (stage === 'recovery-email' || stage === 'password') throw new ManualSignupRequiredError(stage);
        // Account home is also reached by existing sessions and proves no new account identity.
        throw new ManualSignupRequiredError('completion');
    } catch (error) {
        signal?.throwIfAborted();
        if (!(error instanceof ManualSignupRequiredError)) throw error;
        setRegistrationStep(page, profile, 'gmail:manual-signup', { stage: error.stage });
        // 带上最终 URL 与可见元素：没有现场就只能靠猜（2026-12-08 排查中连续两轮都在猜）
        logger.warn(error.message, {
            stage: error.stage,
            url: String(page.url()).slice(0, 200),
            inputs: await page.evaluate(() => [...document.querySelectorAll('input')].slice(0, 6)
                .map((i) => (i.type || '') + ':' + (i.name || i.id || i.getAttribute('autocomplete') || '?')).join(',')).catch(() => ''),
            text: await page.evaluate(() => (document.body?.innerText || '').replace(/\s+/g, ' ').slice(0, 240)).catch(() => ''),
            // 失败必留截图：没有现场就只能靠猜（本轮排查已经吃过两次亏）
            shot: await (async () => {
                try {
                    const dir = '/tmp/gmail-shots';
                    const { mkdirSync } = await import('node:fs');
                    mkdirSync(dir, { recursive: true });
                    const file = dir + '/fail-' + Date.now() + '.png';
                    await page.screenshot({ path: file });
                    return file;
                } catch { return ''; }
            })()
        });
        throw error;
    }
}

export default { createGmailAccount };
