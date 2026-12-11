/**
 * farm/core/registry.js
 * 批量注册目标注册表（仅收「网页可完成注册」的目标）
 *
 * 设计原则：
 *  1. 数据与流程分离 —— 这里只有事实，执行逻辑在 core/flow.js
 *  2. flow 是声明式步骤数组，由 flow.js 解释执行
 *  3. phoneStage 标注手机介入点：none / kyc / withdrawal / signup（signup 的已排除）
 *  4. limits 是硬预算，runner 强制执行
 */

export const PHONE_STAGE = Object.freeze({
    NONE: 'none',
    KYC: 'kyc',
    WITHDRAWAL: 'withdrawal',
    SIGNUP: 'signup'
});

export const SKU = Object.freeze({
    AI: 'ai',                 // AI 订阅号
    EXCHANGE: 'exchange',     // 交易所
    GOOGLE: 'google',         // Google / Gmail
    WEBMAIL: 'webmail',       // 邮箱池
    CLOUD: 'cloud',           // 云与基建
    ADS: 'ads',               // 广告账户
    SAAS: 'saas',             // SaaS / 生产力
    MEDIA: 'media'            // 流媒体 / 订阅
});

/** 通用选择器候选池：任一命中即用 */
export const SELECTORS = Object.freeze({
    emailInput: ['input[type="email"]', 'input[name="email"]', 'input[autocomplete="email"]', 'input[id*="email" i]'],
    passwordInput: ['input[type="password"]', 'input[name="password"]', 'input[autocomplete="new-password"]'],
    confirmPassword: ['input[name="confirmPassword"]', 'input[name="password2"]', 'input[autocomplete="new-password"]:nth-of-type(2)'],
    nameInput: ['input[name="name"]', 'input[name="full_name"]', 'input[autocomplete="name"]'],
    agreeCheckbox: ['input[type="checkbox"][name*="agree" i]', 'input[type="checkbox"][name*="terms" i]', '[data-testid*="terms" i] input[type="checkbox"]'],
    // 分步表单的「继续」分流按钮（邮箱先、密码后）。与 submitButton 分开登记：
    // 点它只是进入下一步，不产生账号，trace 里也据此判断是否可以安全停住。
    continueButton: [
        'button:has-text("Continue")',
        'button:has-text("Next")',
        'button:has-text("Tiếp tục")',
        'button:has-text("سالیان")',
        'button[aria-label*="continue" i]',
        'button[type="submit"]:not([formnovalidate])'
    ],
    // 三个共享模板（EMAIL_FIRST_THEN_OTP / EMAIL_PASS_OTP / PASSWORDLESS_EMAIL_OTP）
    // 第一步都写 { kind:'click', to:'cookieAccept', optional:true }，但这个键**从来没定义过**：
    // 每次 resolve 都抛 SELECTOR_MISS，再被 optional 吞掉 —— 这一步一直是空动作，
    // 站上的 cookie 同意弹层从没被它清掉过（digitalocean 当初就是另加 overlayClose 才解决的）。
    // 补上定义，让这个声明真正生效。
    cookieAccept: [
        '[data-testid="cookie-accept-all"]',
        '#onetrust-accept-btn-handler',
        '#truste-consent-button',
        'button:has-text("Accept all")',
        'button:has-text("Accept All")',
        'button:has-text("Accept cookies")',
        'button:has-text("Agree & proceed")',
        'button:has-text("I agree")'
    ],
    // 环境清障：Cookie 横幅/地区提示/隐私弹窗的「关闭」类控件。
    // 与 continueButton / submitButton 严格分开，避免把业务推进按钮当遮挡点掉。
    overlayClose: [
        // OneTrust 系 Cookie 弹层：按钮文案为空、只有 aria-label 与 class（2026-12-07 实测 spotify）
        'button.onetrust-close-btn-handler',
        '.ot-close-icon',
        '[role="dialog"] button[aria-label="Close" i]',
        'button:has-text("Accept")',
        'button:has-text("Accept all")',
        'button:has-text("I agree")',
        'button:has-text("Got it")',
        'button:has-text("Close")',
        'button[aria-label*="close" i]',
        'button[aria-label*="dismiss" i]',
        '[role="dialog"] button:has-text("Accept")',
        // chatgpt 实测：cookie 条是覆盖层，且提供「只留必要」的按钮，比 Accept all 更不打扰站点状态
        'button:has-text("Reject non-essential")',
        'button:has-text("Reject all")'
    ],
    // 现代站点常把按钮画成 div[role="button"]：notion 实测 10 个可交互元素里 0 个是 <button>，
    // 只匹配 <button> 会让整类站点误报 SELECTOR_MISS。语义按钮排在前，div 伪装按钮作为兜底。
    submitButton: [
        'button[type="submit"]',
        '[data-testid*="submit" i]',
        '[role="button"]:has-text("Create account")',
        'button:has-text("Sign up")',
        'button:has-text("Sign up for free")',
        'button:has-text("Create account")',
        '[role="button"]:has-text("Sign up")',
        '[role="button"]:has-text("Continue")',
        'button:has-text("Continue")',
        'button:has-text("注册")'
    ],
    phoneInput: ['input[type="tel"]', 'input[name="phone"]', 'input[name="mobile"]', 'input[autocomplete="tel"]'],
    codeInput: ['input[autocomplete="one-time-code"]', 'input[name="code"]', 'input[name="otp"]', '[data-testid*="verification-code" i]'],
    // Arkose 方向匹配的两个旋转箭头与确认按钮（视觉解题后自动点）
    captchaArrowLeft: ['button[aria-label*="left" i]', '[class*="left" i][role="button"]', 'button:has-text("←")'],
    captchaArrowRight: ['button[aria-label*="right" i]', '[class*="right" i][role="button"]', 'button:has-text("→")'],
    captchaSubmit: ['button:has-text("Submit")', 'button:has-text("Verify")', '[class*="submit" i] button'],
    // Arkose 的题目是点了这个才渲染的：不点它直接截图，模型看到的是空壳
    // （实测 agree=0/5 但 conf=0.99 的矛盾就出在这里）
    captchaStart: [
        'button:has-text("Start puzzle")',
        'button:has-text("Start")',
        '[class*="start" i][role="button"]',
        '[data-testid*="start" i]'
    ],
    emailCodeInput: ['input[autocomplete="one-time-code"]', 'input[name="emailCode"]', '[data-testid*="email-code" i] input'],
    captchaFrames: [
        'iframe[src*="recaptcha"]', 'iframe[src*="hcaptcha"]', 'iframe[src*="turnstile"]',
        // Arkose FunCaptcha（figma 用这家）：提交后才注入，src 与环境域名都可能出现 arkose
        'iframe[src*="arkose"]', 'iframe[src*="funcaptcha"]', '#arkose', '[data-arkose]',
        // Friendly Captcha（digitalocean 实测）：widget 是 div.frc-captcha，
        // 后端域名形如 <hash>.<site>/fc/gt2/…，并配套 /pows/* 工作量证明接口
        'div.frc-captcha', '.frc-captcha', 'iframe[src*="friendlycaptcha"]', 'iframe[src*="/fc/gt2/"]',
        // Friendly Captcha 的 enforcement 页实际 iframe 形如
        // https://eb15f.digitalocean.com/v2/4.9.0/enforcement.<hash>（不含 fc/gt2 字样），
        // 只按域名/路径匹配会漏 —— 实测 60 秒内 "Checking for bots…" 之后停在
        // "please complete this security check"，PoW 未过，必须人工。
        'iframe[src*="enforcement"]', 'iframe[src*="/v2/4."]',
        '.cf-turnstile', '[data-sitekey]'
    ],
    // digitalocean 实测：注册成功后落 /welcome?onboarding_step=confirm_email_address，
    // 文案是 'Confirm your email address / We sent an email to ...'
    // chatgpt 注册完成后的欢迎弹层（2026-12-08 实测）："You're all set"
    chatgptWelcomeMarker: ['text="You\'re all set"', 'text=/You.re all set/i', 'text=/Chats may be reviewed and used for training/i'],
    confirmEmailMarker: [
        'text=Confirm your email address',
        'text=/We sent an email to/i',
        '[data-testid*="confirm-email" i]'
    ],
    // outlook「Add some details」页（2026-12-07 dump）：月/日/国家都是 button 触发的自定义下拉
    // outlook「Add your name」页（2026-12-07 dump）：生日页之后还有一步填姓名
    firstNameInput: ['#firstNameInput', 'input[name="firstName"]', 'input[autocomplete="given-name"]'],
    lastNameInput: ['#lastNameInput', 'input[name="lastName"]', 'input[autocomplete="family-name"]'],
    marketingOptIn: ['#marketingOptIn', 'input[type="checkbox"][name*="marketing" i]'],
    birthMonthDropdown: ['#BirthMonthDropdown', '[aria-label="Birth month"]'],
    birthDayDropdown: ['#BirthDayDropdown', '[aria-label="Birth day"]'],
    birthYearInput: ['input#floatingLabelInput19', 'input[type="number"][aria-label*="Year" i]', 'input[type="number"]'],
    countryDropdown: ['#countryDropdownId', '[aria-label="Country/Region"]'],
    successMarker: ['[data-testid*="user-menu" i]', '[data-testid*="account" i]', 'a[href*="/account"]', 'a[href*="/settings"]', '[aria-label*="profile" i]']
});

const COMMON = Object.freeze({
    sku: null,
    tier: 'standard',
    webOnly: true,
    emailMode: 'catchall',       // catchall = 自有域名别名 | external = 号池邮箱
    phoneStage: PHONE_STAGE.NONE,
    captcha: 'none',
    limits: Object.freeze({ perEnvPerDay: 2, perIpPerDay: 3, minIntervalMs: 5 * 60_000 }),
    warmup: Object.freeze({ pages: 2, dwellMs: [3000, 9000] }),
    selectors: Object.freeze([]),
    flow: Object.freeze([])
});

function def(o) {
    return {
        ...COMMON,
        ...o,
        limits: { ...COMMON.limits, ...(o.limits || {}) },
        warmup: { ...COMMON.warmup, ...(o.warmup || {}) },
        selectors: o.selectors || []
    };
}

/** 标准「邮箱 + 密码」注册流：绝大多数 SaaS / 云 / 交易所都是这三步 */
const EMAIL_SIGNUP = [
    { kind: 'goto', url: '$signupUrl' },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'fill', to: 'passwordInput', value: '$password' },
    { kind: 'check', to: 'agreeCheckbox', optional: true },
    { kind: 'captcha', optional: true },
    { kind: 'click', to: 'submitButton' },
    { kind: 'waitAny', to: ['successMarker', 'emailCodeInput'], timeout: 45000 }
];

// 分步注册：先填邮箱 → 点「继续」→ 等密码框出现 → 再填密码。
// 2026-12-06 trace 实测：figma / spotify 用 EMAIL_SIGNUP 会在 fill:passwordInput 处
// 等 12 秒超时（密码框要点了继续才渲染），所以它们走这一版流程。
const EMAIL_STAGED_SIGNUP = [
    { kind: 'goto', url: '$signupUrl' },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    // 必选推进步：用 click（内含等可点），不用 clickIfPresent —— 后者只留给可有可无的分流/清障
    { kind: 'click', to: 'continueButton', timeout: 8000 },
    // 2026-12-07 实测：spotify 点完 Next 会弹「We and our partners use cookies」同意层，
    // 遮挡后续渲染（dialogs-before 为空、after 出现且可见）。清障必须放在推进之后、等待下一步之前。
    // 弹层约 6 秒后才出现，预算给到 8 秒（轮询等待，不是一次扫描）
    { kind: 'dismissOverlays', timeout: 8000, maxClicks: 2 },
    {
        kind: 'waitVisible',
        ready: [{ key: 'passwordInput' }],
        abortOn: [{ key: 'agreeCheckbox', reason: 'SKIP' }],
        timeout: 20000,
        // 遮挡出现时机不稳定，超时后先清障再等一轮
        dismissOnStall: true,
        dismissTimeout: 4000
    },
    { kind: 'fill', to: 'passwordInput', value: '$password' },
    { kind: 'check', to: 'agreeCheckbox', optional: true },
    // 提交前的挑战检测保持「可选」语义，不触发接管：
    // Arkose 是点了提交才拉起，提交前接管会把人工叫到错误的时机。
    { kind: 'captcha', optional: true, handoff: false },
    { kind: 'click', to: 'submitButton' },
    { kind: 'waitAny', to: ['successMarker', 'emailCodeInput'], timeout: 45000 }
];

// 分步注册 + 邮箱验证码：提交后站点发 6 位码的那一类（figma 等）。
// 与 EMAIL_STAGED_SIGNUP 的差别只在提交之后：
//   · 提交那一下打 requestsEmail，记下发码时刻，emailOtp 以它作 sinceTs 下界；
//   · 用 waitAny 分辨「弹了验证码框」还是「直接进工作区」，emailOtp 只在弹了框时执行。
const EMAIL_STAGED_SIGNUP_WITH_OTP = [
    ...EMAIL_STAGED_SIGNUP.slice(0, 8),
    { kind: 'click', to: 'submitButton', requestsEmail: true },
    { kind: 'waitAny', to: ['successMarker', 'emailCodeInput'], timeout: 60000 },
    { kind: 'emailOtp', codeTo: 'emailCodeInput', onlyIfWaitAny: 'emailCodeInput', timeout: 180000 },
    // 有的站点填完码自动提交，按钮可有可无
    { kind: 'click', to: 'verifyButton', optional: true, timeout: 5000 },
    { kind: 'waitVisible', ready: [{ key: 'successMarker' }], dismissOnStall: true, timeout: 45000 }
];

// 网关分流型：首屏没有任何输入框，必须先点「Continue with email」才出邮箱框，
// 且邮箱框的 name 是 username（canva 实测，与 spotify 相同）。
const EMAIL_GATEWAY_SIGNUP = [
    { kind: 'goto', url: '$signupUrl' },
    { kind: 'click', to: 'gatewayButton', timeout: 12000 },
    { kind: 'waitVisible', ready: [{ key: 'emailInput' }], dismissOnStall: true, timeout: 25000 },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'click', to: 'continueButton', timeout: 10000 },
    { kind: 'dismissOverlays', timeout: 6000, maxClicks: 2 },
    { kind: 'waitVisible', ready: [{ key: 'passwordInput' }], dismissOnStall: true, timeout: 25000 },
    { kind: 'fill', to: 'passwordInput', value: '$password' },
    { kind: 'check', to: 'agreeCheckbox', optional: true },
    { kind: 'captcha', optional: true, handoff: false },
    { kind: 'click', to: 'submitButton', requestsEmail: true, receiptWaitMs: 5000, requireSignupPost: true },
    { kind: 'captcha', timeout: 20000, handoffRetrySubmit: 'submitButton' },
    { kind: 'waitVisible', ready: [{ key: 'emailCodeInput' }, { key: 'successMarker' }], dismissOnStall: true, timeout: 60000 }
];

// 「网关分流 → 邮箱 → 姓名 → 验证码」型（canva 实测，2026-12-08）：
//   /signup/ 首屏只有三个 SSO 分流按钮，没有输入框；
//   点 "Continue with email"（button[aria-label]）才出 input[name="username"]（注意是 type=text）；
//   提交后同 URL 切到姓名页（input[autocomplete="name"]）；
//   再提交切到验证码页（input[autocomplete="one-time-code"] maxLength=6，单框不是分格）。
//   全程没有密码步骤，和 chatgpt 一样是邮箱码登录型。
//   三步都在同一 URL，所以步间就绪只能靠 autocomplete 锚点，不能靠 urlPattern。
//   坑：邮箱框 name="username"、姓名框 autocomplete="name" —— 用 [name=...] 会匹配串，
//   实测姓名框里被带进了邮箱前缀。一律用 autocomplete 定位。
const EMAIL_GATEWAY_OTP_SIGNUP = [
    { kind: 'goto', url: '$signupUrl', settleMs: 3000 },
    { kind: 'click', to: 'gatewayButton', timeout: 12000, settleMs: 2000 },
    { kind: 'waitVisible', ready: [{ key: 'emailInput' }], dismissOnStall: true, timeout: 25000 },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'click', to: 'continueButton', timeout: 10000, settleMs: 2500 },
    // 姓名页：和邮箱页同 URL，只能靠 autocomplete=name 判就绪
    { kind: 'waitVisible', ready: [{ key: 'nameInput' }, { key: 'emailCodeInput' }], dismissOnStall: true, timeout: 25000 },
    { kind: 'fill', to: 'nameInput', value: '$fullName', optional: true },
    { kind: 'click', to: 'continueButton', timeout: 10000, requestsEmail: true, requireSignupPost: false, settleMs: 2500 },
    { kind: 'captcha', optional: true, handoff: false },
    { kind: 'waitVisible', ready: [{ key: 'emailCodeInput' }], dismissOnStall: true, timeout: 40000 },
    { kind: 'emailOtp', codeTo: 'emailCodeInput', timeout: 120000 },
    { kind: 'click', to: 'continueButton', timeout: 10000, settleMs: 5000 },
    { kind: 'waitVisible', ready: [{ key: 'successMarker' }, { urlPattern: 'canva\\.com/(projects|folder|design|templates|\\?)' }], dismissOnStall: true, timeout: 45000 }
];

// 「登录弹层 + 回车提交 + 分格码」型（perplexity 实测，2026-12-08）：
//   根路径是登录后的 app shell，首屏 inputs=[]，必须先点 "Sign In" 开 Radix 弹层；
//   弹层里只有 input[name="email"]，全页没有 submit 按钮 —— 提交靠回车。
//   回车后 POST /api/auth/signin/email?return-otp=true → 200，URL 切到 /auth/verify-request，
//   弹层变成 6 个 maxLength=1 的格子（没有 id/name/autocomplete），填满后站点自动校验跳转。
//   成功判据是落到 /onboarding（登录后才有），到此为止 —— 后面是套餐页（Personal/Education/Business），
//   那是营销漏斗不是注册流程，不碰（误触会进付费流程）。
//   时序坑：弹层渲染中就 focus+type 会稳定丢第一位（三次复现），所以 auto-advance 模式内部先等 1.5s。
const SIGNIN_MODAL_OTP = [
    { kind: 'goto', url: '$signupUrl', settleMs: 3500 },
    // 不加 dismissOverlays：cookie 横幅不挡 Sign In，而通用遮罩关闭会把侧栏元素当遮罩点掉（实测直接导致 gatewayButton 消失）
    // 开弹层：点不到就重试，等 input[name=email] 真出现（同出口高频后弹层会偶发不开）
    { kind: 'click', to: 'gatewayButton', timeout: 12000, settleMs: 1000 },
    { kind: 'waitVisible', ready: [{ key: 'emailInput' }], dismissOnStall: true, timeout: 20000 },
    { kind: 'fill', to: 'emailInput', value: '$email', press: 'Enter', requestsEmail: true },
    // 分格码：格子无 id，靠 maxLength=1 兜底；auto-advance 模式 focus 首格后整串 type
    { kind: 'waitVisible', ready: [{ key: 'emailCodeInput' }, { urlPattern: 'verify-request' }], dismissOnStall: true, timeout: 30000 },
    { kind: 'emailOtp', codeTo: 'emailCodeInput', cellPrefix: '', cellMode: 'auto-advance', timeout: 120000 },
    // 六格满后站点自动校验。Confirm 按钮始终 disabled 是受控组件 state 没刷新，不代表失败。
    { kind: 'clickIfPresent', to: 'continueButton', optional: true, timeout: 4000 },
    { kind: 'waitVisible', ready: [{ urlPattern: '/onboarding' }, { key: 'successMarker' }], dismissOnStall: true, timeout: 45000 }
];

// 「语言横幅 + 邮箱 + reCAPTCHA v2 复选框 + 邮箱码」型（mexc 实测，2026-12-08）：
//   页面按 IP 渲染语言（VN 出口是越南语），并弹 Ant Design Modal 语言横幅，
//   关闭键 innerText 为空、只有 aria-label="Close" —— 用 :has-text 匹配不到（实测 Close 数=0）。
//   横幅不关，Continue 被盖住，点击静默点空（pre_check 都不发）。
//   关掉后：填邮箱 → Continue → POST /ucenter/api/mix_reg_login/pre_check 200 {"success":true,"data":true}
//   → 弹 "Security Verification" + reCAPTCHA v2 "I'm not a robot" 复选框（可见型，不是 invisible）
//   → 人工点一次 → 发码。
//   reCAPTCHA v2 的题图是 canvas 现画、在 cross-origin iframe 里，外层读不到 —— 机器解不了，
//   只能 handoff 人工点。这是硬边界，不是实现问题。
const BANNER_EMAIL_RECAPTCHA_OTP = [
    { kind: 'goto', url: '$signupUrl', settleMs: 2500 },
    // 关语言横幅：必须在填邮箱之前，否则 Continue 被盖住
    { kind: 'dismissOverlays', timeout: 6000, maxClicks: 2 },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'check', to: 'agreeCheckbox', optional: true },
    // 这一步会弹 reCAPTCHA；handoff 模式下交给人点
    { kind: 'click', to: 'submitButton', requestsEmail: true, receiptWaitMs: 4000 },
    { kind: 'captcha', timeout: 180000, handoff: true, handoffRetrySubmit: 'submitButton' },
    { kind: 'waitVisible', ready: [{ key: 'emailCodeInput' }], dismissOnStall: true, timeout: 40000 },
    { kind: 'emailOtp', codeTo: 'emailCodeInput', timeout: 120000 },
    { kind: 'click', to: 'continueButton', optional: true, timeout: 8000 },
    { kind: 'waitAny', to: ['successMarker', 'emailCodeInput'], timeout: 45000 }
];

// 「网关分流 + 跨 URL 表单」型（digitalocean 实测）：
//   /registrations/new 首屏只有一个 TOS checkbox + 三个 SSO 按钮，没有邮箱字段；
//   必须 ① 关 OneTrust ② 勾 TOS（不勾会报 "Agreeing to the terms is required" 且 URL 不变）
//   ③ 点 "Sign Up with Email" → URL 切到 /registrations/email 才出现 name/email/password。
// 这是「同一逻辑跨了两个 URL」，所以中间必须用 urlPattern 做步间就绪判据。
// 各步骤的 settleMs 来自 2026-12-07 那次 action:pass 的成功实践：
//   关 OneTrust 后 600ms、点网关后 3000ms、提交后留 25000ms 给 PoW 从 next 跑到 pass。
// 不声明这些停顿的版本在同一站点会被判定为脚本，直接进 /security/registrations。
const EMAIL_GATEWAY_TOS_SIGNUP = [
    { kind: 'goto', url: '$signupUrl', settleMs: 2000 },
    // 首屏必须等表单真的渲染出来再动手。2026-12-08 实测渲染曲线（vn-a02 出口、真实浏览器）：
    //   1s:0 字符 2s:31 3s:31 4s:31 5s:31 6s:297(TOS 出现) 7s:688(表单完整)
    // 也就是说 2s 时页面上既没有 TOS 勾选框、也没有 TrustArc 弹层 —— 原来在这里跑的
    // dismissOverlays 是空转；等 6-7s 弹层「Agree & proceed」压上来时已经没人清它了，
    // 于是紧接着的 check 点到的是弹层遮罩，TOS 没勾上，提交被 DO 拒（"Agreeing to the
    // terms is required"），URL 停在 /registrations/new、等不到 Arkose —— 正是 do16 的空白页症状。
    { kind: 'waitVisible', ready: [{ key: 'agreeCheckbox' }], timeout: 20000 },
    { kind: 'dismissOverlays', timeout: 6000, maxClicks: 2, settleMs: 600 },
    // TOS 是必经勾选，不能标 optional：不勾点了也不会推进，只会报错停在原地
    { kind: 'check', to: 'agreeCheckbox', timeout: 8000 },
    { kind: 'click', to: 'gatewayButton', timeout: 12000, settleMs: 3000 },
    // 实测失败态（2026-12-08）：点「Sign Up with Email」时 TrustArc 同意弹层刚好压上来，
    // 点击被吞，页面停在 /registrations/new。所以点完先清一次弹层，再补点一次网关按钮。
    { kind: 'dismissOverlays', timeout: 5000, maxClicks: 2, settleMs: 500 },
    { kind: 'click', to: 'gatewayButton', timeout: 8000, optional: true, settleMs: 2500 },
    {
        kind: 'waitVisible',
        ready: [{ urlPattern: '/registrations/email' }, { key: 'emailInput' }],
        dismissOnStall: true,
        timeout: 30000
    },
    { kind: 'fill', to: 'nameInput', value: '$fullName', optional: true },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'fill', to: 'passwordInput', value: '$password' },
    { kind: 'captcha', optional: true, handoff: false },
    // 提交后不能立刻断言：Friendly Captcha 的 PoW 要 20s 量级才从 next 走到 pass
    { kind: 'click', to: 'submitButton', requestsEmail: true, receiptWaitMs: 5000, requireSignupPost: true, settleMs: 25000 },
    { kind: 'captcha', timeout: 30000, handoffRetrySubmit: 'submitButton' },
    {
        kind: 'waitVisible',
        ready: [{ key: 'emailCodeInput' }, { key: 'successMarker' }, { key: 'confirmEmailMarker' }],
        timeout: 60000
    }
];

// 「邮箱 → 验证码 → 姓名年龄」型（chatgpt 实测，2026-12-08）：
//   首屏只有 email（input[name=username]）+ Continue，点完前端会停一会儿 "Connecting…" 再跳
//   → auth.openai.com/email-verification：单框 input[name=code][autocomplete=one-time-code][maxLength=6]
//   → 填码点 Continue → "How old are you?" 页：text#name + number#age
//   全程没有密码步骤、没有可见挑战。与 outlook 像但顺序不同（outlook 是生日国家在前）。
const EMAIL_OTP_THEN_PROFILE = [
    { kind: 'goto', url: '$signupUrl', settleMs: 3000 },
    { kind: 'dismissOverlays', timeout: 5000, maxClicks: 2 },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'click', to: 'continueButton', requestsEmail: true, requireSignupPost: false, settleMs: 2000 },
    { kind: 'captcha', optional: true, handoff: false },
    // 跳转要十几秒（前端先 "Connecting…"），等 URL 进入验证页且出现单框
    {
        kind: 'waitVisible',
        ready: [{ urlPattern: 'auth_page|email-verification' }, { key: 'emailCodeInput' }],
        dismissOnStall: true,
        timeout: 45000
    },
    { kind: 'emailOtp', codeTo: 'emailCodeInput', timeout: 120000 },
    { kind: 'click', to: 'continueButton', settleMs: 3000 },
    // 姓名 + 年龄
    {
        kind: 'waitVisible',
        ready: [{ key: 'nameInput' }, { key: 'ageInput' }, { key: 'successMarker' }],
        dismissOnStall: true,
        timeout: 30000
    },
    { kind: 'fill', to: 'nameInput', value: '$fullName', optional: true },
    { kind: 'fill', to: 'ageInput', value: '$age', optional: true },
    { kind: 'click', to: 'continueButton', settleMs: 5000 },
    // 成功判据：实测落 https://chatgpt.com/ 且文案 "You're all set"（一个欢迎弹层，不是错误）
    { kind: 'waitVisible', ready: [{ key: 'chatgptWelcomeMarker' }, { key: 'successMarker' }, { urlPattern: '^https://chatgpt\\.com/?$' }], timeout: 45000 }
];

// 「先验邮箱、后设密码」型（微软 outlook 实测）：
//   填邮箱 → Next → 立刻发码（POST /API/Proofs/SendOtt 200）→ "Verify your email" 六格输入
//   → 填码 → 密码 → 姓名/生日 ……
// 与 EMAIL_STAGED_SIGNUP 的区别是「密码在验证码之后」，不能直接套。
const EMAIL_VERIFY_FIRST_SIGNUP = [
    { kind: 'goto', url: '$signupUrl' },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'click', to: 'continueButton', timeout: 12000, requestsEmail: true, receiptWaitMs: 3000 },
    { kind: 'captcha', optional: true, handoff: false },
    // 微软是六格分格输入（#codeEntry-0..5），整串塞进第一格会被截成一位
    { kind: 'emailOtp', codeTo: 'emailCodeInput', cellPrefix: 'codeEntry', timeout: 150000 },
    { kind: 'click', to: 'continueButton', timeout: 8000, optional: true, settleMs: 2500 },
    // 验证码之后可能插入「Press and hold the button」（Human Security 行为挑战）。
    // 2026-12-11 实测：同脚本换高信誉出口时出现该挑战，低信誉出口则是直接 blocked；
    // 它无题可答，只能真实按住按钮 + 按压期微抖动。没出现会静默跳过。
    { kind: 'pressHold', timeout: 12000, optional: true },
    // 填码之后不是密码页，是「Add some details」：国家/地区（默认已按 IP 填 Vietnam）+ 月/日/年。
    // 2026-12-07 dump 实测：三个字段里两个是 <button> 触发的自定义下拉，一个是数字输入框。
    { kind: 'waitVisible', ready: [{ key: 'birthMonthDropdown' }, { key: 'birthYearInput' }, { key: 'passwordInput' }], dismissOnStall: true, timeout: 40000 },
    { kind: 'pickOption', open: 'birthMonthDropdown', index: 3, optional: true, settleMs: 600 },
    { kind: 'pickOption', open: 'birthDayDropdown', index: 12, optional: true, settleMs: 600 },
    { kind: 'fill', to: 'birthYearInput', value: '$birthYear', optional: true },
    { kind: 'click', to: 'continueButton', timeout: 10000, settleMs: 4000 },
    // 生日页之后是「Add your name」：First name / Last name / 营销勾选（默认不勾）
    // 姓名段提交后才是挑战高发点（2026-12-11 实测 vn-x12：姓名填完点 Next -> Press and hold）
    { kind: 'pressHold', timeout: 15000, optional: true },
    { kind: 'waitVisible', ready: [{ key: 'firstNameInput' }, { key: 'passwordInput' }, { key: 'successMarker' }], dismissOnStall: true, timeout: 30000 },
    // 姓名段之前也可能再插一次（挑战出现时机不固定）
    { kind: 'pressHold', timeout: 8000, optional: true },
    { kind: 'fill', to: 'firstNameInput', value: '$firstName', optional: true },
    { kind: 'fill', to: 'lastNameInput', value: '$lastName', optional: true },
    { kind: 'click', to: 'continueButton', timeout: 10000, settleMs: 4000 },
    { kind: 'waitVisible', ready: [{ key: 'passwordInput' }, { key: 'firstNameInput' }, { key: 'successMarker' }], dismissOnStall: true, timeout: 30000 },
    { kind: 'fill', to: 'passwordInput', value: '$password' },
    { kind: 'click', to: 'continueButton', timeout: 10000 }
];

// 提交后发「码/链接」并要求验证才算激活的站点（notion 型）。
// 与 magic-link 的差别：链接里带的是 isSignup=true 的注册码；激活必须在同一次热会话里完成，
// 否则只停在 registered（邮箱已登记），拿不到可用登录态。
const EMAIL_CODE_SIGNUP_ACTIVATE = [
    { kind: 'goto', url: '$signupUrl' },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    // 密码框必须是可选的：notion 是纯邮件码注册，页面那个 password 输入是
    // aria-hidden 诱饵（find 过滤掉之后这里就会"找不到输入框"）。
    // 有这个框就填（figma 那类要设密码的站可以复用同一模板），没有就跳过。
    { kind: 'fill', to: 'passwordInput', value: '$password', optional: true },
    { kind: 'check', to: 'agreeCheckbox', optional: true },
    { kind: 'captcha', optional: true, handoff: false },
    { kind: 'click', to: 'submitButton', requestsEmail: true, receiptWaitMs: 5000, requireSignupPost: true },
    // 提交后的挑战必须是可选的：2026-12-09 实测 notion 有时**不弹挑战直接发码**
    // （页面上出现 "Resend verification code" 即已发信），但 submitButton 的 requireSignupPost
    // 没匹配到 notion 实际用的端点，于是 submitBlocked=true 被送进本步；本步原无 optional，
    // 找挑战找不到就直接 CAPTCHA_BLOCKED，把「已经成功的发信」判成失败。
    // 标 optional 后：无挑战则继续走 emailLink；真有挑战时 emailLink 会超时失败，不会静默误判成功。
    { kind: 'captcha', timeout: 20000, optional: true, handoffRetrySubmit: 'submitButton' },
    // linkMatch / landOn 由 target 级声明提供（RegExp 无法从模板字符串渲染）
    { kind: 'emailLink', timeout: 150000, gotoTimeout: 60000, landTimeout: 45000 }
];

// magic-link 型：提交后站点只发「Verify your email address」链接，不发 6 位码。
// 2026-12-07 实测 figma 属于这一类（邮件 subject=Verify your email address，正文无数字码），
// 走 emailOtp 会一直等到超时且看不出原因。
const EMAIL_MAGIC_LINK_SIGNUP = [
    ...EMAIL_STAGED_SIGNUP.slice(0, 8),
    { kind: 'click', to: 'submitButton', requestsEmail: true, receiptWaitMs: 5000, requireSignupPost: true },
    // 提交后才触发的反机器人挑战（figma 用 Arkose）：2026-12-07 实测提交只发出
    // POST /api/arkose/on_for_user 200，没有任何 signup 请求 —— 注册被挑战拦住。
    // 这里必须再查一次，否则会变成「空等 180 秒收信」，把挑战拦截误记成站点不发信。
    // 挑战交给人工：热接管期间页面与出口不关；人工过完后自动重试一次提交并只认业务回执
    // ★ 必须 optional：2026-12-09 实测 figma **常常根本不弹挑战**——提交后直接落
    //   /verify?fuid=... 「Check your inbox」，信也发了。但 submitButton 的 requireSignupPost
    //   只认 signup 请求，figma 实际只发 /api/arkose/on_for_user，于是 submitBlocked=true
    //   把流程送进本步；本步原无 optional，找不到挑战就抛 CAPTCHA_BLOCKED，
    //   把「注册已成功、信已发出」误判成「被挑战拦截」（与 notion 同一个坑）。
    // 加了 optional 之后：无挑战→继续走 emailLink 取链接；真有挑战→emailLink 会等信超时，
    // 仍是显式失败，不会静默误判成功。
    { kind: 'captcha', timeout: 20000, optional: true, handoffRetrySubmit: 'submitButton' },
    // 必须精确匹配验证链接：figma 的验证信里 links 依次是
    //   https://www.figma.com?utm_source=...            ← logo，命中就会打开首页
    //   https://www.figma.com/email/link_redirect?link_uuid=figlink_...  ← 真正的验证链接
    //   ...help/x/instagram/youtube 等社交链接
    // 用 'figma\.com' 这种宽匹配会取到第一个（logo），链路必然走空。
    { kind: 'emailLink', linkMatch: 'figma\\.com/(email/link_redirect|verify)', timeout: 180000, gotoTimeout: 60000 },
    // 验证成功的落地形态有好几种（/files、/dashboard、onboarding 引导页），
    // 只认"页面上有某个元素"太脆；URL 分支更稳，两条并行竞速。
    {
        kind: 'waitVisible',
        ready: [{ urlPattern: '/files' }, { key: 'successMarker' }, { urlPattern: '/dashboard' }],
        dismissOnStall: true,
        timeout: 60000
    }
];


// ── 以下三个模板来自远端的 TP5 实测批次（lbank/weex/mexc/vultr/zoho/kucoin 用过）──
// 与本地模板的差别：它们把「cookie 接受 / 同意勾选 / 可选密码」都显式写出，
// 且 emailOtp 之后用 waitAny(['successMarker','emailCodeInput']) 收尾。

const EMAIL_FIRST_THEN_OTP = [
    { kind: 'goto', url: '$signupUrl' },
    { kind: 'click', to: 'cookieAccept', optional: true, timeout: 3000 },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'check', to: 'agreeCheckbox', optional: true },
    { kind: 'captcha', optional: true },
    { kind: 'click', to: 'submitButton' },
    { kind: 'fill', to: 'passwordInput', value: '$password', optional: true, timeout: 10000 },
    { kind: 'click', to: 'submitButton', optional: true, timeout: 5000 },
    { kind: 'emailOtp', codeTo: 'emailCodeInput' },
    { kind: 'waitAny', to: ['successMarker', 'emailCodeInput'], timeout: 45000 }
];

const EMAIL_PASS_OTP = [
    { kind: 'goto', url: '$signupUrl' },
    { kind: 'click', to: 'cookieAccept', optional: true, timeout: 3000 },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'fill', to: 'passwordInput', value: '$password' },
    { kind: 'check', to: 'agreeCheckbox', optional: true },
    { kind: 'captcha', optional: true },
    { kind: 'click', to: 'submitButton' },
    { kind: 'emailOtp', codeTo: 'emailCodeInput', optional: true },
    { kind: 'waitAny', to: ['successMarker', 'emailCodeInput'], timeout: 45000 }
];

const PASSWORDLESS_EMAIL_OTP = [
    { kind: 'goto', url: '$signupUrl' },
    { kind: 'click', to: 'cookieAccept', optional: true, timeout: 3000 },
    { kind: 'click', to: 'emailOptionButton', optional: true, timeout: 5000 },
    { kind: 'fill', to: 'emailInput', value: '$email' },
    { kind: 'captcha', optional: true },
    { kind: 'click', to: 'submitButton' },
    { kind: 'emailOtp', codeTo: 'emailCodeInput' },
    { kind: 'waitAny', to: ['successMarker'], timeout: 45000 }
];

export const TARGETS = Object.freeze({
    // ───────────── AI 订阅号（当前需求最大） ─────────────
    chatgpt: def({
        id: 'chatgpt', label: 'OpenAI / ChatGPT', sku: SKU.AI, tier: 'premium',
        signupUrl: 'https://chatgpt.com/auth/login',
        phoneStage: PHONE_STAGE.NONE,
        // 2026-12-07 子 agent 只读补采：首屏只有 email（无密码框），提交按钮是 button[type=submit] 文案 Continue。
        // 挑战在这一步「未判定」—— 页面既无 turnstile iframe 也无可见挑战，只有点 Continue 之后才可能露出。
        // 所以标 unknown 而不是写死 cloudflare-turnstile（标注未验证等于给后面埋雷）。
        // 2026-12-08 实测：全程没有可见挑战（验证页只有 Continue / Resend email）。
        // 但这不代表永远没有 —— 标 unknown 仍比写死一个没验证的类型更安全。
        captcha: 'unknown-pending',
        limits: { perEnvPerDay: 1, perIpPerDay: 2, minIntervalMs: 15 * 60_000 },
        selectors: {
            emailInput: ['input[name="username"][type="email"]', 'input[type="email"]'],
            continueButton: ['button[type="submit"]'],
            submitButton: ['button[type="submit"]'],
            // 验证码是单框：name=code, autocomplete=one-time-code, maxLength=6
            emailCodeInput: ['input[name="code"][autocomplete="one-time-code"]', 'input[autocomplete="one-time-code"]'],
            // "How old are you?" 页
            nameInput: ['input[name="name"]', 'input[autocomplete="name"]'],
            ageInput: ['input[name="age"]', 'input[type="number"]']
        },
        flow: EMAIL_OTP_THEN_PROFILE,
        // 登录（2026-12-08 曾验证通过，2026-12-09 复验用）：
        // chatgpt 的注册与登录是**同一个 URL**（/auth/login），纯邮箱 OTP、无密码。
        // 落在 chatgpt.com/ 且侧栏出现用户名即算登录态。
        loginUrl: 'https://chatgpt.com/auth/login',
        loginSelectors: {
            emailInput: ['input[name="username"][type="email"]', 'input[type="email"]'],
            submitButton: ['button[type="submit"]'],
            otpInput: ['input[name="code"][autocomplete="one-time-code"]', 'input[autocomplete="one-time-code"]']
        },
        successUrlPatterns: [/chatgpt\.com\/(?!auth)/, /\/c\//]
    }),
    claude: def({
        id: 'claude', label: 'Anthropic / Claude', sku: SKU.AI, tier: 'premium',
        signupUrl: 'https://claude.ai/login',
        phoneStage: PHONE_STAGE.NONE,
        captcha: 'cloudflare-turnstile',
        limits: { perEnvPerDay: 1, perIpPerDay: 2, minIntervalMs: 15 * 60_000 },
        flow: EMAIL_SIGNUP
    }),
    gemini: def({
        id: 'gemini', label: 'Google / Gemini', sku: SKU.AI, tier: 'premium',
        // 2026-12-07 子 agent 只读补采：gemini.google.com 是未登录产品落地页（inputs=[]，只有 Sign in），
        // 根本没有邮箱注册表单。真注册走 accounts.google.com（302 到 lifecycle/steps/signup/name）。
        // 而且那里的挑战是 reCAPTCHA **Enterprise**，registry 原先写的 recaptcha-v2 不符。
        // 结论：Gemini 没有独立注册链，复用 google 的 delegate gmail 流程。
        signupUrl: 'https://accounts.google.com/signup',
        phoneStage: PHONE_STAGE.NONE,
        captcha: 'recaptcha-enterprise',
        flow: [{ kind: 'delegate', handler: 'gmail' }]
    }),
    perplexity: def({
        id: 'perplexity', label: 'Perplexity', sku: SKU.AI, tier: 'standard',
        // 2026-12-08 全链路实测打通（vn-a02 VNPT）：登录/注册合并，新邮箱直接走注册。
        //   根路径 → 点 Sign In → Radix 弹层 → input[name=email] → 回车 → 6 格验证码 → /onboarding
        //   POST /api/auth/signin/email?return-otp=true 200；取码 4 次全部成功（"Sign in to Perplexity"）
        //   到 /onboarding 即为登录态（"WELCOME TO PERPLEXITY"），之后是套餐页，不碰。
        // 没有独立 signup 页；redirectUrl 里 login-source=floatingSignup 说明它把注册并进了登录。
        signupUrl: 'https://www.perplexity.ai/',
        captcha: 'recaptcha-v2',
        // UI 语言必须固定英文：locale 会同时改 Accept-Language 和 navigator.language，
        // 站点据此渲染界面。--countries VN 默认给 vi-VN → 整站越南语（"Đăng nhập"）→ 英文选择器全失配。
        // 2026-12-08 实测：就是这个差异让探针（写死 en-US）能点到、farm 点不到。
        forceLocale: 'en-US',
        selectors: {
            // Sign In 在侧栏底部。页面上含 "Sign In" 文本的元素不止一个（隐藏弹层里也有），
            // waitForSelector 只取第一个匹配，不加 :visible 会等不到 —— 所以每个候选都带 :visible，
            // 再用 Playwright 的文本精确匹配语法（引号裹、无空格）避免子串命中。
            // Sign In 是 <button>（没有 href），在侧栏底部，稳定后是第 13 个可点元素。
            // 页面语言随出口走：有时被切成越南语（"Đăng nhập"），所以中英越都留候选。
            // 关键不是选择器而是时序 —— goto 后必须等 DOM 稳定（perplexity 在 networkidle 后还会再跳一次）。
            gatewayButton: [
                'button:visible:text-is("Sign In")',
                'button:visible:text-is("Đăng nhập")',
                'button:visible:text-is("登录")',
                'button:visible:has-text("Sign In")',
                'button:visible:has-text("Đăng nhập")',
                'a:visible:has-text("Sign In")',
            ],
            emailInput: ['input[name="email"][autocomplete="email"]', 'input[name="email"]'],
            // 分格码格子无 id/name/autocomplete、maxLength=1，emailOtp 用 cellPrefix:'' 兜底定位
            emailCodeInput: ['input[maxlength="1"]'],
            continueButton: ['button:has-text("Confirm")'],
            successMarker: ['text="WELCOME TO PERPLEXITY"', 'text=/welcome to perplexity/i']
        },
        flow: SIGNIN_MODAL_OTP,
        // 登录（2026-12-09 实测通过）：与注册同一条路 —— 根路径点 Sign In → Radix 弹层 →
        // 填邮箱后**没有 submit 按钮，按 Enter 提交** → 6 个 maxLength=1 的分格验证码 → 回首页即登录态。
        loginUrl: 'https://www.perplexity.ai/',
        loginSelectors: {
            // 简化候选优先：:visible:text-is() 组合在 firstUsable 的 evaluate 里判不稳（实测未命中），
            // 探针用纯 :has-text() 就能点到。复杂的放后面兜底。
            gatewayButton: ['button:has-text("Sign In")', 'button:has-text("Log in")', 'button:visible:text-is("Sign In")'],
            emailInput: ['input[name="email"][autocomplete="email"]', 'input[name="email"]'],
            submitButton: [],
            otpInput: ['input[maxlength="1"]']
        },
        successUrlPatterns: [/login-new=false/, /\/session\//, /\/onboarding/]
    }),

    // ───────────── 交易所（纯网页、邮箱注册） ─────────────
    mexc: def({
        id: 'mexc', label: 'MEXC', sku: SKU.EXCHANGE, tier: 'tier2',
        signupUrl: 'https://www.mexc.com/register',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 2, perIpPerDay: 3, minIntervalMs: 8 * 60_000 },
        // UI 语言固定英文：--countries VN 会给 vi-VN，站点据此渲染越南语界面
        forceLocale: 'en-US',
        // 远端 TP5 实测：邮箱框是 input#mx_sign_account_mixed_input（混合输入，不是 type=email）
        // 2026-12-08 实测：页面会弹「选择语言」横幅（越南语 "Chọn ngôn ngữ..."），
        // 通用 overlayClose 一个都不命中，横幅盖住 Continue 导致点击静默点空。加专属候选。
        selectors: {
            emailInput: ['input#mx_sign_account_mixed_input', 'input[aria-label*="email" i]', 'input[type="email"]'],
            continueButton: ['button[type="submit"]', 'button:has-text("Continue")'],
            submitButton: ['button[type="submit"]', 'button:has-text("Continue")'],
            // 语言横幅是 Ant Design Modal：关闭键是 button.ant-modal-close[aria-label="Close"]，
            // innerText 为空 —— 用 :has-text("Close") 匹配不到（实测 Close 数=0），必须按 aria-label 选。
            // 2026-12-08 实测：不关横幅时 Continue 被盖住，点击静默点空，pre_check 都不发。
            overlayClose: [
                'button.ant-modal-close[aria-label="Close"]',
                'button[aria-label="Close"]',
                'button[aria-label*="close" i]',
            ],
        },
        flow: BANNER_EMAIL_RECAPTCHA_OTP
    }),
    gate: def({
        id: 'gate', label: 'Gate.io', sku: SKU.EXCHANGE, tier: 'tier2',
        signupUrl: 'https://www.gate.io/signup',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'recaptcha-v2',
        flow: EMAIL_SIGNUP
    }),
    kucoin: def({
        id: 'kucoin', label: 'KuCoin', sku: SKU.EXCHANGE, tier: 'tier2',
        signupUrl: 'https://www.kucoin.com/ucenter/signup',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'recaptcha-v2',
        flow: EMAIL_SIGNUP
    }),
    lbank: def({
        id: 'lbank', label: 'LBank', sku: SKU.EXCHANGE, tier: 'tier2',
        // 远端 TP5 实测：/register 是 404 类入口，真正可用的是 /login?type=register
        signupUrl: 'https://www.lbank.com/login?type=register',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'none',
        limits: { perEnvPerDay: 3, perIpPerDay: 4, minIntervalMs: 5 * 60_000 },
        flow: EMAIL_SIGNUP
    }),
    weex: def({
        id: 'weex', label: 'WEEX', sku: SKU.EXCHANGE, tier: 'tier2',
        signupUrl: 'https://www.weex.com/register',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'cloudflare-turnstile',
        // 远端 TP5 实测：邮箱框 name=username
        selectors: {
            emailInput: ['input[name="username"]', 'input[placeholder*="email" i]', 'input[type="email"]'],
            continueButton: ['button:has-text("Sign up")', 'button[type="submit"]'],
            submitButton: ['button:has-text("Sign up")', 'button[type="submit"]']
        },
        flow: EMAIL_FIRST_THEN_OTP
    }),
    okx: def({
        id: 'okx', label: 'OKX', sku: SKU.EXCHANGE, tier: 'tier1',
        signupUrl: 'https://www.okx.com/account/register',
        phoneStage: PHONE_STAGE.KYC, captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 1, perIpPerDay: 1, minIntervalMs: 30 * 60_000 },
        flow: EMAIL_SIGNUP
    }),
    bybit: def({
        id: 'bybit', label: 'Bybit', sku: SKU.EXCHANGE, tier: 'tier1',
        signupUrl: 'https://www.bybit.com/register',
        phoneStage: PHONE_STAGE.KYC, captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 1, perIpPerDay: 1, minIntervalMs: 30 * 60_000 },
        flow: EMAIL_SIGNUP
    }),
    binance: def({
        id: 'binance', label: 'Binance', sku: SKU.EXCHANGE, tier: 'tier1',
        signupUrl: 'https://accounts.binance.com/register',
        phoneStage: PHONE_STAGE.KYC, captcha: 'cloudflare-turnstile',
        limits: { perEnvPerDay: 1, perIpPerDay: 1, minIntervalMs: 30 * 60_000 },
        flow: EMAIL_SIGNUP
    }),

    // ───────────── Google / 邮箱池 ─────────────
    google: def({
        id: 'google', label: 'Google / Gmail', sku: SKU.GOOGLE, tier: 'premium',
        signupUrl: 'https://accounts.google.com/signup/v2/createaccount?flowName=GlifWebSignIn&flowEntry=SignUp',
        emailMode: 'self', phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        // 账号邮箱域就是 gmail.com —— 不写这条会落到 options.emailDomain（默认 example.com），
        // 账本与身份树就会记成一个不存在的地址。
        emailDomain: 'gmail.com',
        limits: { perEnvPerDay: 1, perIpPerDay: 2, minIntervalMs: 20 * 60_000 },
        warmup: { pages: 4, dwellMs: [8000, 20000] },
        // 指纹目录由「身份根」推导，不再一次一随机：一个身份树下的账号共用一台设备，
        // 复用同一 profile 时能带上登录态，避免 Google 把每次运行当成新设备（2026-12-09）。
        identityBound: true,
        flow: [{ kind: 'delegate', handler: 'gmail' }]
    }),
    outlook: def({
        id: 'outlook', label: 'Outlook / Microsoft', sku: SKU.WEBMAIL, tier: 'standard',
        signupUrl: 'https://signup.live.com/signup',
        emailMode: 'self', phoneStage: PHONE_STAGE.NONE,
        // ★ 不是 recaptcha-v2（2026-12-09 probe 实测纠正）：outlook 挂的是两个风控组件
        //   fpt.live.com      Microsoft Fraud Prevention Token（设备指纹采集）
        //   iframe.hsprotect.net  Human Security（前身 PerimeterX，纯行为生物识别，无题目可解）
        // 原标注 recaptcha-v2 会让 vision 策略按「看图说话」处理，方向完全错。
        captcha: 'human-security',
        limits: { perEnvPerDay: 2, perIpPerDay: 3, minIntervalMs: 10 * 60_000 },
        // 2026-12-09 probe 实测（vn-a06 越南出口，页面正常加载）：
        //   title = "Create your Microsoft account"
        //   文案  = "Enter your email address." 按钮 [Next] [Help and feedback]
        //   输入  = input#floatingLabelInput4[name="email"][aria-label="Email"]（页面只有一个 input）
        // 密码框在点 Next 之后才渲染，后续还有姓名/生日段（微软多段注册）。
        selectors: {
            // 删掉从 mexc 抄错的 input#mx_sign_account_mixed_input —— 微软页面上不存在，
            // 放在首位会让每次查找都先空等一个不存在的选择器。
            emailInput: ['input#floatingLabelInput4[name="email"]', 'input[name="email"][aria-label*="mail" i]', 'input[type="email"]', 'input[name="email"]'],
            passwordInput: ['input[type="password"]', 'input[name="passwd"]', 'input#i0118'],
            // 推进按钮文案是 Next（不是 submit 文案的 continue）
            continueButton: ['button:has-text("Next")', 'button[type="submit"]', 'input[type="submit"]'],
            submitButton: ['button:has-text("Next")', 'button[type="submit"]', 'input[type="submit"]']
        },
        flow: EMAIL_VERIFY_FIRST_SIGNUP
    }),
    proton: def({
        id: 'proton', label: 'Proton Mail', sku: SKU.WEBMAIL, tier: 'standard',
        signupUrl: 'https://account.proton.me/mail/signup',
        emailMode: 'self', phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        flow: EMAIL_SIGNUP
    }),
    zoho: def({
        id: 'zoho', label: 'Zoho Mail', sku: SKU.WEBMAIL, tier: 'standard',
        // 远端 TP5 实测：通用账号页 accounts.zoho.com/signup 进不到邮箱注册表单，
        // Zoho Mail 的入口是 www.zoho.com/mail/，进去后选 personal 计划再走表单
        signupUrl: 'https://www.zoho.com/mail/',
        emailMode: 'self', phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        flow: EMAIL_SIGNUP
    }),

    // ───────────── 云与基建 ─────────────
    cloudflare: def({
        id: 'cloudflare', label: 'Cloudflare', sku: SKU.CLOUD, tier: 'standard',
        signupUrl: 'https://dash.cloudflare.com/sign-up',
        phoneStage: PHONE_STAGE.NONE, captcha: 'cloudflare-turnstile',
        flow: EMAIL_SIGNUP
    }),
    digitalocean: def({
        id: 'digitalocean', label: 'DigitalOcean', sku: SKU.CLOUD, tier: 'standard',
        signupUrl: 'https://cloud.digitalocean.com/registrations/new',
        phoneStage: PHONE_STAGE.NONE,
        // 2026-12-07 实测提交后：POST /graphql/public/register 200 +
        // POST /api/v1/registrations/email 302，然后整页跳到
        //   /security/registrations  正文 "In order to keep DigitalOcean bot-free,
        //   please complete this security check"
        // 挑战链路（2026-12-08 端到端跑通后更正）：这一屏其实是**两层**挑战串起来，
        // 先 Friendly Captcha（eb15f.digitalocean.com/fc/gt2/public_key/… + /pows/{split,check,started}，
        // 判定是风险分不是 PoW，注入合法结果即可过），再叠一层 Arkose FunCaptcha
        // （gameType=4、instruction_string=coordinatesmatch、waves=2，题目图走 /rtig/image）。
        // 之前的 'friendly-captcha' / 'recaptcha-v2' 都只描述了前半段，真正卡住注册的是后半段。
        // 求解见 farm/tools/arkose_coords.py + farm/core/adapters/arkose-coords.mjs。
        // 注意：拿到 Arkose 之后并不等于账号可用 —— 注册成功只落
        // /welcome?onboarding_step=confirm_email_address，还要走邮箱确认；
        // 之后首次登录还会再要一次 6 位邮件验证码。
        captcha: 'arkose-coordinatesmatch',
        // Arkose coordinatesmatch 是**多波次**题（waves=2），必须连过两题才算过；
        // 单题通过只代表「进入下一波」。求解见 flow.solveArkoseCoordinates。
        arkoseWaves: 2,
        // 2026-12-07 子 agent 只读补采：首屏只有 TOS checkbox + 三个 SSO 按钮，
        // 勾 TOS 并点 "Sign Up with Email" 后 URL 才切到 /registrations/email，
        // 那时才出现三个带 data-testid 的字段。
        selectors: {
            // TrustArc 系同意弹层：实测文案是「Agree & proceed」，按钮 id 时有时无，
            // 全局 overlayClose 里那批 Accept/Close 文案一个都命中不了 →
            // 弹层压在「Sign Up with Email」上面，点击被吞，页面停在 /registrations/new。
            overlayClose: [
                '#truste-consent-button',
                '.truste-button1',
                'button:has-text("Agree & proceed")',
                'button:has-text("Accept All")',
                'button:has-text("I Accept")',
                'button:has-text("Accept")'
            ],
            agreeCheckbox: ['#agreeTosRegistration-agreeTosRegistration', '[data-testid="checkbox-input"]'],
            gatewayButton: ['button:has-text("Sign Up with Email")'],
            nameInput: ['[data-testid="name-input"]'],
            emailInput: ['[data-testid="email-input"]'],
            passwordInput: ['[data-testid="password-input"]'],
            // 提交按钮没有 testid，只能按文案；配合 effectGateClick 防静默点空
            submitButton: ['button:has-text("Sign Up")', 'button[type="submit"]']
        },
        effectGateClick: true,
        flow: EMAIL_GATEWAY_TOS_SIGNUP,
        // 登录（2026-12-09 实测通过）：/login 是标准 email+password 表单，无 SSO 墙。
        // 首次登录在密码通过后还要一次 6 位邮件验证码（单框），必须先关 TrustArc cookie 横幅，
        // 否则 Verify Code 点不动。
        loginUrl: 'https://cloud.digitalocean.com/login',
        loginSelectors: {
            emailInput: ['input#email', 'input[type="email"]'],
            passwordInput: ['input#password', 'input[type="password"]'],
            submitButton: ['button[type="submit"]', 'button:has-text("Log In")'],
            otpInput: ['input[autocomplete="one-time-code"]', 'input#code', 'input[placeholder*="6-digit" i]'],
            dismissOverlays: ['button:has-text("Agree & proceed")', 'button:has-text("Accept All")']
        },
        successUrlPatterns: [/cloud\.digitalocean\.com\/(?!login)/]
    }),
    vultr: def({
        id: 'vultr', label: 'Vultr', sku: SKU.CLOUD, tier: 'standard',
        // 远端 TP5 实测：公开注册入口是 /register/（my.vultr.com 是登录后）
        signupUrl: 'https://www.vultr.com/register/',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        flow: EMAIL_SIGNUP
    }),

    // ───────────── SaaS / 生产力 ─────────────
    notion: def({
        id: 'notion', label: 'Notion', sku: SKU.SAAS, tier: 'standard',
        signupUrl: 'https://www.notion.so/signup',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        // 2026-12-07 实测：email+password 同屏（不分步），但推进按钮文案是 "Continue" 不是 "Sign up"，
        // 全局 submitButton 池匹配不到 → 报 SELECTOR_MISS。
        // 推进控件是 div 伪装且被 form 覆盖 → 走效果门禁
        effectGateClick: true,
        selectors: {
            // 2026-12-07 dump 实测：推进控件是 <div role="button">Continue</div>，
            // 不是 <button>。只用 button:has-text() 永远匹配不到（页面共 10 个可交互元素，无一是 button）。
            submitButton: [
                '[role="button"]:has-text("Continue")',
                'div:text-is("Continue")',
                'button:has-text("Continue")',
                'button:has-text("Sign up")',
                'button[type="submit"]'
            ]
        },
        // 登录形态实测（2026-12-07）：**邮件链接/验证码登录**，不是密码登录。
        // 提交邮箱 → notion 发 "Your Notion signup code"（链接内嵌 password=<6位码>，
        //   isSignup=false）→ 打开 https://app.notion.com/loginwithemail?... → 落 /onboarding。
        // 首屏那个 password 输入是 aria-hidden/tabindex=-1 的诱饵框，永远不可操作。
        // 因此 notion 走 loginMode: 'emailLink'，注册时设的密码对它无效。
        loginMode: 'emailLink',
        // 注册即激活：提交后 notion 发 isSignup=true 的码信，链接打开直接落 /onboarding。
        // 不接这一步的话，success 只代表"邮箱已登记"，拿不到可用登录态。
        linkMatch: /app\.notion\.com\/loginwithemail/,
        landOn: [{ urlPattern: '/onboarding' }, { urlPattern: '/workspace' }],
        loginUrl: 'https://www.notion.so/login',
        loginLinkMatch: /app\.notion\.com\/loginwithemail/,
        loginSelectors: {
            emailInput: ['input[type="email"]'],
            submitButton: ['[role="button"]:has-text("Continue")', 'div:text-is("Continue")', 'button:has-text("Continue")']
        },
        successUrlPatterns: ['/onboarding', '/workspace', 'notion.so/'],
        // 注册即激活：提交 → 发 isSignup=true 的码信 → 打开链接直接落 /onboarding
        flow: EMAIL_CODE_SIGNUP_ACTIVATE
    }),
    figma: def({
        id: 'figma', label: 'Figma', sku: SKU.SAAS, tier: 'standard',
        signupUrl: 'https://www.figma.com/signup',
        phoneStage: PHONE_STAGE.NONE,
        // 2026-12-07 实测：figma 用的是 Arkose FunCaptcha（提交只发 /api/arkose/on_for_user），
        // 原标注 recaptcha-v2 是错的 —— 正是它让 vision 策略匹配不上（'暂无对应视觉策略'）。
        captcha: 'arkose',
        // 2026-12-06 trace 实测：首屏是「Continue with Google / Continue with email」二选一，
        // 通用 continueButton 池会误点 Google SSO；必须点 email 那条才出密码框。
        selectors: {
            // 远端 TP5 实测：WEEX 的邮箱框 name=username
            emailInput: ['input[name="username"]', 'input[placeholder*="email" i]', 'input[type="email"]'],
            continueButton: ['button:has-text("Continue with email")', 'a:has-text("Continue with email")', '[role="button"]:has-text("Continue with email")'],
            passwordInput: ['input[type="password"]'],
            // 提交后 figma 发 6 位码；单框与分格两种渲染都覆盖
            emailCodeInput: [
                'input[autocomplete="one-time-code"]',
                'input[name="code"]',
                'input[inputmode="numeric"]',
                'input[maxlength="6"]'
            ],
            verifyButton: ['button:has-text("Verify")', 'button:has-text("Continue")', 'button[type="submit"]'],
            successMarker: ['a[href="/files"]', '[data-testid="profile-button"]', '[aria-label*="account" i]']
        },
        // 登录（farm login 用）：实测邮箱+密码同屏，提交按钮文案 "Log in"，
        // 成功后落地 /files/team/.../recents。登录不走验证码，不需要热接管。
        loginUrl: 'https://www.figma.com/login',
        loginSelectors: {
            emailInput: ['input[type="email"]', '#email'],
            passwordInput: ['#current-password', 'input[type="password"]'],
            submitButton: ['button:has-text("Log in")', 'button[type="submit"]']
        },
        successUrlPatterns: ['/files', '/dashboard'],
        flow: EMAIL_MAGIC_LINK_SIGNUP,
        // 验证链接的域名约束：只认 figma 自己发的，避免把邮件里的跟踪/退订链接当验证链接打开
        linkMatch: 'figma\\.com/(email/link_redirect|verify)'
    }),
    canva: def({
        id: 'canva', label: 'Canva', sku: SKU.SAAS, tier: 'standard',
        // 2026-12-08 完整走通三步（vn-a08 Viettel 出口，页面为英文，未跳越南站）：
        //   ① 首屏只有三个 SSO 按钮，点 button[aria-label="Continue with email"] 才出邮箱框
        //   ② 邮箱 input[name="username"]（type=text，autocomplete="username webauthn"）→ Continue
        //      回执 POST /_ajax/authnflow/user-authentication-methods 200 判定新账号
        //   ③ 同 URL 切到姓名页 input[autocomplete="name"] → Continue
        //   ④ 同 URL 切到验证码页 input[autocomplete="one-time-code"] maxLength=6（单框）
        //   全程没有密码步骤。
        // 2026-12-07 曾记录 /signup 会 302 到 /vi_vn/signup/；这次同一出口没跳。可能是 canva 改了
        // 策略或 IP 地理库不同 —— 不写死「一定跳越南站」，跑时看 finalUrl 为准。
        signupUrl: 'https://www.canva.com/signup/',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        // 整站用 Emotion 哈希 class，没有 data-testid；按钮监听挂在指针事件上 → 走效果门禁
        effectGateClick: true,
        selectors: {
            gatewayButton: ['button[aria-label="Continue with email"]', 'button:has-text("Continue with email")'],
            // 一律用 autocomplete / name 精确锚定：邮箱框 name=username、姓名框 autocomplete=name，
            // 用宽泛 [name*=name] 会匹配串（实测姓名框里被带进了邮箱前缀）
            emailInput: ['input[name="username"][autocomplete*="username"]', 'input[name="username"]'],
            continueButton: ['button:has-text("Continue")'],
            nameInput: ['input[autocomplete="name"]'],
            emailCodeInput: ['input[autocomplete="one-time-code"]'],
            passwordInput: ['input[type="password"]'],
            submitButton: ['button:has-text("Continue")']
        },
        flow: EMAIL_GATEWAY_OTP_SIGNUP,
        // 登录（2026-12-09 实测通过）：首屏同样是 SSO 按钮墙，必须先点 Continue with email；
        // 之后是**纯邮箱码登录**，没有密码步骤，所以 loginSelectors 不声明 passwordInput。
        loginUrl: 'https://www.canva.com/login/',
        loginSelectors: {
            gatewayButton: ['button[aria-label="Continue with email"]', 'button:has-text("Continue with email")'],
            emailInput: ['input[name="username"][autocomplete*="username"]', 'input[name="username"]'],
            submitButton: ['button:has-text("Continue")', 'button[type="submit"]'],
            otpInput: ['input[autocomplete="one-time-code"]', 'input[name="code"]']
        },
        successUrlPatterns: [/canva\.com\/(?!login|signup)/]
    }),
    github: def({
        id: 'github', label: 'GitHub', sku: SKU.SAAS, tier: 'standard',
        signupUrl: 'https://github.com/signup',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 1, perIpPerDay: 2, minIntervalMs: 15 * 60_000 },
        flow: EMAIL_SIGNUP
    }),

    // ───────────── 流媒体 ─────────────
    netflix: def({
        id: 'netflix', label: 'Netflix', sku: SKU.MEDIA, tier: 'standard',
        signupUrl: 'https://www.netflix.com/signup',
        phoneStage: PHONE_STAGE.NONE, captcha: 'none',
        limits: { perEnvPerDay: 3, perIpPerDay: 5, minIntervalMs: 3 * 60_000 },
        flow: EMAIL_SIGNUP
    }),
    spotify: def({
        id: 'spotify', label: 'Spotify', sku: SKU.MEDIA, tier: 'standard',
        // 2026-12-07 实测两条：
        //  · /signup 会 302 到 /vn-vi/signup/（越南语站，但表单结构正常、可注册）
        //  · /us/signup 不重定向，可页面正文直接写 "Looks like you're in Vietnam.
        //    You'll need to sign up on a different page." —— 站点按 IP 强拒
        // 所以只能走地区站。用 /signup 让它自然跳转，选择器全部锚定结构属性
        // （data-testid="submit" / name="username"），与语言无关。
        signupUrl: 'https://www.spotify.com/signup',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        // 2026-12-06 实测：邮箱字段的 name 是 username（type=email），继续按钮文案是 Next。
        // 2026-12-07 复盘：点 Next 后 validate 接口 200 但页面不推进，当时判为「站点侧门控」——
        // 那是在没有 effectGate 的情况下判的（只看了接口 200）。现在用效果门禁重测一次：
        //   若报「效果=network 但页面不动」→ 确认站点侧门控；
        //   若报 CLICK_NO_EFFECT → 说明当初是点击根本没生效，判断需要推翻。
        effectGateClick: true,
        selectors: {
            emailInput: ['input[name="username"]', 'input[type="email"]'],
            // 全部用结构属性：地区站文案会变，data-testid 不会
            continueButton: ['[data-testid="submit"]', 'button:has-text("Next")', 'button[type="submit"]'],
            submitButton: ['[data-testid="submit"]', 'button[type="submit"]'],
            passwordInput: ['input[type="password"]']
        },
        flow: EMAIL_STAGED_SIGNUP
    })
});

export function resolveTarget(id) {
    const t = TARGETS[String(id || '').trim().toLowerCase()];
    if (!t) {
        const e = new Error(`未知目标: ${id}`);
        e.code = 'UNKNOWN_TARGET';
        throw e;
    }
    return t;
}

export function listTargets({ sku, tier } = {}) {
    return Object.values(TARGETS).filter((t) => (!sku || t.sku === sku) && (!tier || t.tier === tier));
}

export function listSkus() {
    const out = {};
    for (const t of Object.values(TARGETS)) (out[t.sku] ??= []).push(t.id);
    return out;
}

export default { TARGETS, SKU, PHONE_STAGE, SELECTORS, resolveTarget, listTargets, listSkus };
