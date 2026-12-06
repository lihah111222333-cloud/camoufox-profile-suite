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
    emailInput: [
        'input[type="email"]',
        'input[name="email"]',
        'input[autocomplete="email"]',
        'input[id*="email" i]',
        'input[name="username"]',
        'input[autocomplete="username"]',
        'input[placeholder*="Email" i]'
    ],
    passwordInput: [
        'input[type="password"]',
        'input[name="password"]',
        'input[autocomplete="new-password"]',
        'input[autocomplete="current-password"]'
    ],
    confirmPassword: [
        'input[name="confirmPassword"]',
        'input[name="password2"]',
        'input[autocomplete="new-password"]:nth-of-type(2)'
    ],
    nameInput: [
        'input[name="name"]',
        'input[name="full_name"]',
        'input[name="firstname"]',
        'input[autocomplete="name"]'
    ],
    firstNameInput: [
        'input#firstNameInput',
        'input#sfirstname',
        'input[name="firstName"]',
        'input[name="firstname"]',
        'input[autocomplete="given-name"]'
    ],
    lastNameInput: [
        'input#lastNameInput',
        'input#lastname',
        'input[name="lastName"]',
        'input[name="lastname"]',
        'input[autocomplete="family-name"]'
    ],
    usernameInput: [
        'input#username',
        'input[name="username"]',
        'input[autocomplete="username"]'
    ],
    agreeCheckbox: [
        'input[type="checkbox"][name*="agree" i]',
        'input[type="checkbox"][name*="terms" i]',
        'input[type="checkbox"][name="tos"]',
        '[data-testid*="terms" i] input[type="checkbox"]',
        'input[type="checkbox"]'
    ],
    cookieAccept: [
        'button:has-text("Accept all cookies")',
        'button:has-text("ACCEPT ALL COOKIES")',
        'button:has-text("Accept all")',
        '[data-testid="cookie-opt-in-button"]'
    ],
    emailOptionButton: [
        'button:has-text("Continue with email")',
        'button:has-text("Sign Up with Email")',
        'button:has-text("Sign up with email")',
        'button:has-text("Email")',
        'input[type="radio"][value*="email" i]'
    ],
    planNextButton: [
        'button:has-text("Next")',
        'button:has-text("Create Account")',
        'button:has-text("Sign up")',
        'button:has-text("Get Started")'
    ],
    submitButton: [
        'button[type="submit"]',
        'input[type="submit"]',
        '[data-testid*="submit" i]',
        '[data-testid="continue"]',
        '[data-testid="primaryButton"]',
        'button:has-text("Continue")',
        'button:has-text("Next")',
        'button:has-text("Register")',
        'button:has-text("Sign up")',
        'button:has-text("Sign Up")',
        'button:has-text("Create account")',
        'button:has-text("Create Account")',
        'div[role="button"]:has-text("Continue")',
        'button:has-text("注册")'
    ],
    phoneInput: [
        'input[type="tel"]',
        'input[name="phone"]',
        'input[name="mobile"]',
        'input[name="r_address/1.phone"]',
        'input[autocomplete="tel"]'
    ],
    codeInput: [
        'input[autocomplete="one-time-code"]',
        'input[name="code"]',
        'input[name="otp"]',
        '[data-testid*="verification-code" i]',
        'input[inputmode="numeric"]:not([name*="year" i]):not([name*="birth" i]):not([name*="day" i]):not([name*="month" i]):not([name*="age" i]):not([type="number"])'
    ],
    emailCodeInput: [
        'input[autocomplete="one-time-code"]',
        'input[name="emailCode"]',
        'input[name="code"]',
        'input[name="otp"]',
        '[data-testid*="email-code" i] input',
        '[data-testid*="verification" i] input',
        'input[placeholder*="code" i]',
        'input[placeholder*="otp" i]',
        'input[inputmode="numeric"]:not([name*="year" i]):not([name*="birth" i]):not([name*="day" i]):not([name*="month" i]):not([name*="age" i]):not([type="number"])'
    ],
    captchaFrames: [
        'iframe[src*="recaptcha"]',
        'iframe[src*="hcaptcha"]',
        'iframe[src*="turnstile"]',
        'iframe[src*="challenges.cloudflare.com"]',
        '#challenge-running',
        '.cf-turnstile',
        '[data-sitekey]'
    ],
    successMarker: [
        '[data-testid*="user-menu" i]',
        '[data-testid*="account" i]',
        'a[href*="/account"]',
        'a[href*="/settings"]',
        'a[href*="/dashboard"]',
        '[aria-label*="profile" i]'
    ]
});

const COMMON = Object.freeze({
    sku: null,
    tier: 'standard',
    webOnly: true,
    emailMode: 'catchall',       // catchall = 自有域名别名 | external = 号池邮箱
    phoneStage: PHONE_STAGE.NONE,
    captcha: 'none',
    probeStatus: 'verified',
    limits: Object.freeze({ perEnvPerDay: 2, perIpPerDay: 3, minIntervalMs: 5 * 60_000 }),
    warmup: Object.freeze({ pages: 2, dwellMs: [3000, 9000] }),
    selectors: Object.freeze({}),
    flow: Object.freeze([])
});

function def(o) {
    return {
        ...COMMON,
        ...o,
        limits: { ...COMMON.limits, ...(o.limits || {}) },
        warmup: { ...COMMON.warmup, ...(o.warmup || {}) },
        selectors: o.selectors || {}
    };
}

/** 一步填表 + 邮箱 OTP 验证（通用 SaaS / 云标准流） */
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

/** 两步邮箱注册（先填邮箱点继续 → 验证码/密码 → 邮箱 OTP） */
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

/** 无密码邮箱魔术码/OTP 登录即注册（Claude / Notion / Canva 等） */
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
    claude: def({
        id: 'claude', label: 'Anthropic / Claude', sku: SKU.AI, tier: 'premium',
        signupUrl: 'https://claude.ai/login',
        phoneStage: PHONE_STAGE.NONE,
        captcha: 'cloudflare-turnstile',
        limits: { perEnvPerDay: 1, perIpPerDay: 2, minIntervalMs: 15 * 60_000 },
        selectors: {
            emailInput: ['input#email', '[data-testid="email"]', 'input[type="email"]'],
            submitButton: ['[data-testid="continue"]', 'button[type="submit"]:has-text("Continue with email")', 'button[type="submit"]']
        },
        flow: PASSWORDLESS_EMAIL_OTP
    }),
    chatgpt: def({
        id: 'chatgpt', label: 'Google / Gemini', sku: SKU.AI, tier: 'premium',
        signupUrl: 'https://accounts.google.com/signup/v2/createaccount?flowName=GlifWebSignIn&flowEntry=SignUp',
        emailMode: 'self',
        phoneStage: PHONE_STAGE.NONE,
        captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 1, perIpPerDay: 2, minIntervalMs: 20 * 60_000 },
        warmup: { pages: 4, dwellMs: [8000, 20000] },
        flow: [{ kind: 'delegate', handler: 'gmail' }]
    }),
    perplexity: def({
        id: 'perplexity', label: 'Perplexity', sku: SKU.AI, tier: 'standard',
        signupUrl: 'https://www.perplexity.ai/',
        captcha: 'cloudflare-turnstile',
        probeStatus: 'verified',
        selectors: {
            emailOptionButton: ['button:has-text("Sign In")', 'button:has-text("Sign up")', 'button:has-text("Continue with email")'],
            emailInput: ['input[type="email"]', 'input[placeholder*="email" i]']
        },
        flow: PASSWORDLESS_EMAIL_OTP
    }),

    // ───────────── 交易所（纯网页、邮箱注册） ─────────────
    mexc: def({
        id: 'mexc', label: 'MEXC', sku: SKU.EXCHANGE, tier: 'tier2',
        signupUrl: 'https://www.mexc.com/register',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 2, perIpPerDay: 3, minIntervalMs: 8 * 60_000 },
        selectors: {
            emailInput: ['input#mx_sign_account_mixed_input', 'input[aria-label*="email" i]', 'input[type="text"]'],
            submitButton: ['button[type="submit"]', 'button:has-text("Continue")']
        },
        flow: EMAIL_FIRST_THEN_OTP
    }),
    gate: def({
        id: 'gate', label: 'Gate.com', sku: SKU.EXCHANGE, tier: 'tier2',
        signupUrl: 'https://www.gate.com/signup',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'recaptcha-v2',
        probeStatus: 'verified',
        selectors: {
            emailOptionButton: ['button:has-text("Create Account")', 'input[type="radio"][value*="email" i]', 'button:has-text("Email")', '[role="tab"]:has-text("Email")'],
            emailInput: ['input[name="email"]', 'input[type="email"]', 'input[placeholder*="Email" i]']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'check', to: 'agreeCheckbox', optional: true },
            { kind: 'click', to: 'emailOptionButton', optional: true, timeout: 6000 },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'fill', to: 'passwordInput', value: '$password', optional: true },
            { kind: 'check', to: 'agreeCheckbox', optional: true },
            { kind: 'captcha', optional: true },
            { kind: 'click', to: 'submitButton' },
            { kind: 'emailOtp', codeTo: 'emailCodeInput' },
            { kind: 'waitAny', to: ['successMarker'], timeout: 45000 }
        ]
    }),
    kucoin: def({
        id: 'kucoin', label: 'KuCoin', sku: SKU.EXCHANGE, tier: 'tier2',
        signupUrl: 'https://www.kucoin.com/ucenter/signup',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'recaptcha-v2',
        probeStatus: 'verified',
        selectors: {
            emailInput: ['input[placeholder*="Email/Phone" i]', 'input[name="email"]', 'input#email', 'input[type="text"]'],
            agreeCheckbox: ['input[type="checkbox"]'],
            submitButton: ['button:has-text("Unlock Your Bonus Now")', 'button:has-text("Sign Up")', 'button:has-text("Continue")', 'button[type="submit"]']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'check', to: 'agreeCheckbox', optional: true },
            { kind: 'captcha', optional: true },
            { kind: 'click', to: 'submitButton' },
            { kind: 'emailOtp', codeTo: 'emailCodeInput' },
            { kind: 'fill', to: 'passwordInput', value: '$password', optional: true },
            { kind: 'click', to: 'submitButton', optional: true },
            { kind: 'waitAny', to: ['successMarker'], timeout: 45000 }
        ]
    }),
    lbank: def({
        id: 'lbank', label: 'LBank', sku: SKU.EXCHANGE, tier: 'tier2',
        signupUrl: 'https://www.lbank.com/login?type=register',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'none',
        limits: { perEnvPerDay: 3, perIpPerDay: 4, minIntervalMs: 5 * 60_000 },
        selectors: {
            emailInput: ['input[autocomplete="username"]', 'input[placeholder*="Email" i]'],
            submitButton: ['button:has-text("Continue")', 'button[type="submit"]']
        },
        flow: EMAIL_FIRST_THEN_OTP
    }),
    weex: def({
        id: 'weex', label: 'WEEX', sku: SKU.EXCHANGE, tier: 'tier2',
        signupUrl: 'https://www.weex.com/register',
        phoneStage: PHONE_STAGE.WITHDRAWAL, captcha: 'cloudflare-turnstile',
        selectors: {
            emailInput: ['input[name="username"]', 'input[placeholder*="email" i]'],
            submitButton: ['button:has-text("Sign up")', 'button[type="submit"]']
        },
        flow: EMAIL_FIRST_THEN_OTP
    }),
    gemini_ex: def({
        id: 'gemini_ex', label: 'Gemini Exchange', sku: SKU.EXCHANGE, tier: 'tier1',
        signupUrl: 'https://exchange.gemini.com/register',
        phoneStage: PHONE_STAGE.KYC, captcha: 'cloudflare-turnstile',
        probeStatus: 'verified',
        limits: { perEnvPerDay: 1, perIpPerDay: 2, minIntervalMs: 15 * 60_000 },
        selectors: {
            cookieAccept: ['[data-testid="cookie-accept-all"]', 'button:has-text("Accept all")'],
            emailInput: ['[data-testid="emailAddressInput"]', 'input[name="email"]'],
            submitButton: ['[data-testid="submitRegistration"]', 'button[type="submit"]']
        },
        flow: EMAIL_FIRST_THEN_OTP
    }),
    okx: def({
        id: 'okx', label: 'OKX', sku: SKU.EXCHANGE, tier: 'tier1',
        signupUrl: 'https://www.okx.com/account/register',
        phoneStage: PHONE_STAGE.KYC, captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 1, perIpPerDay: 1, minIntervalMs: 30 * 60_000 },
        selectors: {
            planNextButton: ['button:has-text("Next")', 'button:has-text("Confirm")', 'button[type="submit"]'],
            emailInput: ['input[name="email"]', 'input[type="email"]', 'input[placeholder*="email" i]']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'click', to: 'planNextButton', optional: true, timeout: 6000 },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'check', to: 'agreeCheckbox', optional: true },
            { kind: 'captcha', optional: true },
            { kind: 'click', to: 'submitButton' },
            { kind: 'emailOtp', codeTo: 'emailCodeInput' },
            { kind: 'fill', to: 'passwordInput', value: '$password', optional: true },
            { kind: 'click', to: 'submitButton', optional: true },
            { kind: 'waitAny', to: ['successMarker'], timeout: 45000 }
        ]
    }),
    bybit: def({
        id: 'bybit', label: 'Bybit', sku: SKU.EXCHANGE, tier: 'tier1',
        signupUrl: 'https://www.bybit.com/en/register',
        phoneStage: PHONE_STAGE.KYC, captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 1, perIpPerDay: 1, minIntervalMs: 30 * 60_000 },
        selectors: {
            emailOptionButton: ['button:has-text("Create Account")', '[role="tab"]:has-text("Email")'],
            emailInput: ['input[name="email"]', 'input[type="email"]', 'input[placeholder*="Email" i]']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'check', to: 'agreeCheckbox', optional: true },
            { kind: 'click', to: 'emailOptionButton', optional: true, timeout: 6000 },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'fill', to: 'passwordInput', value: '$password', optional: true },
            { kind: 'captcha', optional: true },
            { kind: 'click', to: 'submitButton' },
            { kind: 'emailOtp', codeTo: 'emailCodeInput' },
            { kind: 'waitAny', to: ['successMarker'], timeout: 45000 }
        ]
    }),
    binance: def({
        id: 'binance', label: 'Binance', sku: SKU.EXCHANGE, tier: 'tier1',
        signupUrl: 'https://accounts.binance.com/en/register',
        phoneStage: PHONE_STAGE.KYC, captcha: 'cloudflare-turnstile',
        limits: { perEnvPerDay: 1, perIpPerDay: 1, minIntervalMs: 30 * 60_000 },
        selectors: {
            emailInput: ['input[name="username"]', 'input[autocomplete="username"]', 'input[aria-label*="email" i]'],
            submitButton: ['button:has-text("Register")', 'button:has-text("Continue")', 'button:has-text("Next")', 'button[type="submit"]']
        },
        flow: EMAIL_FIRST_THEN_OTP
    }),

    // ───────────── Google / 邮箱池 ─────────────
    google: def({
        id: 'google', label: 'Google / Gmail', sku: SKU.GOOGLE, tier: 'premium',
        signupUrl: 'https://accounts.google.com/signup/v2/createaccount?flowName=GlifWebSignIn&flowEntry=SignUp',
        emailMode: 'self', phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 1, perIpPerDay: 2, minIntervalMs: 20 * 60_000 },
        warmup: { pages: 4, dwellMs: [8000, 20000] },
        flow: [{ kind: 'delegate', handler: 'gmail' }]
    }),
    outlook: def({
        id: 'outlook', label: 'Outlook / Microsoft', sku: SKU.WEBMAIL, tier: 'standard',
        signupUrl: 'https://signup.live.com/signup',
        emailMode: 'self', phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        limits: { perEnvPerDay: 2, perIpPerDay: 3, minIntervalMs: 10 * 60_000 },
        selectors: {
            emailInput: ['input[type="email"]', 'input[name="email"]', 'input[aria-label="Email"]'],
            domainDropdown: ['#domainDropdownId', 'button[id*="domainDropdown"]'],
            submitButton: ['[data-testid="primaryButton"]', 'button[type="submit"]']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'click', to: 'submitButton' },
            // Microsoft 检测到 @outlook.com 后会切到 "New email + @outlook.com 下拉框" 模式，此时只填 localpart
            { kind: 'fill', to: 'emailInput', value: '$username', ifPresent: 'domainDropdown', ifPresentTimeout: 4500 },
            { kind: 'click', to: 'submitButton', ifPresent: 'domainDropdown', ifPresentTimeout: 1500 },
            { kind: 'fill', to: 'passwordInput', value: '$password' },
            { kind: 'click', to: 'submitButton' },
            { kind: 'fill', to: 'firstNameInput', value: '$firstName', optional: true, timeout: 6000 },
            { kind: 'fill', to: 'lastNameInput', value: '$lastName', optional: true, timeout: 4000 },
            { kind: 'click', to: 'submitButton', optional: true, timeout: 4000 },
            { kind: 'captcha', optional: true },
            { kind: 'emailOtp', codeTo: 'emailCodeInput', optional: true },
            { kind: 'waitAny', to: ['successMarker', 'emailCodeInput'], timeout: 45000 }
        ]
    }),
    proton: def({
        id: 'proton', label: 'Proton Mail', sku: SKU.WEBMAIL, tier: 'standard',
        signupUrl: 'https://account.proton.me/mail/signup',
        emailMode: 'self', phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        selectors: {
            planNextButton: ['button:has-text("Free")'],
            usernameInput: ['input#username', '[data-testid="input-input-element"]'],
            passwordInput: ['input#password', 'input[type="password"]'],
            submitButton: ['[data-testid="signup-submit"]', 'button[type="submit"]', 'button:has-text("Start using Proton")', 'button:has-text("Create account")']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'fill', to: 'usernameInput', value: '$username' },
            { kind: 'fill', to: 'passwordInput', value: '$password' },
            { kind: 'fill', to: 'confirmPassword', value: '$password', optional: true, timeout: 3000 },
            { kind: 'click', to: 'planNextButton', optional: true, timeout: 5000 },
            { kind: 'click', to: 'submitButton' },
            { kind: 'captcha', optional: true },
            { kind: 'emailOtp', codeTo: 'emailCodeInput', optional: true },
            { kind: 'sms', to: 'phoneInput', codeTo: 'codeInput', optional: true },
            { kind: 'waitAny', to: ['successMarker'], timeout: 45000 }
        ]
    }),
    zoho: def({
        id: 'zoho', label: 'Zoho Mail', sku: SKU.WEBMAIL, tier: 'standard',
        signupUrl: 'https://www.zoho.com/mail/',
        emailMode: 'self', phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        selectors: {
            emailOptionButton: ['label[for="personal"]', 'input#personal'],
            usernameInput: ['input#usernameid', 'input[name="username"]'],
            emailInput: ['input#email', 'input[name="email"]', 'input#emailmoile', 'input[name="emailormobile"]'],
            firstNameInput: ['input#sfirstname', 'input#fullname', 'input[name="firstname"]'],
            lastNameInput: ['input#lastname', 'input[name="lastname"]'],
            passwordInput: ['input#password', 'input[name="password"]'],
            phoneInput: ['input#rmobile', 'input[name="rmobile"]', 'input#mobile', 'input[name="r_address/1.phone"]'],
            agreeCheckbox: ['input#tos', 'input[name="tos"]'],
            submitButton: ['input#signupbtn', 'button[type="submit"]']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'click', to: 'cookieAccept', optional: true, timeout: 3000 },
            { kind: 'click', to: 'emailOptionButton', optional: true, timeout: 5000 },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'fill', to: 'usernameInput', value: '$username', optional: true, timeout: 4000 },
            { kind: 'fill', to: 'passwordInput', value: '$password' },
            { kind: 'fill', to: 'firstNameInput', value: '$firstName', optional: true, timeout: 4000 },
            { kind: 'fill', to: 'lastNameInput', value: '$lastName', optional: true, timeout: 4000 },
            { kind: 'check', to: 'agreeCheckbox', optional: true },
            { kind: 'sms', to: 'phoneInput', codeTo: 'codeInput', optional: true },
            { kind: 'click', to: 'submitButton' },
            { kind: 'emailOtp', codeTo: 'emailCodeInput', optional: true },
            { kind: 'waitAny', to: ['successMarker', 'emailCodeInput'], timeout: 45000 }
        ]
    }),

    // ───────────── 云与基建 ─────────────
    cloudflare: def({
        id: 'cloudflare', label: 'Cloudflare', sku: SKU.CLOUD, tier: 'standard',
        signupUrl: 'https://dash.cloudflare.com/sign-up',
        phoneStage: PHONE_STAGE.NONE, captcha: 'cloudflare-turnstile',
        selectors: {
            emailInput: ['[data-testid="signup-input-email"]', 'input[name="email"]'],
            passwordInput: ['[data-testid="signup-input-password"]', 'input[name="password"]'],
            submitButton: ['[data-testid="signup-submit-button"]', 'button[type="submit"]']
        },
        flow: EMAIL_PASS_OTP
    }),
    digitalocean: def({
        id: 'digitalocean', label: 'DigitalOcean', sku: SKU.CLOUD, tier: 'standard',
        signupUrl: 'https://cloud.digitalocean.com/registrations/new',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        selectors: {
            agreeCheckbox: ['input#agreeTosRegistration-agreeTosRegistration', 'input[name="agreeTosRegistration"]'],
            emailOptionButton: ['button:has-text("Sign Up with Email")']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'check', to: 'agreeCheckbox', optional: true },
            { kind: 'click', to: 'emailOptionButton' },
            { kind: 'fill', to: 'nameInput', value: '$fullName', optional: true },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'fill', to: 'passwordInput', value: '$password' },
            { kind: 'captcha', optional: true },
            { kind: 'click', to: 'submitButton' },
            { kind: 'emailOtp', codeTo: 'emailCodeInput', optional: true },
            { kind: 'waitAny', to: ['successMarker', 'emailCodeInput'], timeout: 45000 }
        ]
    }),
    vultr: def({
        id: 'vultr', label: 'Vultr', sku: SKU.CLOUD, tier: 'standard',
        signupUrl: 'https://www.vultr.com/register/',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        selectors: {
            emailInput: ['input#register-email', 'input[autocomplete="email"]'],
            passwordInput: ['input#register-password', 'input[type="password"]'],
            agreeCheckbox: ['input#register-consent-email', 'input[name="gdpr_checkbox"]'],
            submitButton: ['button:has-text("Register with Email")', 'button[type="submit"]']
        },
        flow: EMAIL_PASS_OTP
    }),

    // ───────────── SaaS / 生产力 ─────────────
    notion: def({
        id: 'notion', label: 'Notion', sku: SKU.SAAS, tier: 'standard',
        signupUrl: 'https://app.notion.com/signup',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        selectors: {
            emailInput: ['input[type="email"]', 'input[placeholder="name@company.com"]'],
            submitButton: ['div[role="button"]:has-text("Continue")', 'button:has-text("Continue")', 'button[type="submit"]']
        },
        flow: PASSWORDLESS_EMAIL_OTP
    }),
    figma: def({
        id: 'figma', label: 'Figma', sku: SKU.SAAS, tier: 'standard',
        signupUrl: 'https://www.figma.com/signup',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        selectors: {
            emailInput: ['input#email', 'input[name="email"]'],
            submitButton: ['button[type="submit"]', 'button:has-text("Continue with email")']
        },
        flow: EMAIL_FIRST_THEN_OTP
    }),
    canva: def({
        id: 'canva', label: 'Canva', sku: SKU.SAAS, tier: 'standard',
        signupUrl: 'https://www.canva.com/signup',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        selectors: {
            emailOptionButton: ['button:has-text("Continue with email")'],
            emailInput: ['input[name="username"]', 'input[type="email"]'],
            submitButton: ['button[type="submit"]', 'button:has-text("Continue")']
        },
        flow: PASSWORDLESS_EMAIL_OTP
    }),
    github: def({
        id: 'github', label: 'GitHub', sku: SKU.SAAS, tier: 'standard',
        signupUrl: 'https://github.com/signup',
        phoneStage: PHONE_STAGE.NONE, captcha: 'arkose',
        probeStatus: 'ip_403_datacenter',
        limits: { perEnvPerDay: 1, perIpPerDay: 2, minIntervalMs: 15 * 60_000 },
        selectors: {
            emailInput: ['input#email', 'input[name="user[email]"]', 'input[type="email"]'],
            passwordInput: ['input#password', 'input[name="user[password]"]', 'input[type="password"]'],
            usernameInput: ['input#login', 'input[name="user[login]"]']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'fill', to: 'passwordInput', value: '$password' },
            { kind: 'fill', to: 'usernameInput', value: '$username', optional: true },
            { kind: 'captcha', optional: true },
            { kind: 'click', to: 'submitButton' },
            { kind: 'emailOtp', codeTo: 'emailCodeInput' },
            { kind: 'waitAny', to: ['successMarker'], timeout: 45000 }
        ]
    }),

    // ───────────── 流媒体 ─────────────
    netflix: def({
        id: 'netflix', label: 'Netflix', sku: SKU.MEDIA, tier: 'standard',
        signupUrl: 'https://www.netflix.com/signup/registration',
        phoneStage: PHONE_STAGE.NONE, captcha: 'none',
        limits: { perEnvPerDay: 3, perIpPerDay: 5, minIntervalMs: 3 * 60_000 },
        selectors: {
            planNextButton: ['button:has-text("Next")', '[data-uia="continue-btn"]'],
            emailInput: ['input[name="email"]', 'input[type="email"]', 'input#id_email'],
            passwordInput: ['input[name="password"]', 'input[type="password"]', 'input#id_password']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'click', to: 'planNextButton', optional: true, timeout: 6000 },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'fill', to: 'passwordInput', value: '$password' },
            { kind: 'click', to: 'submitButton' },
            { kind: 'waitAny', to: ['successMarker'], timeout: 45000 }
        ]
    }),
    spotify: def({
        id: 'spotify', label: 'Spotify', sku: SKU.MEDIA, tier: 'standard',
        signupUrl: 'https://www.spotify.com/signup',
        phoneStage: PHONE_STAGE.NONE, captcha: 'recaptcha-v2',
        selectors: {
            emailInput: ['input#username', 'input[name="username"]', 'input[type="email"]'],
            submitButton: ['[data-testid="submit"]', 'button:has-text("Next")', 'button[type="submit"]']
        },
        flow: [
            { kind: 'goto', url: '$signupUrl' },
            { kind: 'click', to: 'cookieAccept', optional: true, timeout: 3000 },
            { kind: 'fill', to: 'emailInput', value: '$email' },
            { kind: 'click', to: 'submitButton' },
            { kind: 'fill', to: 'passwordInput', value: '$password' },
            { kind: 'click', to: 'submitButton' },
            { kind: 'fill', to: 'nameInput', value: '$fullName', optional: true },
            { kind: 'captcha', optional: true },
            { kind: 'emailOtp', codeTo: 'emailCodeInput', optional: true },
            { kind: 'waitAny', to: ['successMarker'], timeout: 45000 }
        ]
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
