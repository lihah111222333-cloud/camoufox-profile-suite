export const GOOGLE_ACCOUNTS_ORIGIN = 'https://accounts.google.com';
const GOOGLE_ACCOUNT_HOME_ORIGIN = 'https://myaccount.google.com';
export const FINAL_SIGNUP_STEPS = Object.freeze(['confirmation', 'termsofservice', 'confirmidentifier']);

// 2026-12-08 实测：Google 现在的注册地址是
//   /lifecycle/steps/signup/name?dsh=…&flowEntry=SignUp…
// 旧正则只允许 /steps/signup/name，匹配不上 → getSignupStage 返回 unknown →
// creator 里所有 step 全被 continue 跳过 → 最后抛 untrusted-page。补上 lifecycle 前缀。
const FORM_PATHS = {
    'sign-in': /^(?:\/lifecycle)?\/(?:v3\/)?signin\/identifier\/?$|^\/ServiceLogin\/?$/,
    name: /^(?:\/lifecycle)?\/(?:steps\/)?signup\/name\/?$/,
    username: /^(?:\/lifecycle)?\/(?:steps\/)?signup\/username\/?$/,
    birthday: /^(?:\/lifecycle)?\/(?:steps\/)?signup\/birthdaygender\/?$/
};

const OPTIONAL_STEPS = {
    'recovery-email': /(?:^|\/)addrecoveryemail\/?$/,
    phone: /(?:^|\/)(?:collectemailphone|signup\/phone)\/?$/
};

export class ManualSignupRequiredError extends Error {
    constructor(stage) {
        super('Manual signup is required');
        this.code = 'MANUAL_SIGNUP_REQUIRED';
        this.stage = stage;
    }
}

export function getSignupStage(address) {
    try {
        const url = new URL(address);
        if (url.protocol !== 'https:' || url.username || url.password) return null;
        if (url.origin === GOOGLE_ACCOUNT_HOME_ORIGIN) return 'account-home';
        if (url.origin !== GOOGLE_ACCOUNTS_ORIGIN) return null;

        for (const [step, pattern] of Object.entries(FORM_PATHS)) {
            if (pattern.test(url.pathname)) return step;
        }
        for (const [step, pattern] of Object.entries(OPTIONAL_STEPS)) {
            if (pattern.test(url.pathname)) return step;
        }
        if (/(?:^|\/)(?:challenge|verification)\/(?:phone|sms)(?:\/|$)/.test(url.pathname)) return 'verification';
        if (/(?:^|\/)password(?:\/|$)/.test(url.pathname)) return 'password';
        const lastStep = url.pathname.split('/').filter(Boolean).pop();
        if (FINAL_SIGNUP_STEPS.includes(lastStep)) return lastStep;
        return 'unknown';
    } catch {
        return null;
    }
}

export function isPostVerificationStage(stage) {
    return stage === 'recovery-email' || FINAL_SIGNUP_STEPS.includes(stage);
}
