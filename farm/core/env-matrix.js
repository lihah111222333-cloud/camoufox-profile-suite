/**
 * 环境矩阵：国家 -> (时区 / 语言 / 目标 OS / 代理区域标签 / 号码国别)
 *
 * 唯一目的：让「注册环境」自洽 —— 证件国、号码国、IP 国、时区、语言、UA 平台
 * 不允许互相矛盾。runner 会把这套 env 同时喂给 Camoufox profile 与 KM 参数。
 */

export const COUNTRY_MATRIX = Object.freeze({
    US: { timezone: 'America/New_York', languages: ['en-US', 'en'], os: 'windows', callPrefix: '+1' },
    CA: { timezone: 'America/Toronto', languages: ['en-CA', 'en', 'fr-CA'], os: 'windows', callPrefix: '+1' },
    GB: { timezone: 'Europe/London', languages: ['en-GB', 'en'], os: 'windows', callPrefix: '+44' },
    AU: { timezone: 'Australia/Sydney', languages: ['en-AU', 'en'], os: 'windows', callPrefix: '+61' },
    DE: { timezone: 'Europe/Berlin', languages: ['de-DE', 'de', 'en'], os: 'windows', callPrefix: '+49' },
    FR: { timezone: 'Europe/Paris', languages: ['fr-FR', 'fr', 'en'], os: 'windows', callPrefix: '+33' },
    NL: { timezone: 'Europe/Amsterdam', languages: ['nl-NL', 'nl', 'en'], os: 'windows', callPrefix: '+31' },
    JP: { timezone: 'Asia/Tokyo', languages: ['ja-JP', 'ja', 'en'], os: 'windows', callPrefix: '+81' },
    KR: { timezone: 'Asia/Seoul', languages: ['ko-KR', 'ko', 'en'], os: 'windows', callPrefix: '+82' },
    SG: { timezone: 'Asia/Singapore', languages: ['en-SG', 'en', 'zh-SG'], os: 'windows', callPrefix: '+65' },
    TH: { timezone: 'Asia/Bangkok', languages: ['th-TH', 'th', 'en'], os: 'windows', callPrefix: '+66' },
    VN: { timezone: 'Asia/Ho_Chi_Minh', languages: ['vi-VN', 'vi', 'en'], os: 'windows', callPrefix: '+84' },
    ID: { timezone: 'Asia/Jakarta', languages: ['id-ID', 'id', 'en'], os: 'windows', callPrefix: '+62' },
    PH: { timezone: 'Asia/Manila', languages: ['en-PH', 'en', 'tl'], os: 'windows', callPrefix: '+63' },
    MY: { timezone: 'Asia/Kuala_Lumpur', languages: ['ms-MY', 'ms', 'en'], os: 'windows', callPrefix: '+60' },
    BR: { timezone: 'America/Sao_Paulo', languages: ['pt-BR', 'pt', 'en'], os: 'windows', callPrefix: '+55' },
    MX: { timezone: 'America/Mexico_City', languages: ['es-MX', 'es', 'en'], os: 'windows', callPrefix: '+52' },
    NG: { timezone: 'Africa/Lagos', languages: ['en-NG', 'en'], os: 'windows', callPrefix: '+234' },
    ZA: { timezone: 'Africa/Johannesburg', languages: ['en-ZA', 'en'], os: 'windows', callPrefix: '+27' },
    TR: { timezone: 'Europe/Istanbul', languages: ['tr-TR', 'tr', 'en'], os: 'windows', callPrefix: '+90' }
});

export const SUPPORTED_COUNTRIES = Object.freeze(Object.keys(COUNTRY_MATRIX));

export function parseCountryList(value) {
    const raw = Array.isArray(value) ? value : String(value || '').split(/[,\s]+/);
    const out = [];
    for (const item of raw) {
        const code = String(item || '').trim().toUpperCase();
        if (!code) continue;
        if (!COUNTRY_MATRIX[code]) {
            const error = new Error(`Unsupported country: ${code}（可用：${SUPPORTED_COUNTRIES.join(', ')}）`);
            error.code = 'UNSUPPORTED_COUNTRY';
            throw error;
        }
        if (!out.includes(code)) out.push(code);
    }
    return out.length ? out : ['US'];
}

/**
 * 将单个 locale 字符串或 locale 数组规范化为 Camoufox `handleLocales` 认可的完整语言列表：
 * - 单项带地区码（如 `'en-US'`）自动补齐基础语言 `['en-US', 'en']`，保证 `locale:all`、`navigator.languages` 与 Firefox 原生 `Accept-Language` (`q=0.5`) 自洽；
 * - 裸 `'en'` 归一为 `['en-US', 'en']`；
 * - 多项列表保持顺序并去重、将 `_` 规范为 `-`。
 */
export function normalizeLocaleList(localeInput) {
    if (!localeInput) return [];
    const raw = Array.isArray(localeInput)
        ? localeInput
        : String(localeInput).split(',');
    const cleaned = [];
    for (const item of raw) {
        const tag = String(item || '').trim().replace(/_/g, '-');
        if (!tag) continue;
        const parts = tag.split('-').filter(Boolean);
        const norm = parts.length >= 2
            ? `${parts[0].toLowerCase()}-${parts.slice(1).map((p, i) => (i === parts.length - 2 && p.length === 2 ? p.toUpperCase() : p)).join('-')}`
            : parts[0].toLowerCase();
        if (!cleaned.includes(norm)) cleaned.push(norm);
    }
    if (cleaned.length === 1) {
        const first = cleaned[0];
        const [lang, region] = first.split('-');
        if (region) {
            if (!cleaned.includes(lang)) cleaned.push(lang);
        } else if (lang === 'en') {
            return ['en-US', 'en'];
        }
    }
    return cleaned;
}

function parseHeadlessValue(raw) {
    if (raw === undefined || raw === null) return undefined;
    const cleaned = String(raw).trim().toLowerCase();
    if (!cleaned) return undefined;
    if (cleaned === 'virtual') return 'virtual';
    if (/^(1|true|yes)$/.test(cleaned)) return true;
    if (/^(0|false|no)$/.test(cleaned)) return false;
    return undefined;
}

/**
 * 解析默认 headless 策略（支持跨设备 macOS <-> tp5 Linux Xvfb 虚拟显示）：
 * 1. 调用方显式传 boolean 或 'virtual'（options.headless）优先；
 * 2. 环境变量 FARM_HEADLESS_MODE / CAMOUFOX_HEADLESS_MODE（'virtual' | 'true' | 'false'）；
 * 3. 兼容环境变量 FARM_HEADLESS / CAMOUFOX_HEADLESS（'virtual' | 1/true/yes | 0/false/no）；
 * 4. Linux 无 DISPLAY 且无 WAYLAND_DISPLAY 时默认返回 'virtual'（Xvfb 虚拟显示，保证与 macOS 渲染/尺寸一致），
 *    仅当显式指定 FARM_HEADLESS_MODE=true / CAMOUFOX_HEADLESS_MODE=true 或 CAMOUFOX_NO_XVFB=1 时退回裸 headless: true；
 * 5. 其余默认 false。
 */
export function resolveDefaultHeadless(explicitHeadless = undefined, env = process.env, platform = process.platform) {
    if (explicitHeadless !== undefined && explicitHeadless !== null) {
        if (typeof explicitHeadless === 'boolean') return explicitHeadless;
        if (typeof explicitHeadless === 'string') {
            const parsed = parseHeadlessValue(explicitHeadless);
            if (parsed !== undefined) return parsed;
        }
        return Boolean(explicitHeadless);
    }

    const modeVars = ['FARM_HEADLESS_MODE', 'CAMOUFOX_HEADLESS_MODE', 'FARM_HEADLESS', 'CAMOUFOX_HEADLESS'];
    if (env && typeof env === 'object') {
        for (const key of modeVars) {
            if (env[key] === undefined) continue;
            const parsed = parseHeadlessValue(env[key]);
            if (parsed !== undefined) return parsed;
        }
    }

    if (platform === 'linux' && !(env && (env.DISPLAY || env.WAYLAND_DISPLAY))) {
        const noXvfb = env && env.CAMOUFOX_NO_XVFB !== undefined
            ? /^(1|true|yes)$/i.test(String(env.CAMOUFOX_NO_XVFB).trim())
            : false;
        return noXvfb ? true : 'virtual';
    }
    return false;
}

/**
 * 为一个 job 生成自洽的环境切片。
 * @param {{country: string, profileId: string, index?: number, locale?: string|string[]|null, timezone?: string|null, os?: string|null}} input
 */
export function buildEnvSlice({ country = 'US', profileId = 'p0', index = 0, locale = null, timezone = null, os = null }) {
    const matrix = COUNTRY_MATRIX[country] || COUNTRY_MATRIX.US;
    // locale / timezone 显式覆盖：默认取国家矩阵（同源自洽），
    // 当显式固定 UI 语言（例如 forceLocale: 'en-US'）时，产出完整自洽列表（如 ['en-US', 'en']），
    // 交由 Camoufox C++ 同步生成 HTTP Accept-Language、navigator.languages 与 Intl。
    const forced = normalizeLocaleList(locale);
    const languages = forced.length ? forced : [...matrix.languages];
    return {
        country,
        timezone: timezone || matrix.timezone,
        languages,
        acceptLanguage: languages.join(','),
        os: os || matrix.os,
        callPrefix: matrix.callPrefix,
        proxyRegion: country,
        profileId,
        index,
        locale: languages[0]
    };
}

export function sliceKey(env) {
    return `${env.country}|${env.timezone}|${env.locale}`;
}

export default { COUNTRY_MATRIX, SUPPORTED_COUNTRIES, normalizeLocaleList, resolveDefaultHeadless, buildEnvSlice, parseCountryList, sliceKey };
