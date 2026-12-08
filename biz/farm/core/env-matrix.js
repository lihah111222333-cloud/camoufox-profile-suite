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
    SG: { timezone: 'Asia/Singapore', languages: ['en-SG', 'en', 'zh-Hans'], os: 'windows', callPrefix: '+65' },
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
 * 为一个 job 生成自洽的环境切片。
 * @param {{country: string, profileId: string, index?: number}} input
 */
export function buildEnvSlice({ country = 'US', profileId = 'p0', index = 0, locale = null, timezone = null }) {
    const matrix = COUNTRY_MATRIX[country] || COUNTRY_MATRIX.US;
    // locale / timezone 显式覆盖：默认取国家矩阵（同源自洽），
    // 但排查时需要隔离「语言时区」这一个变量 —— 例如 digitalocean 手写脚本用
    // en-US + America/New_York 能过，而 farm 的 VN 矩阵（vi-VN + Asia/Ho_Chi_Minh）
    // 跨 5 条隧道全挂，就必须能把这一维单独改掉做对照，否则无法归因。
    const languages = locale ? [locale, ...matrix.languages.filter((x) => x !== locale)] : [...matrix.languages];
    return {
        country,
        timezone: timezone || matrix.timezone,
        languages,
        acceptLanguage: languages.join(','),
        os: matrix.os,
        callPrefix: matrix.callPrefix,
        proxyRegion: country,
        profileId,
        index,
        locale: locale || languages[0]
    };
}

export function sliceKey(env) {
    return `${env.country}|${env.timezone}|${env.locale}`;
}

export default { COUNTRY_MATRIX, SUPPORTED_COUNTRIES, buildEnvSlice, parseCountryList, sliceKey };
