// SPDX-License-Identifier: AGPL-3.0-or-later
// 3-Layer Enhanced Browser & Network Telemetry Module for Camoufox Studio.
//
// ANTI-DETECT INVARIANT (STRICT):
// - attachPwContext() uses PURE PASSIVE Playwright event listeners ONLY.
// - NEVER calls addInitScript(), NEVER registers content_scripts, NEVER calls
//   route()/exposeBinding()/exposeFunction(), and NEVER mutates any page JS
//   globals, prototypes, or DOM state.
// - captureActivePageDiagnostic() is strictly ON-DEMAND (triggered only by
//   explicit operator HUD click / RPC) and runs a single strictly read-only
//   page.evaluate IIFE with a bounded timeout and zero DOM/global writes.
//
// SECURITY & PII INVARIANT:
// - All URLs strip query strings, hashes, and userinfo credentials, and mask
//   email-like segments.
// - All text strips credentials, Bearer/Basic headers, Cookie/Set-Cookie values,
//   tokens, passwords, JWTs, and embedded query strings.
// - Diagnostic snapshots never read document.cookie or user-entered input values
//   and enforce a strict < 64 KB JSON size cap.

import net from 'node:net';

const DEFAULT_MAX_RECENT = 40;
const DEFAULT_BURST_WINDOW_MS = 15_000;
const DEFAULT_MAX_EMITS_PER_WINDOW = 12;
const MAX_BURST_BUCKETS = 256;
const DEFAULT_DIAGNOSTIC_TIMEOUT_MS = 5_000;
const DEFAULT_PICK_PAGE_BUDGET_MS = 1_200;
const MAX_FOCUS_PROBE_TABS = 12;
const MAX_FOCUS_PROBE_CONCURRENCY = 4;
const MAX_DIAGNOSTIC_PAYLOAD_BYTES = 60 * 1024; // Strictly below 64 KB (65536 B)

const ALLOWED_BUTTON_LABELS = new Set([
    'continue_with_google',
    'continue_with_email',
    'continue_with_apple',
    'continue',
    'sign_in',
    'sign_up',
    'verify',
    'submit',
    'cancel',
    'retry',
    'accept',
    'input_submit',
    'input_button',
    'input_reset',
    'editable_control',
    'button',
    'role_button',
    'link_button'
]);

const ALLOWED_ERROR_NAMES = new Set([
    'Error',
    'TypeError',
    'ReferenceError',
    'SyntaxError',
    'RangeError',
    'URIError',
    'EvalError',
    'AggregateError',
    'DOMException',
    'SecurityError',
    'NetworkError',
    'AbortError',
    'TimeoutError',
    'QuotaExceededError',
    'NotAllowedError',
    'InvalidStateError',
    'ChunkLoadError'
]);

const HTTP_STATUS_LABELS = Object.freeze({
    400: 'Bad Request',
    401: 'Unauthorized',
    402: 'Payment Required',
    403: 'Forbidden',
    404: 'Not Found',
    405: 'Method Not Allowed',
    407: 'Proxy Authentication Required',
    408: 'Request Timeout',
    409: 'Conflict',
    410: 'Gone',
    413: 'Payload Too Large',
    415: 'Unsupported Media Type',
    422: 'Unprocessable Entity',
    429: 'Too Many Requests',
    451: 'Unavailable For Legal Reasons',
    500: 'Internal Server Error',
    502: 'Bad Gateway',
    503: 'Service Unavailable',
    504: 'Gateway Timeout'
});

const BROWSER_NET_ERROR_CODE_RE = /^(?:NS_ERROR_[A-Z0-9_]{2,64}|NS_BINDING_[A-Z0-9_]{2,64}|net::ERR_[A-Z0-9_]{2,64}|ERR_[A-Z0-9_]{2,64})$/;
const MAX_SANITIZE_PRE_WINDOW_CAP = 262_144;

function safeToString(value) {
    if (value === null || value === undefined) return '';
    const t = typeof value;
    if (t === 'string') return value;
    if (t === 'number') return Number.isFinite(value) ? String(value) : '';
    if (t === 'boolean' || t === 'bigint') return String(value);
    if (t === 'symbol' || t === 'function') return '';
    if (t === 'object') {
        if (value instanceof Error) {
            try {
                const name = typeof value.name === 'string' && value.name ? value.name : 'Error';
                const msg = typeof value.message === 'string' ? value.message : '';
                return msg ? `${name}: ${msg}` : name;
            } catch {
                return 'Error';
            }
        }
        try {
            if (typeof URL !== 'undefined' && value instanceof URL) {
                return typeof value.href === 'string' ? value.href : '';
            }
        } catch {
            // ignore broken URL subclass
        }
        try {
            const s = String(value);
            return s === '[object Object]' ? '' : s;
        } catch {
            return '';
        }
    }
    return '';
}

function safeToNumber(value) {
    if (typeof value === 'number') return value;
    if (typeof value === 'bigint') {
        const n = Number(value);
        return Number.isFinite(n) ? n : Number.NaN;
    }
    if (typeof value === 'string') {
        const trimmed = value.trim();
        return trimmed ? Number(trimmed) : Number.NaN;
    }
    if (typeof value === 'boolean') return value ? 1 : 0;
    return Number.NaN;
}

function safeIsoTimestamp(ms) {
    try {
        const num = safeToNumber(ms);
        if (Number.isFinite(num)) {
            const d = new Date(num);
            if (!Number.isNaN(d.getTime())) return d.toISOString();
        }
    } catch {
        // fallback below
    }
    return new Date().toISOString();
}

function normalizeAllowedButtonLabel(rawLabel, rawTag = 'button') {
    const tag = (safeToString(rawTag) || 'button').trim().toLowerCase();
    const fallback = tag === 'input'
        ? 'input_submit'
        : (tag === 'a' ? 'link_button' : (tag === 'button' ? 'button' : 'role_button'));
    if (typeof rawLabel !== 'string') return fallback;
    const trimmed = rawLabel.trim().replace(/\s+/g, ' ');
    if (!trimmed) return fallback;
    const lower = trimmed.toLowerCase();
    if (ALLOWED_BUTTON_LABELS.has(lower)) return lower;
    if (/(?:continue|sign\s*in|log\s*in)\s+with\s+google\b/i.test(trimmed)) return 'continue_with_google';
    if (/(?:continue|sign\s*in|log\s*in)\s+with\s+email\b/i.test(trimmed)) return 'continue_with_email';
    if (/(?:continue|sign\s*in|log\s*in)\s+with\s+apple\b/i.test(trimmed)) return 'continue_with_apple';
    if (/^(?:continue|next|继续|下一步)$/i.test(trimmed)) return 'continue';
    if (/^(?:sign\s*in|log\s*in|login|登录)$/i.test(trimmed)) return 'sign_in';
    if (/^(?:sign\s*up|create\s+account|register|注册)$/i.test(trimmed)) return 'sign_up';
    if (/^(?:verify|verify\s+you\s+are\s+human|i\s+am\s+human|human\s+verification|验证|人机验证)$/i.test(trimmed)) return 'verify';
    if (/^(?:submit|send|confirm|ok|提交|发送|确定|确认)$/i.test(trimmed)) return 'submit';
    if (/^(?:cancel|close|dismiss|back|取消|关闭|返回)$/i.test(trimmed)) return 'cancel';
    if (/^(?:retry|try\s+again|resend|reload|重试|重新发送)$/i.test(trimmed)) return 'retry';
    if (/^(?:accept|agree|allow|同意|接受|允许)$/i.test(trimmed)) return 'accept';
    return fallback;
}

function normalizeAllowedErrorName(rawName) {
    const clean = safeToString(rawName).trim();
    if (ALLOWED_ERROR_NAMES.has(clean)) return clean;
    return 'UnknownError';
}

function classifyBrowserErrorCategory(rawName, rawText, defaultCategory = 'runtime_error') {
    const combined = `${safeToString(rawName)} ${safeToString(rawText)}`.slice(0, 8192).toLowerCase();
    if (/turnstile|cloudflare|cf-chl|challenge-platform|captcha/.test(combined)) {
        return 'turnstile_challenge_error';
    }
    if (/\bgsi\b|one\s*tap|credential_picker|accounts\.google|fedcm|oauth/.test(combined)) {
        return 'google_gsi_oauth_error';
    }
    if (/content\s*security\s*policy|\bcsp\b|refused\s+to\s+(?:load|frame|execute|connect)/.test(combined)) {
        return 'csp_violation';
    }
    if (/\bcors\b|cross-origin|access-control-allow-origin/.test(combined)) {
        return 'cors_error';
    }
    if (/securityerror|blocked\s+a\s+frame|x-frame-options|sameorigin|mixed\s+content|sandbox/.test(combined)) {
        return 'security_frame_error';
    }
    if (/failed\s+to\s+fetch|networkerror|load\s+failed|ns_error_|net::err_|websocket|timed\s*out|timeout/.test(combined)) {
        return 'network_fetch_error';
    }
    if (/chunkloaderror|loading\s+chunk|failed\s+to\s+load\s+module|importing\s+a\s+module|script\s+error/.test(combined)) {
        return 'script_chunk_load_error';
    }
    if (/hydration|minified\s+react\s+error|cannot\s+read\s+propert|is\s+not\s+a\s+function|null\s+is\s+not\s+an\s+object/.test(combined)) {
        return 'dom_hydration_error';
    }
    if (/quotaexceeded|localstorage|indexeddb|storage/.test(combined)) {
        return 'storage_quota_error';
    }
    return defaultCategory;
}

function normalizeBrowserNetFailureCode(rawErrorText) {
    const clean = safeToString(rawErrorText).trim();
    if (BROWSER_NET_ERROR_CODE_RE.test(clean)) return clean;
    return 'request_failed';
}

const INTERNAL_URL_SCHEMES = new Set([
    'about:',
    'moz-extension:',
    'chrome:',
    'chrome-extension:',
    'resource:',
    'file:',
    'data:',
    'blob:',
    'javascript:',
    'view-source:'
]);

export const SOCKS5_REP_CODES = Object.freeze({
    1: { name: 'general_socks_failure', label: 'General SOCKS server failure' },
    2: { name: 'connection_not_allowed', label: 'Connection not allowed by ruleset' },
    3: { name: 'network_unreachable', label: 'Network unreachable' },
    4: { name: 'host_unreachable', label: 'Host unreachable' },
    5: { name: 'connection_refused', label: 'Connection refused' },
    6: { name: 'ttl_expired', label: 'TTL expired' },
    7: { name: 'command_not_supported', label: 'Command not supported' },
    8: { name: 'address_type_not_supported', label: 'Address type not supported' }
});

const KNOWN_IPV6_PROBE_HOSTS = new Set([
    'brunhild.challenges.cloudflare.com',
    'ipv6.google.com',
    'ipv6.msftconnecttest.com',
    'v6.ipv6-test.com',
    'ipv6.icanhazip.com',
    'ipv6.test-ipv6.com'
]);

const CRITICAL_DOMAIN_SUFFIXES = [
    'claude.ai',
    'anthropic.com',
    'challenges.cloudflare.com',
    'stripe.com',
    'stripe.network',
    'withpersona.com',
    'accounts.google.com',
    'google.com',
    'googleapis.com',
    'gstatic.com',
    'openai.com',
    'chatgpt.com',
    'auth0.com',
    'appleid.apple.com',
    'login.microsoftonline.com'
];

const SENSITIVE_KEY_CORE_PATTERN = '(?:(?:proxy[_-]?|admin[_-]?|user[_-]?|master[_-]?|db[_-]?|login[_-]?)?pass(?:word|wd)?|pwd|(?:proxy[_-]?)?user(?:name)?|(?:client[_-]?|app[_-]?|totp[_-]?|otp[_-]?|webhook[_-]?|signing[_-]?)?secret(?:s)?|otpauth[_-]?uri|(?:(?:x[_-]?)?(?:access|refresh|id|auth|oauth|session|bearer|csrf|xsrf|api|proxy|client|sync|reset|verify|device|bot|magic|security)[_-]?)?token(?:s)?|(?:x[_-]?)?api[_-]?key(?:s)?|(?:private|secret|recovery|encryption|session)[_-]?key(?:s)?|(?:set[_-]?)?cookie(?:s)?|(?:proxy[_-]?)?authorization|auth|credential(?:s)?|jwt|(?:x[_-]?)?(?:csrf|xsrf)|session[_-]?id)';
const SENSITIVE_KEY_RE = new RegExp(`^${SENSITIVE_KEY_CORE_PATTERN}$`, 'i');

const EMAIL_RAW_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;
const EMAIL_DOUBLE_ENCODED_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+?%(?:25)+40[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/gi;
const EMAIL_ENCODED_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+%40[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/gi;
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])/g;
const PAYMENT_OR_API_TOKEN_RE = /(?<![A-Za-z0-9_-])(?:(?:cs|sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|(?:pi|seti)_[A-Za-z0-9]{12,}_secret_[A-Za-z0-9]{12,})(?![A-Za-z0-9_-])/g;
const AUTH_HEADER_RE = /(?<![A-Za-z0-9-])((?:proxy[_-]?)?authorization\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)|[A-Za-z0-9._~+/=-]+(?:\s+(?:(?:credential|signedheaders|signature|username|realm|nonce|uri|response|opaque|qop|nc|cnonce|algorithm|token|auth|sig)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s,;|'"}\]\r\n\u2028\u2029]+)|(?![A-Za-z_][A-Za-z0-9_.-]*\s*(?:=[^=\s]|:))[^\s,;|'"}\]\r\n\u2028\u2029]+)|,\s*[A-Za-z_][A-Za-z0-9_.-]*\s*=\s*(?:"[^"]*"|'[^']*'|[^\s,;|'"}\]\r\n\u2028\u2029]+))*)/gis;
const BEARER_OR_BASIC_RE = /\b(bearer|basic|sapisid[0-9a-z]*hash)\s+[A-Za-z0-9._~+/=-]{6,}\b/gi;
const COOKIE_HEADER_RE = /(?<![A-Za-z0-9-])((?:set[_-]?)?cookie(?:s)?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)|[^\r\n\u2028\u2029|}"']+)/gis;
const JSON_SECRET_RE = new RegExp(`("${SENSITIVE_KEY_CORE_PATTERN}"\\s*:\\s*)"(?:[^"\\\\]|\\\\.)*(?:"|$)`, 'gis');
const KV_SECRET_RE = new RegExp(`(?<![A-Za-z0-9-])(${SENSITIVE_KEY_CORE_PATTERN.replace('\\|(?:proxy\\[_-\\]\\?)\\?user(?:name)\\?', '').replace('|(?:proxy[_-]?)?user(?:name)?', '')}\\s*[=:]\\s*)(?:"(?:[^"\\\\]|\\\\.)*(?:"|$)|'(?:[^'\\\\]|\\\\.)*(?:'|$)|[^\\s&,;|'"}\\]\\r\\n\\u2028\\u2029]+)`, 'gis');
const ANSI_ESCAPE_RE = /\x1b\[[0-9;]*[A-Za-z]/g;
const AUTHORITY_END_CHAR_RE = /[\s/?#'"<>\\|,;)`\}\]]/;
const URL_TOKEN_END_CHAR_RE = /[\s'"<>|\\)`\}]/;
const MAX_TELEMETRY_URL_HOST_LEN = 256;
const MAX_TELEMETRY_URL_ORIGIN_LEN = 260;

function isAsciiAlphaCode(code) {
    return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isRfc3986SchemeCode(code) {
    return (
        isAsciiAlphaCode(code)
        || (code >= 48 && code <= 57)
        || code === 43 // +
        || code === 45 // -
        || code === 46 // .
    );
}

function findValidIpv6BracketClose(str, openIdx) {
    const cap = Math.min(str.length, openIdx + 128);
    let seenPct = false;
    for (let k = openIdx + 1; k < cap; k += 1) {
        const ch = str[k];
        if (ch === ']') {
            if (k <= openIdx + 1) return -1;
            let after = k + 1;
            if (after < str.length && str[after] === ':') {
                let p = after + 1;
                let digits = 0;
                while (p < str.length && digits < 6 && str.charCodeAt(p) >= 48 && str.charCodeAt(p) <= 57) {
                    p += 1;
                    digits += 1;
                }
                if (digits > 5) return -1;
                after = p;
            }
            if (after >= str.length || AUTHORITY_END_CHAR_RE.test(str[after])) {
                return k;
            }
            return -1;
        }
        if (!seenPct) {
            if (ch === '%') {
                seenPct = true;
            } else if (!/^[0-9A-Fa-f:.]$/.test(ch)) {
                return -1;
            }
        } else if (!/^[0-9A-Za-z._~%-]$/.test(ch)) {
            return -1;
        }
    }
    return -1;
}

function looksLikeMalformedAmpQueryAt(str, ampIdx, endIdx) {
    const cap = Math.min(endIdx, ampIdx + 65);
    for (let k = ampIdx + 1; k < cap; k += 1) {
        const c = str[k];
        if (c === '=') return k > ampIdx + 1;
        if (c === '/' || c === '?' || c === '#' || c === '&' || c === ',' || c === ';' || URL_TOKEN_END_CHAR_RE.test(c)) {
            return false;
        }
    }
    return false;
}

/**
 * Linear-time O(N) scanner that redacts URL inline userinfo credentials (including
 * unencoded '@' in passwords, empty usernames ':pass@host', underscore-prefixed
 * tokens like 'cfg_socks5h://u:p@host', multi-colon truncated userinfo, and unclosed
 * '[ipv6]' brackets) and optionally strips '?query' / '#fragment' across all URL schemes.
 */
function sanitizeEmbeddedUrlsLinear(input, {
    userinfoReplacement = '[redacted]@',
    stripQueryHash = true,
    preTruncated = false
} = {}) {
    if (!input || !input.includes('://')) return input;
    let out = '';
    let cursor = 0;
    const len = input.length;

    while (cursor < len) {
        const sep = input.indexOf('://', cursor);
        if (sep === -1) {
            out += input.slice(cursor);
            break;
        }

        let schemeStart = sep;
        const minStart = Math.max(cursor, sep - 16);
        while (schemeStart > minStart && isRfc3986SchemeCode(input.charCodeAt(schemeStart - 1))) {
            schemeStart -= 1;
        }
        while (schemeStart < sep && !isAsciiAlphaCode(input.charCodeAt(schemeStart))) {
            schemeStart += 1;
        }

        if (schemeStart >= sep) {
            out += input.slice(cursor, sep + 3);
            cursor = sep + 3;
            continue;
        }

        const authStart = sep + 3;
        out += input.slice(cursor, authStart);

        let tokenBoundary = authStart;
        let inAuthRegion = true;
        let ipv6CloseIdx = -1;
        while (tokenBoundary < len) {
            const c = input[tokenBoundary];
            if (URL_TOKEN_END_CHAR_RE.test(c)) break;
            if (inAuthRegion && (c === '/' || c === '?' || c === '#' || c === ',' || c === ';')) {
                inAuthRegion = false;
            }
            if (c === '[') {
                if (inAuthRegion && ipv6CloseIdx === -1) {
                    ipv6CloseIdx = findValidIpv6BracketClose(input, tokenBoundary);
                }
            } else if (c === ']') {
                if (tokenBoundary === ipv6CloseIdx) {
                    ipv6CloseIdx = -1;
                } else {
                    break;
                }
            }
            tokenBoundary += 1;
        }

        let authEnd = authStart;
        let authIpv6Close = -1;
        while (authEnd < tokenBoundary) {
            const ch = input[authEnd];
            if (ch === '[' && authIpv6Close === -1) {
                authIpv6Close = findValidIpv6BracketClose(input, authEnd);
            }
            if (ch === ']' && authEnd === authIpv6Close) {
                authEnd += 1;
                authIpv6Close = -1;
                continue;
            }
            if (AUTHORITY_END_CHAR_RE.test(ch)) break;
            authEnd += 1;
        }

        let authority = input.slice(authStart, authEnd);
        if (!authority.includes('@') && authority.includes(':') && !authority.startsWith('[')) {
            const isCleanHostPort = /^[^:@/?#\s]+:\d{0,5}$/.test(authority);
            if (!isCleanHostPort) {
                let stopIdx = authStart;
                while (
                    stopIdx < tokenBoundary
                    && input[stopIdx] !== '/'
                    && input[stopIdx] !== '?'
                    && input[stopIdx] !== '#'
                    && input[stopIdx] !== ']'
                ) {
                    stopIdx += 1;
                }
                const preStop = input.slice(authStart, stopIdx);
                if (preStop.includes('@')) {
                    authEnd = stopIdx;
                    authority = preStop;
                }
            }
        }

        const cutAtPreWindow = preTruncated && authEnd === len;
        const lastAt = authority.lastIndexOf('@');
        if (lastAt > 0) {
            out += userinfoReplacement + authority.slice(lastAt + 1);
        } else if (lastAt === 0) {
            out += authority.slice(1);
        } else if (
            cutAtPreWindow
            || (
                !authority.startsWith('[')
                && (authority.startsWith(':') || (authority.includes(':') && !/^[^:@/?#\s]+:\d{0,5}$/.test(authority)))
            )
        ) {
            out += '[redacted]';
        } else {
            out += authority;
        }

        if (!stripQueryHash) {
            cursor = authEnd;
            continue;
        }

        let tokenEnd = authEnd;
        let qhStart = -1;
        while (tokenEnd < tokenBoundary) {
            const ch = input[tokenEnd];
            if (qhStart === -1 && (ch === ',' || ch === ';')) {
                break;
            }
            if (
                qhStart === -1
                && (ch === '?' || ch === '#' || (ch === '&' && looksLikeMalformedAmpQueryAt(input, tokenEnd, tokenBoundary)))
            ) {
                qhStart = tokenEnd;
            }
            tokenEnd += 1;
        }

        if (qhStart !== -1) {
            out += input.slice(authEnd, qhStart);
        } else {
            out += input.slice(authEnd, tokenEnd);
        }
        // Strip malformed trailing query-like tails immediately following a closing ')' or ']'
        // (e.g. legacy beacons like `https://ssl.google-analytics.com/__utm.gif)&utmcs=UTF-8&utmsr=...`)
        if (
            (tokenEnd < len && (input[tokenEnd] === ')' || input[tokenEnd] === ']'))
            && tokenEnd + 1 < len
            && (input[tokenEnd + 1] === '&' || input[tokenEnd + 1] === '?' || input[tokenEnd + 1] === '#')
        ) {
            out += input[tokenEnd];
            let tailEnd = tokenEnd + 1;
            while (tailEnd < len && !URL_TOKEN_END_CHAR_RE.test(input[tailEnd]) && input[tailEnd] !== ',' && input[tailEnd] !== ';') {
                tailEnd += 1;
            }
            cursor = tailEnd;
        } else {
            cursor = tokenEnd;
        }
    }

    return out;
}

function normalizeHostName(rawHost) {
    if (rawHost === null || rawHost === undefined || typeof rawHost === 'symbol') return '';
    let host = safeToString(rawHost).trim();
    if (!host) return '';
    if (host.length > 4096) host = host.slice(0, 4096);
    const schemeSep = host.indexOf('://');
    if (schemeSep !== -1 && !/[/?#@\s]/.test(host.slice(0, schemeSep))) {
        host = host.slice(schemeSep + 3);
    }
    const authCut = host.search(/[/?#\\\s'"<>|,;)\}]/);
    if (authCut !== -1) host = host.slice(0, authCut);
    const lastAt = host.lastIndexOf('@');
    if (lastAt !== -1) host = host.slice(lastAt + 1);
    host = host.trim().toLowerCase();
    if (!host) return '';
    if (host.startsWith('[') && host.includes(']')) {
        host = host.slice(1, host.indexOf(']'));
    } else if (host.indexOf(':') !== -1 && host.indexOf(':') === host.lastIndexOf(':')) {
        host = host.slice(0, host.indexOf(':'));
    }
    const pct = host.indexOf('%');
    if (pct !== -1) host = host.slice(0, pct);
    while (host.endsWith('.')) host = host.slice(0, -1);
    return sanitizeTelemetryText(host, 120).toLowerCase();
}

function isIpv6HostLiteral(rawHost) {
    const clean = normalizeHostName(rawHost);
    return Boolean(clean && net.isIP(clean) === 6);
}

function isKnownIpv6ProbeHost(rawHost) {
    const clean = normalizeHostName(rawHost);
    if (!clean) return false;
    if (KNOWN_IPV6_PROBE_HOSTS.has(clean)) return true;
    if (clean.endsWith('.ipv6-literal.net')) return true;
    if (clean.startsWith('ipv6.') || clean.startsWith('v6.')) return true;
    return false;
}

const PAYMENT_OR_VERIFICATION_ANTIFRAUD_SUFFIXES = [
    'stripe.network',
    'stripe.com',
    'withpersona.com',
    'challenges.cloudflare.com',
    'hcaptcha.com',
    'arkoselabs.com'
];

function isCriticalHost(rawHost) {
    const clean = normalizeHostName(rawHost);
    if (!clean) return false;
    for (const suffix of CRITICAL_DOMAIN_SUFFIXES) {
        if (clean === suffix || clean.endsWith(`.${suffix}`)) {
            return true;
        }
    }
    return false;
}

function isPaymentOrVerificationAntiFraudHost(rawHost) {
    const clean = normalizeHostName(rawHost);
    if (!clean) return false;
    for (const suffix of PAYMENT_OR_VERIFICATION_ANTIFRAUD_SUFFIXES) {
        if (clean === suffix || clean.endsWith(`.${suffix}`)) {
            return true;
        }
    }
    return false;
}

function classifyAccountRiskHttpCategory(urlInfo, status) {
    const host = normalizeHostName(urlInfo?.host || '');
    const pathname = safeToString(urlInfo?.pathname || '').toLowerCase();
    if (!host) return null;
    if (host === 'withpersona.com' || host.endsWith('.withpersona.com')) {
        return 'account_risk_or_kyc_gate';
    }
    if ((host === 'claude.ai' || host.endsWith('.claude.ai') || host === 'anthropic.com' || host.endsWith('.anthropic.com')) && status === 403) {
        if (
            pathname.includes('/edge-api/bootstrap/')
            || pathname.includes('/app_start')
            || pathname.includes('/subscription/checkout_session/')
            || pathname.includes('/checkout_session/')
        ) {
            return 'account_risk_or_kyc_gate';
        }
    }
    return null;
}

function looksLikeMalformedMatrixTailAt(str, semiIdx, endIdx) {
    const cap = Math.min(endIdx, semiIdx + 65);
    for (let k = semiIdx + 1; k < cap; k += 1) {
        const c = str[k];
        if (c === '=' || c === ':' || c === '[') return k > semiIdx + 1;
        if (c === '/' || c === '?' || c === '#' || URL_TOKEN_END_CHAR_RE.test(c)) {
            return false;
        }
    }
    return false;
}

function stripMalformedPathTrackingTail(pathname) {
    const len = pathname.length;
    let bracketDepth = 0;
    for (let i = 0; i < len; i += 1) {
        const ch = pathname[i];
        if (ch === '[') {
            if (pathname[i + 1] === '[') {
                const prefix = pathname.slice(0, i);
                return prefix || (pathname.startsWith('/') ? '/' : '');
            }
            bracketDepth += 1;
            continue;
        }
        if (ch === ']') {
            const next = pathname[i + 1];
            if (bracketDepth === 0 || next === ',' || next === ';') {
                const prefix = pathname.slice(0, i);
                return prefix || (pathname.startsWith('/') ? '/' : '');
            }
            bracketDepth -= 1;
            continue;
        }
        if (
            (ch === '&' && looksLikeMalformedAmpQueryAt(pathname, i, len))
            || (ch === ';' && looksLikeMalformedMatrixTailAt(pathname, i, len))
        ) {
            const prefix = pathname.slice(0, i);
            return prefix || (pathname.startsWith('/') ? '/' : '');
        }
    }
    return pathname;
}

function maskEmailSegmentsInPath(pathname) {
    const raw = safeToString(pathname);
    if (!raw) return '';
    let out = raw.length > 2048 ? raw.slice(0, 2048) : raw;
    out = stripMalformedPathTrackingTail(out);
    if (out.includes('@')) out = out.replace(EMAIL_RAW_RE, '[email]');
    if (out.includes('%')) {
        out = out.replace(EMAIL_DOUBLE_ENCODED_RE, '[email]').replace(EMAIL_ENCODED_RE, '[email]');
    }
    if (out.includes('_live_') || out.includes('_test_') || out.includes('whsec_') || out.includes('_secret_')) {
        out = out.replace(PAYMENT_OR_API_TOKEN_RE, '[redacted]');
    }
    return out.slice(0, 220);
}

const INTERNAL_SYNTHETIC_PROBE_URL_RE = /^https?:\/\/canvas-probe\.camoufox\.invalid(?:[:/?#]|$)/i;

export function isInternalTelemetryUrl(rawUrl) {
    if (rawUrl === null || rawUrl === undefined || typeof rawUrl === 'symbol') return true;
    const s = safeToString(rawUrl).trim();
    if (!s) return true;
    const lower = s.slice(0, 32).toLowerCase();
    for (const scheme of INTERNAL_URL_SCHEMES) {
        if (lower.startsWith(scheme)) return true;
    }
    if (INTERNAL_SYNTHETIC_PROBE_URL_RE.test(s)) return true;
    return false;
}

/**
 * Strips ALL query strings, hashes, userinfo/credentials, and masks email-like
 * segments from a URL. Never throws on invalid URLs or null-prototype/Symbol objects.
 */
export function sanitizeTelemetryUrl(rawUrl) {
    if (rawUrl === null || rawUrl === undefined || typeof rawUrl === 'symbol') {
        return { origin: '', host: '', pathname: '', sanitized: '' };
    }
    let input = safeToString(rawUrl).trim();
    if (!input) {
        return { origin: '', host: '', pathname: '', sanitized: '' };
    }
    if (input.length > 16384) {
        input = sanitizeEmbeddedUrlsLinear(input, { userinfoReplacement: '', stripQueryHash: true }).slice(0, 4096);
    }

    const lower = input.slice(0, 32).toLowerCase();
    if (lower.startsWith('data:')) {
        return { origin: '', host: '', pathname: '', sanitized: 'data:[redacted]' };
    }
    if (lower.startsWith('javascript:')) {
        return { origin: '', host: '', pathname: '', sanitized: 'javascript:[redacted]' };
    }
    if (lower.startsWith('file:')) {
        return { origin: '', host: '', pathname: '/[redacted]', sanitized: 'file:///[redacted]' };
    }
    if (lower.startsWith('about:')) {
        const rest = input.slice(6).split(/[?#]/)[0].slice(0, 64);
        return { origin: '', host: '', pathname: rest, sanitized: `about:${rest}` };
    }
    if (lower.startsWith('blob:')) {
        const inner = input.slice(5);
        if (/^https?:\/\//i.test(inner)) {
            const innerSan = sanitizeTelemetryUrl(inner);
            return {
                origin: innerSan.origin,
                host: innerSan.host,
                pathname: innerSan.pathname,
                sanitized: innerSan.sanitized ? `blob:${innerSan.sanitized}` : 'blob:[redacted]'
            };
        }
        return { origin: '', host: '', pathname: '', sanitized: 'blob:[redacted]' };
    }

    const preCleaned = sanitizeEmbeddedUrlsLinear(input, {
        userinfoReplacement: '',
        stripQueryHash: true
    });

    try {
        const parsed = new URL(preCleaned);
        const rawHost = parsed.host || '';
        const host = rawHost.length > MAX_TELEMETRY_URL_HOST_LEN
            ? rawHost.slice(0, MAX_TELEMETRY_URL_HOST_LEN)
            : rawHost;
        const protocol = (parsed.protocol || '').slice(0, 32);
        const rawOrigin = host ? `${protocol}//${host}` : '';
        const origin = rawOrigin.length > MAX_TELEMETRY_URL_ORIGIN_LEN
            ? rawOrigin.slice(0, MAX_TELEMETRY_URL_ORIGIN_LEN)
            : rawOrigin;
        const pathname = maskEmailSegmentsInPath(parsed.pathname || '/');
        const sanitized = origin
            ? `${origin}${pathname}`.slice(0, 260)
            : `${protocol}${pathname}`.slice(0, 260);
        return {
            origin,
            host,
            pathname,
            sanitized
        };
    } catch {
        // Fallback for malformed URLs: strip query/hash/userinfo/emails safely
        let withoutCreds = preCleaned.split(/[?#]/)[0];
        if (withoutCreds.includes('@')) withoutCreds = withoutCreds.replace(EMAIL_RAW_RE, '[email]');
        if (withoutCreds.includes('%')) {
            withoutCreds = withoutCreds.replace(EMAIL_DOUBLE_ENCODED_RE, '[email]').replace(EMAIL_ENCODED_RE, '[email]');
        }
        withoutCreds = sanitizeTelemetryText(withoutCreds, 220);
        return {
            origin: '',
            host: '',
            pathname: '',
            sanitized: withoutCreds
        };
    }
}

/**
 * Strips credentials, Bearer/Basic/SAPISIDHASH/arbitrary Authorization headers,
 * Cookie/Set-Cookie values, tokens, passwords, JWTs, emails, basic-auth URLs,
 * and embedded URL query strings/fragments in O(N) time, then truncates safely.
 */
export function sanitizeTelemetryText(str, maxLen = 400) {
    if (str === null || str === undefined) return '';
    const raw = safeToString(str);
    if (!raw) return '';
    const parsedMax = typeof maxLen === 'number' && Number.isInteger(maxLen) && maxLen > 0 ? maxLen : 400;
    const limit = Math.min(parsedMax, 65_536);

    const preWindow = Math.min(MAX_SANITIZE_PRE_WINDOW_CAP, Math.max(limit * 4 + 4096, 16_384));
    let out = raw.trimStart();
    if (!out) return '';
    if (out.includes('\x1b')) {
        out = out.replace(ANSI_ESCAPE_RE, '');
    }
    if (out.length <= 1_048_576 && /[ \t]{2,}/.test(out)) {
        out = out.replace(/[ \t]{2,}/g, ' ');
    }
    out = out.trimStart();
    if (!out) return '';

    let wasUrlPreTruncated = false;
    if (out.includes('://')) {
        let urlScanSlice = out;
        if (out.length > MAX_SANITIZE_PRE_WINDOW_CAP) {
            urlScanSlice = out.slice(0, MAX_SANITIZE_PRE_WINDOW_CAP);
            wasUrlPreTruncated = true;
        }
        out = sanitizeEmbeddedUrlsLinear(urlScanSlice, {
            userinfoReplacement: '[redacted]@',
            stripQueryHash: true,
            preTruncated: wasUrlPreTruncated
        });
    }
    if (out.length > preWindow) {
        out = out.slice(0, preWindow);
    }

    // Run JSON & line-oriented header redactors BEFORE flattening newlines into spaces
    if (out.includes('"') && out.includes(':')) {
        out = out.replace(JSON_SECRET_RE, '$1"[redacted]"');
    }
    if (/authorization/i.test(out)) {
        out = out.replace(AUTH_HEADER_RE, '$1[redacted]');
    }
    if (/cookie/i.test(out)) {
        out = out.replace(COOKIE_HEADER_RE, '$1[redacted]');
    }

    out = out
        .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u0085\u2028\u2029]/g, ' ')
        .replace(/\r?\n/g, ' ');

    if (out.includes('=') || out.includes(':')) {
        out = out.replace(KV_SECRET_RE, '$1[redacted]');
    }
    if (/(?:bearer|basic|sapisid)/i.test(out)) {
        out = out.replace(BEARER_OR_BASIC_RE, '$1 [redacted]');
    }
    if (out.includes('eyJ')) {
        out = out.replace(JWT_RE, '[jwt-redacted]');
    }
    if (out.includes('_live_') || out.includes('_test_') || out.includes('whsec_') || out.includes('_secret_')) {
        out = out.replace(PAYMENT_OR_API_TOKEN_RE, '[redacted]');
    }
    if (out.includes('@')) {
        out = out.replace(EMAIL_RAW_RE, '[email]');
    }
    if (out.includes('%')) {
        out = out.replace(EMAIL_DOUBLE_ENCODED_RE, '[email]').replace(EMAIL_ENCODED_RE, '[email]');
    }

    out = out.replace(/\s+/g, ' ').trim();

    if (out.length <= limit) return out;
    if (limit <= 3) return out.slice(0, limit);
    return `${out.slice(0, limit - 3)}...`;
}

function sanitizeStructuredValue(value, depth = 0, seen = new WeakSet()) {
    if (value === null || value === undefined) return value ?? null;
    const t = typeof value;
    if (t === 'string') return sanitizeTelemetryText(value, 320);
    if (t === 'number') return Number.isFinite(value) ? value : null;
    if (t === 'boolean') return value;
    if (t === 'bigint') return sanitizeTelemetryText(value.toString(), 64);
    if (t === 'symbol') return '[Symbol]';
    if (t === 'function') return '[Function]';
    if (depth > 4) return '[max-depth]';
    if (Array.isArray(value)) {
        if (seen.has(value)) return '[circular]';
        seen.add(value);
        try {
            return value.slice(0, 50).map((item) => sanitizeStructuredValue(item, depth + 1, seen));
        } finally {
            seen.delete(value);
        }
    }
    if (t === 'object') {
        if (seen.has(value)) return '[circular]';
        seen.add(value);
        try {
            const out = {};
            let keys;
            try {
                keys = Object.keys(value);
            } catch {
                return '[unserializable]';
            }
            for (let i = 0; i < keys.length && i < 60; i += 1) {
                const k = keys[i];
                if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
                if (SENSITIVE_KEY_RE.test(k)) continue;
                let cleanVal;
                try {
                    cleanVal = sanitizeStructuredValue(value[k], depth + 1, seen);
                } catch {
                    cleanVal = '[unserializable]';
                }
                Object.defineProperty(out, k, {
                    value: cleanVal,
                    enumerable: true,
                    writable: true,
                    configurable: true
                });
            }
            return out;
        } finally {
            seen.delete(value);
        }
    }
    return sanitizeTelemetryText(safeToString(value), 200);
}

function normalizeTelemetryErrno(rawErrno) {
    if (rawErrno === null || rawErrno === undefined) return null;
    const t = typeof rawErrno;
    if (t === 'number') {
        return Number.isFinite(rawErrno) ? Math.trunc(rawErrno) : null;
    }
    if (t === 'bigint') {
        if (rawErrno >= BigInt(Number.MIN_SAFE_INTEGER) && rawErrno <= BigInt(Number.MAX_SAFE_INTEGER)) {
            return Number(rawErrno);
        }
        return sanitizeTelemetryText(rawErrno.toString(), 48) || null;
    }
    if (t === 'string') {
        const trimmed = rawErrno.trim();
        if (!trimmed) return null;
        if (/^-?\d{1,12}$/.test(trimmed)) {
            const parsed = Number.parseInt(trimmed, 10);
            if (Number.isSafeInteger(parsed)) return parsed;
        }
        return sanitizeTelemetryText(trimmed, 48) || null;
    }
    if (t === 'boolean') return rawErrno ? 1 : 0;
    if (t === 'object') {
        try {
            if (Object.prototype.hasOwnProperty.call(rawErrno, 'errno')) {
                const innerErrno = rawErrno.errno;
                if (typeof innerErrno === 'number' && Number.isFinite(innerErrno)) {
                    return Math.trunc(innerErrno);
                }
                if (typeof innerErrno === 'bigint') {
                    return normalizeTelemetryErrno(innerErrno);
                }
                if (typeof innerErrno === 'string' && innerErrno.trim()) {
                    return sanitizeTelemetryText(innerErrno, 48) || null;
                }
            }
            if (Object.prototype.hasOwnProperty.call(rawErrno, 'code')) {
                const innerCode = rawErrno.code;
                if (typeof innerCode === 'number' && Number.isFinite(innerCode)) {
                    return Math.trunc(innerCode);
                }
                if (typeof innerCode === 'string' && innerCode.trim()) {
                    return sanitizeTelemetryText(innerCode, 48) || null;
                }
            }
        } catch {
            return null;
        }
        return null;
    }
    return null;
}

function sanitizeProxySummary(proxySummary) {
    if (!proxySummary || typeof proxySummary !== 'object') return null;
    const out = {};
    for (const key of ['id', 'kind', 'host', 'port', 'country', 'egress', 'engine', 'ipv4Only', 'udpMode', 'dnsMode', 'dnsDisguise', 'name']) {
        let val;
        try {
            val = proxySummary[key];
        } catch {
            continue;
        }
        if (val === undefined || val === null) continue;
        if (key === 'host' || key === 'egress') {
            const cleanHost = normalizeHostName(val);
            if (cleanHost) out[key] = cleanHost;
        } else if (typeof val === 'string') {
            out[key] = sanitizeTelemetryText(val, 120);
        } else if (typeof val === 'number') {
            if (Number.isFinite(val)) out[key] = val;
        } else if (typeof val === 'boolean') {
            out[key] = val;
        }
    }
    return Object.keys(out).length > 0 ? out : null;
}

/**
 * Classifies network/proxy anomalies, maps SOCKS5 rep codes (1..8), and
 * distinguishes expected IPv6-only probe noise on IPv4 proxies from real
 * network/proxy failures.
 */
export function classifyNetAnomaly({
    targetHost = null,
    targetPort = null,
    reason = null,
    repCode = null,
    stage = null,
    proxyKind = null,
    ipv4Only = null
} = {}) {
    const cleanHost = normalizeHostName(targetHost) || null;
    const parsedPort = safeToNumber(targetPort);
    const cleanPort = Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? parsedPort : null;
    const cleanStage = stage ? (sanitizeTelemetryText(stage, 48).toLowerCase() || null) : null;
    const cleanReason = reason ? (sanitizeTelemetryText(reason, 96).toLowerCase() || null) : null;
    const cleanProxyKind = proxyKind ? (sanitizeTelemetryText(proxyKind, 32).toLowerCase() || null) : null;

    const rawRep = repCode === null || repCode === undefined || repCode === '' ? null : safeToNumber(repCode);
    const repCodeNum = Number.isInteger(rawRep) && rawRep >= 1 && rawRep <= 255 ? rawRep : null;
    const repMeta = repCodeNum !== null && SOCKS5_REP_CODES[repCodeNum] ? SOCKS5_REP_CODES[repCodeNum] : null;
    const repName = repMeta ? repMeta.name : null;
    const repLabel = repMeta ? repMeta.label : null;

    const proxyIsIpv6Capable = ipv4Only === true
        ? false
        : Boolean(
            cleanProxyKind && (cleanProxyKind === 'ipv6' || cleanProxyKind.includes('dual') || cleanProxyKind === 'v6')
        );
    const isIpv6Literal = Boolean(cleanHost && isIpv6HostLiteral(cleanHost));
    const isIpv6Target = Boolean(cleanHost && (isKnownIpv6ProbeHost(cleanHost) || isIpv6Literal));
    const isUnreachableIpv6Rep = (
        repCodeNum === 3
        || repCodeNum === 4
        || repCodeNum === 5
        || repCodeNum === 8
        || (isIpv6Target && repCodeNum === 1 && cleanReason && cleanReason.includes('upstream_socks_rejected'))
        || (cleanReason && (
            cleanReason.includes('enetunreach')
            || cleanReason.includes('ehostunreach')
            || cleanReason.includes('network_unreachable')
            || cleanReason.includes('host_unreachable')
            || cleanReason.includes('ipv6_unreachable')
            || (isIpv6Literal && (cleanReason.includes('connection_refused') || cleanReason.includes('econnrefused') || cleanReason === 'reset'))
        ))
    );
    const expectedIpv6Probe = Boolean(!proxyIsIpv6Capable && isIpv6Target && isUnreachableIpv6Rep);

    // Note: brunhild.challenges.cloudflare.com is specifically an IPv6 probe, not a real challenge failure when expectedIpv6Probe is true.
    const critical = Boolean(!expectedIpv6Probe && cleanHost && isCriticalHost(cleanHost));

    let severity = 'warn';
    let classification = 'net_anomaly';
    let suppressAlert = false;

    const reasonText = `${cleanReason || ''} ${cleanStage || ''}`.trim();

    const isUdpAssociateUnsupported = Boolean(
        cleanStage === 'udp_associate'
        && (
            reasonText.includes('upstream_udp_unsupported')
            || repCodeNum === 7
            || ((repCodeNum === 1 || repCodeNum === 2) && (!cleanHost || cleanHost === '0.0.0.0' || cleanHost === '::'))
        )
    );

    if (expectedIpv6Probe) {
        severity = 'noise';
        classification = 'expected_ipv6_probe';
        suppressAlert = true;
    } else if (isUdpAssociateUnsupported) {
        // TCP-only commercial SOCKS5 proxies reject RFC 1928 UDP ASSOCIATE while TCP traffic and
        // WebRTC ICE-TCP fallback remain intact; record locally without firing false error alerts.
        severity = 'noise';
        classification = 'udp_associate_unsupported';
        suppressAlert = true;
    } else if (
        reasonText.includes('auth_failed')
        || reasonText.includes('auth_required')
        || reasonText.includes('auth_rejected')
        || reasonText.includes('407')
    ) {
        severity = 'error';
        classification = 'proxy_auth_failed';
    } else if (
        reasonText.includes('tls')
        || reasonText.includes('ssl')
        || reasonText.includes('cert')
        || reasonText.includes('x509')
    ) {
        severity = 'error';
        classification = 'tls_error';
    } else if (
        reasonText.includes('dns_resolve_failed')
        || reasonText.includes('dns_failed')
        || reasonText.includes('enotfound')
        || reasonText.includes('eai_again')
        || reasonText.includes('servfail')
        || cleanStage === 'dns'
    ) {
        severity = critical ? 'error' : 'warn';
        classification = 'dns_resolve_failed';
    } else if (
        repCodeNum !== null
    ) {
        if (repCodeNum === 1 || repCodeNum === 2) {
            severity = 'error';
        } else {
            severity = critical ? 'error' : 'warn';
        }
        classification = repName ? `socks5_${repName}` : `socks5_rep_${repCodeNum}`;
    } else if (
        reasonText.includes('timeout')
        || reasonText.includes('timed_out')
        || reasonText.includes('etimedout')
    ) {
        severity = critical ? 'error' : 'warn';
        classification = 'timeout';
    } else if (
        reasonText.includes('reset')
        || reasonText.includes('econnreset')
        || reasonText.includes('epipe')
        || reasonText.includes('refused')
        || reasonText.includes('econnrefused')
    ) {
        severity = critical ? 'error' : 'warn';
        classification = reasonText.includes('refused') ? 'connection_refused' : 'connection_reset';
    } else if (
        reasonText.includes('upstream_socks_rejected')
        || reasonText.includes('upstream_rejected')
        || reasonText.includes('upstream_connect_failed')
        || reasonText.includes('unreachable')
    ) {
        severity = critical ? 'error' : 'warn';
        classification = 'upstream_failure';
    } else {
        severity = critical ? 'error' : 'warn';
        classification = cleanReason ? cleanReason.replace(/[^a-z0-9_]+/g, '_').slice(0, 48) || 'net_anomaly' : 'net_anomaly';
    }

    return {
        targetHost: cleanHost,
        targetPort: cleanPort,
        stage: cleanStage,
        reason: cleanReason || repName || classification,
        repCode: repCodeNum,
        repName,
        repLabel,
        proxyKind: cleanProxyKind,
        expectedIpv6Probe,
        isCriticalDomain: critical,
        severity,
        suppressAlert,
        classification
    };
}

function parseHostPortToken(rawTarget) {
    let token = safeToString(rawTarget).trim().replace(/[,;)]+$/, '');
    if (!token) return { host: null, port: null };
    const schemeSep = token.indexOf('://');
    if (schemeSep !== -1 && !/[/?#@\s]/.test(token.slice(0, schemeSep))) {
        token = token.slice(schemeSep + 3);
    }
    const pathCut = token.search(/[/?#\\\s]/);
    if (pathCut !== -1) token = token.slice(0, pathCut);
    const lastAt = token.lastIndexOf('@');
    if (lastAt !== -1) token = token.slice(lastAt + 1);
    if (!token) return { host: null, port: null };

    if (token.startsWith('[')) {
        const close = token.indexOf(']');
        if (close === -1) return { host: normalizeHostName(token) || null, port: null };
        const host = normalizeHostName(token.slice(1, close)) || null;
        const rest = token.slice(close + 1);
        if (rest.startsWith(':')) {
            const port = Number.parseInt(rest.slice(1), 10);
            return {
                host,
                port: Number.isInteger(port) && port > 0 && port <= 65535 ? port : null
            };
        }
        return { host, port: null };
    }

    const firstColon = token.indexOf(':');
    const lastColon = token.lastIndexOf(':');
    if (lastColon !== -1 && firstColon === lastColon) {
        const host = normalizeHostName(token.slice(0, lastColon)) || null;
        const port = Number.parseInt(token.slice(lastColon + 1), 10);
        return {
            host,
            port: Number.isInteger(port) && port > 0 && port <= 65535 ? port : null
        };
    }

    // Bare IPv6 literal or bare hostname
    return { host: normalizeHostName(token) || null, port: null };
}

/**
 * Parses xfrpc-netd stderr lines including `sk5_upstream_fail` and `[ERR]`/`[WRN]`
 * lines into structured anomaly records. Returns `null` for normal info/debug lines.
 */
export function parseNetdLogLine(line) {
    if (typeof line !== 'string') return null;
    const bounded = line.length > 16_384 ? line.slice(0, 16_384) : line;
    const cleaned = (bounded.includes('\x1b') ? bounded.replace(ANSI_ESCAPE_RE, '') : bounded).trim();
    if (!cleaned) return null;

    const hasSk5Fail = /\bsk5_upstream_fail\b/i.test(cleaned);
    const hasErrTag = /(?:\[(?:ERR|ERROR|FATAL)\]|\b(?:ERROR|FATAL):)/i.test(cleaned);
    const hasWrnTag = /(?:\[(?:WRN|WARN|WARNING)\]|\b(?:WARN|WARNING):)/i.test(cleaned);
    const hasInfoOnlyTag = /(?:\[(?:INF|INFO|DBG|DEBUG|TRC|TRACE)\])/i.test(cleaned);

    if (!hasSk5Fail && !hasErrTag && !hasWrnTag) {
        return null;
    }
    if (!hasSk5Fail && hasInfoOnlyTag && !hasErrTag && !hasWrnTag) {
        return null;
    }

    const level = hasErrTag ? 'error' : 'warn';

    // Extract component tag like [fwd_local], [dot], [router], [tls]
    let component = null;
    const bracketMatches = cleaned.match(/\[([a-zA-Z0-9_.-]{2,32})\]/g) || [];
    for (const rawTag of bracketMatches) {
        const inner = rawTag.slice(1, -1);
        const upper = inner.toUpperCase();
        if (['ERR', 'ERROR', 'WRN', 'WARN', 'WARNING', 'INF', 'INFO', 'DBG', 'DEBUG', 'FATAL', 'STDERR', 'STDOUT'].includes(upper)) {
            continue;
        }
        if (/^\d{4}-\d{2}-\d{2}/.test(inner)) continue;
        component = inner.toLowerCase();
        break;
    }

    // Extract key=value pairs (supports values with brackets/IPv6/colons, quoted or unquoted)
    const kv = Object.create(null);
    const kvRe = /\b([a-zA-Z][a-zA-Z0-9_.-]{1,31})=(?:"([^"]*)"|'([^']*)'|([^\s,;]+))/g;
    let m;
    while ((m = kvRe.exec(cleaned)) !== null) {
        const key = m[1].toLowerCase();
        const val = m[2] ?? m[3] ?? m[4] ?? '';
        if (SENSITIVE_KEY_RE.test(key)) continue;
        kv[key] = val;
    }

    let targetHost = null;
    let targetPort = null;
    const rawTarget = kv.target || kv.dst || kv.dest || kv.addr || null;
    if (rawTarget) {
        const parsedTarget = parseHostPortToken(rawTarget);
        targetHost = parsedTarget.host;
        targetPort = parsedTarget.port;
    }
    if (!targetHost && kv.host) {
        const parsedHost = parseHostPortToken(kv.host);
        targetHost = parsedHost.host;
        if (!targetPort && parsedHost.port) targetPort = parsedHost.port;
    }
    if (!targetPort && kv.port) {
        const p = Number.parseInt(kv.port, 10);
        if (Number.isInteger(p) && p > 0 && p <= 65535) targetPort = p;
    }

    let repCode = null;
    if (kv.rep !== undefined) {
        const repParsed = Number.parseInt(kv.rep, 10);
        if (Number.isInteger(repParsed) && repParsed >= 1 && repParsed <= 255) {
            repCode = repParsed;
        }
    }

    let elapsedMs = null;
    if (kv.elapsed_ms !== undefined) {
        const msParsed = Number(kv.elapsed_ms);
        if (Number.isFinite(msParsed) && msParsed >= 0) {
            elapsedMs = msParsed;
        }
    }

    let errno = null;
    if (kv.errno !== undefined) {
        const errParsed = Number.parseInt(kv.errno, 10);
        errno = Number.isInteger(errParsed) ? errParsed : sanitizeTelemetryText(kv.errno, 32);
    }

    const stage = kv.stage ? sanitizeTelemetryText(kv.stage, 48).toLowerCase() : null;
    let reason = kv.reason ? sanitizeTelemetryText(kv.reason, 96).toLowerCase() : null;

    if (!reason) {
        if (repCode !== null) {
            reason = 'upstream_socks_rejected';
        } else if (/\btimeout|timed out\b/i.test(cleaned)) {
            reason = 'timeout';
        } else if (/\breset|econnreset\b/i.test(cleaned)) {
            reason = 'reset';
        } else if (/\brefused|econnrefused\b/i.test(cleaned)) {
            reason = 'connection_refused';
        } else if (/\bdns\b.*\bfail|servfail|enotfound\b/i.test(cleaned)) {
            reason = 'dns_resolve_failed';
        } else if (/\btls|ssl|cert\b/i.test(cleaned)) {
            reason = 'tls_error';
        } else if (hasSk5Fail) {
            reason = 'sk5_upstream_fail';
        } else {
            reason = level === 'error' ? 'netd_error' : 'netd_warning';
        }
    }

    return {
        kind: hasSk5Fail ? 'sk5_upstream_fail' : (level === 'error' ? 'netd_err' : 'netd_warn'),
        level,
        component,
        stage,
        reason,
        targetHost,
        targetPort,
        repCode,
        elapsedMs,
        errno,
        message: sanitizeTelemetryText(cleaned, 300)
    };
}

/**
 * Strictly read-only DOM diagnostic function executed ONLY on explicit on-demand
 * user HUD click / RPC via page.evaluate(). Performs zero DOM/global mutations
 * and never reads cookies or text/password/email input values.
 */
function readOnlyDomDiagnosticProbe() {
    try {
        const vw = Number(window.innerWidth) || 0;
        const vh = Number(window.innerHeight) || 0;
        const dpr = Number(window.devicePixelRatio) || 1;

        const cleanUrlOriginPath = (raw) => {
            try {
                if (!raw) return '';
                const u = new URL(String(raw), window.location ? window.location.href : 'http://localhost');
                if (u.protocol === 'http:' || u.protocol === 'https:') {
                    return `${u.origin}${u.pathname || '/'}`.slice(0, 240);
                }
                return `${u.protocol}//[non-http]`;
            } catch {
                return '';
            }
        };

        const getShortClass = (el) => {
            if (!el) return '';
            const raw = typeof el.className === 'string'
                ? el.className
                : (el.className && typeof el.className.baseVal === 'string' ? el.className.baseVal : '');
            return raw.trim().replace(/\s+/g, ' ').slice(0, 120);
        };

        const safeButtonLabel = (el) => {
            if (!el) return 'button';
            const tag = String(el.tagName || '').toLowerCase();
            // Never read input.value (not even for submit/button inputs)
            if (tag === 'input') {
                const inputType = String((el.getAttribute ? el.getAttribute('type') : '') || '').toLowerCase();
                if (inputType === 'submit') return 'input_submit';
                if (inputType === 'reset') return 'input_reset';
                return 'input_button';
            }
            // Never read text from editable controls or buttons wrapping editable controls
            const ceAttr = el.getAttribute ? el.getAttribute('contenteditable') : null;
            const isEditable = Boolean(
                el.isContentEditable
                || ceAttr === ''
                || String(ceAttr || '').toLowerCase() === 'true'
                || String(ceAttr || '').toLowerCase() === 'plaintext-only'
                || tag === 'textarea'
                || tag === 'select'
                || (typeof el.querySelector === 'function' && el.querySelector('input, textarea, select, [contenteditable]'))
            );
            if (isEditable) return 'editable_control';

            const fallback = tag === 'a' ? 'link_button' : (tag === 'button' ? 'button' : 'role_button');
            const aria = el.getAttribute ? (el.getAttribute('aria-label') || el.getAttribute('title') || '') : '';
            const candidate = (aria.trim() || String(el.innerText || el.textContent || '').trim()).replace(/\s+/g, ' ').slice(0, 80);
            if (!candidate) return fallback;
            // Strictly classify into fixed UI action allowlist; never return arbitrary page text
            if (/(?:continue|sign\s*in|log\s*in)\s+with\s+google\b/i.test(candidate)) return 'continue_with_google';
            if (/(?:continue|sign\s*in|log\s*in)\s+with\s+email\b/i.test(candidate)) return 'continue_with_email';
            if (/(?:continue|sign\s*in|log\s*in)\s+with\s+apple\b/i.test(candidate)) return 'continue_with_apple';
            if (/^(?:continue|next|继续|下一步)$/i.test(candidate)) return 'continue';
            if (/^(?:sign\s*in|log\s*in|login|登录)$/i.test(candidate)) return 'sign_in';
            if (/^(?:sign\s*up|create\s+account|register|注册)$/i.test(candidate)) return 'sign_up';
            if (/^(?:verify|verify\s+you\s+are\s+human|i\s+am\s+human|human\s+verification|验证|人机验证)$/i.test(candidate)) return 'verify';
            if (/^(?:submit|send|confirm|ok|提交|发送|确定|确认)$/i.test(candidate)) return 'submit';
            if (/^(?:cancel|close|dismiss|back|取消|关闭|返回)$/i.test(candidate)) return 'cancel';
            if (/^(?:retry|try\s+again|resend|reload|重试|重新发送)$/i.test(candidate)) return 'retry';
            if (/^(?:accept|agree|allow|同意|接受|允许)$/i.test(candidate)) return 'accept';
            return fallback;
        };

        const roundRect = (rect) => ({
            x: Math.round(rect.left),
            y: Math.round(rect.top),
            width: Math.round(rect.width),
            height: Math.round(rect.height)
        });

        const activeEl = document.activeElement;
        const activeElement = activeEl ? {
            tag: String(activeEl.tagName || '').toLowerCase(),
            id: activeEl.id ? String(activeEl.id).slice(0, 80) : null,
            role: activeEl.getAttribute ? (activeEl.getAttribute('role') || null) : null,
            type: activeEl.getAttribute ? (activeEl.getAttribute('type') || null) : null,
            disabled: Boolean(activeEl.disabled),
            ariaDisabled: activeEl.getAttribute ? activeEl.getAttribute('aria-disabled') === 'true' : false
        } : null;

        // 1. Iframes (max 15)
        const iframes = [];
        const iframeNodes = document.querySelectorAll ? document.querySelectorAll('iframe') : [];
        let hasCfIframe = false;
        let hasGsiIframe = false;
        for (let i = 0; i < iframeNodes.length; i += 1) {
            const frame = iframeNodes[i];
            const rawSrc = frame.getAttribute ? (frame.getAttribute('src') || '') : (frame.src || '');
            const cleanSrc = cleanUrlOriginPath(rawSrc);
            const lowerSrc = String(rawSrc || '').toLowerCase();
            const isCloudflareChallenge = lowerSrc.includes('challenges.cloudflare.com');
            const isGoogleGsi = lowerSrc.includes('accounts.google.com/gsi');
            if (isCloudflareChallenge) hasCfIframe = true;
            if (isGoogleGsi) hasGsiIframe = true;
            if (iframes.length < 15) {
                const rect = typeof frame.getBoundingClientRect === 'function'
                    ? frame.getBoundingClientRect()
                    : { left: 0, top: 0, width: 0, height: 0, right: 0, bottom: 0 };
                const cs = typeof window.getComputedStyle === 'function' ? window.getComputedStyle(frame) : null;
                const visible = Boolean(
                    rect.width > 0
                    && rect.height > 0
                    && (!cs || (cs.display !== 'none' && cs.visibility !== 'hidden' && Number.parseFloat(cs.opacity || '1') > 0))
                );
                iframes.push({
                    src: cleanSrc,
                    width: Math.round(rect.width),
                    height: Math.round(rect.height),
                    visible,
                    isCloudflareChallenge,
                    isGoogleGsi
                });
            }
        }

        // 2. Challenge & Google One Tap signals
        const matchedSelectors = [];
        const checkSelector = (sel) => {
            try {
                if (document.querySelector && document.querySelector(sel)) {
                    matchedSelectors.push(sel);
                    return true;
                }
            } catch {
                // ignore selector errors
            }
            return false;
        };
        const cfRunning = checkSelector('#challenge-running');
        const cfStage = checkSelector('#challenge-stage');
        const cfTurnstile = checkSelector('.cf-turnstile');
        const cfTurnstileInput = checkSelector('input[name="cf-turnstile-response"]');
        if (hasCfIframe) matchedSelectors.push('iframe[src*="challenges.cloudflare.com"]');

        const gsiPicker = checkSelector('#credential_picker_container');
        if (hasGsiIframe) matchedSelectors.push('iframe[src*="accounts.google.com/gsi"]');

        const challengeSignals = {
            hasCloudflareChallenge: Boolean(cfRunning || cfStage || cfTurnstile || cfTurnstileInput || hasCfIframe),
            hasTurnstile: Boolean(cfTurnstile || cfTurnstileInput || hasCfIframe),
            hasGoogleOneTap: Boolean(gsiPicker || hasGsiIframe),
            matchedSelectors: matchedSelectors.slice(0, 12)
        };

        // 3. Interactive buttons in viewport (max 25) + elementsFromPoint occlusion check
        const interactiveButtons = [];
        const btnNodes = document.querySelectorAll
            ? document.querySelectorAll('button, [role="button"], input[type="submit"], a[role="button"]')
            : [];
        for (let i = 0; i < btnNodes.length && interactiveButtons.length < 25; i += 1) {
            const el = btnNodes[i];
            if (!el || typeof el.getBoundingClientRect !== 'function') continue;
            const rect = el.getBoundingClientRect();
            if (rect.width <= 0 || rect.height <= 0) continue;
            if (vw > 0 && vh > 0) {
                if (rect.bottom <= 0 || rect.right <= 0 || rect.top >= vh || rect.left >= vw) continue;
            }
            const cs = typeof window.getComputedStyle === 'function' ? window.getComputedStyle(el) : null;
            if (cs && (cs.display === 'none' || cs.visibility === 'hidden')) continue;

            const rawCx = rect.left + rect.width / 2;
            const rawCy = rect.top + rect.height / 2;
            const cx = vw > 0 ? Math.max(0, Math.min(vw - 1, rawCx)) : rawCx;
            const cy = vh > 0 ? Math.max(0, Math.min(vh - 1, rawCy)) : rawCy;

            let topHit = null;
            let occluded = false;
            let topHitTag = null;
            let topHitId = null;
            let topHitClass = null;
            let topHitIsIframe = false;
            let topHitPointerEvents = null;

            if (typeof document.elementsFromPoint === 'function') {
                const hits = document.elementsFromPoint(cx, cy);
                topHit = hits && hits.length > 0 ? hits[0] : null;
                if (topHit) {
                    const isSelfOrDescendant = topHit === el || (typeof el.contains === 'function' && el.contains(topHit));
                    occluded = !isSelfOrDescendant;
                    topHitTag = String(topHit.tagName || '').toLowerCase() || null;
                    topHitId = topHit.id ? String(topHit.id).slice(0, 80) : null;
                    topHitClass = getShortClass(topHit) || null;
                    topHitIsIframe = topHitTag === 'iframe';
                    const topCs = typeof window.getComputedStyle === 'function' ? window.getComputedStyle(topHit) : null;
                    topHitPointerEvents = topCs ? (topCs.pointerEvents || null) : null;
                }
            }

            const disabled = Boolean(el.disabled || (el.hasAttribute && el.hasAttribute('disabled')));
            const ariaDisabled = Boolean(el.getAttribute && el.getAttribute('aria-disabled') === 'true');

            interactiveButtons.push({
                label: safeButtonLabel(el),
                tag: String(el.tagName || '').toLowerCase(),
                disabled,
                ariaDisabled,
                pointerEvents: cs ? (cs.pointerEvents || null) : null,
                opacity: cs ? (cs.opacity || null) : null,
                rect: roundRect(rect),
                occluded,
                topHitTag,
                topHitId,
                topHitClass,
                topHitIsIframe,
                topHitPointerEvents
            });
        }

        // 4. Fixed / sticky high z-index overlays overlapping viewport (max 10)
        const fixedCandidates = [];
        const allNodes = document.querySelectorAll ? document.querySelectorAll('body *') : [];
        const scanCap = Math.min(allNodes.length, 1500);
        const vpArea = Math.max(1, vw * vh);
        for (let i = 0; i < scanCap; i += 1) {
            const el = allNodes[i];
            if (!el || typeof window.getComputedStyle !== 'function' || typeof el.getBoundingClientRect !== 'function') continue;
            const cs = window.getComputedStyle(el);
            if (!cs) continue;
            if (cs.position !== 'fixed' && cs.position !== 'sticky') continue;
            if (cs.display === 'none' || cs.visibility === 'hidden') continue;
            const zRaw = Number.parseInt(cs.zIndex, 10);
            const zIndex = Number.isFinite(zRaw) ? zRaw : 0;
            const rect = el.getBoundingClientRect();
            if (rect.width <= 0 || rect.height <= 0) continue;
            if (vw > 0 && vh > 0) {
                if (rect.bottom <= 0 || rect.right <= 0 || rect.top >= vh || rect.left >= vw) continue;
            }
            const overlapW = vw > 0 ? Math.max(0, Math.min(vw, rect.right) - Math.max(0, rect.left)) : rect.width;
            const overlapH = vh > 0 ? Math.max(0, Math.min(vh, rect.bottom) - Math.max(0, rect.top)) : rect.height;
            const coversViewportRatio = Number(((overlapW * overlapH) / vpArea).toFixed(3));
            if (zIndex < 10 && coversViewportRatio < 0.25) continue;

            const tag = String(el.tagName || '').toLowerCase();
            fixedCandidates.push({
                tag,
                id: el.id ? String(el.id).slice(0, 80) : null,
                className: getShortClass(el) || null,
                position: cs.position,
                zIndex,
                pointerEvents: cs.pointerEvents || null,
                opacity: cs.opacity || null,
                rect: roundRect(rect),
                isIframe: tag === 'iframe',
                coversViewportRatio
            });
        }
        fixedCandidates.sort((a, b) => (b.zIndex - a.zIndex) || (b.coversViewportRatio - a.coversViewportRatio));
        const fixedOverlays = fixedCandidates.slice(0, 10);

        return {
            url: cleanUrlOriginPath(window.location ? window.location.href : ''),
            title: String(document.title || '').slice(0, 200),
            readyState: String(document.readyState || ''),
            visibilityState: String(document.visibilityState || ''),
            hasFocus: typeof document.hasFocus === 'function' ? Boolean(document.hasFocus()) : false,
            viewport: {
                innerWidth: vw,
                innerHeight: vh,
                devicePixelRatio: dpr
            },
            activeElement,
            iframes,
            challengeSignals,
            interactiveButtons,
            fixedOverlays
        };
    } catch (err) {
        return {
            _evalError: String(err && err.message ? err.message : err).slice(0, 200)
        };
    }
}

function readOnlyPageFocusProbe() {
    try {
        return {
            visibilityState: String(document.visibilityState || ''),
            hasFocus: typeof document.hasFocus === 'function' ? Boolean(document.hasFocus()) : false
        };
    } catch {
        return { visibilityState: '', hasFocus: false };
    }
}

function withTimeout(promise, timeoutMs, timeoutCode = 'diagnostic_timeout') {
    let timer = null;
    const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
            const err = new Error(`Timed out after ${timeoutMs}ms`);
            err.code = timeoutCode;
            reject(err);
        }, timeoutMs);
    });
    return Promise.race([promise, timeoutPromise]).finally(() => {
        if (timer) {
            clearTimeout(timer);
            timer = null;
        }
    });
}

function sanitizeDomDiagnosticResult(rawDom, fallbackUrl) {
    const urlInfo = sanitizeTelemetryUrl(rawDom?.url || fallbackUrl || '');
    const iframes = Array.isArray(rawDom?.iframes)
        ? rawDom.iframes.slice(0, 15).map((item) => {
            const frameUrl = sanitizeTelemetryUrl(item?.src || '');
            const w = safeToNumber(item?.width);
            const h = safeToNumber(item?.height);
            return {
                src: frameUrl.sanitized,
                host: frameUrl.host,
                width: Number.isFinite(w) ? Math.round(w) : 0,
                height: Number.isFinite(h) ? Math.round(h) : 0,
                visible: Boolean(item?.visible),
                isCloudflareChallenge: Boolean(item?.isCloudflareChallenge),
                isGoogleGsi: Boolean(item?.isGoogleGsi)
            };
        })
        : [];

    const interactiveButtons = Array.isArray(rawDom?.interactiveButtons)
        ? rawDom.interactiveButtons.slice(0, 25).map((btn) => {
            const cleanTag = sanitizeTelemetryText(btn?.tag || '', 24).toLowerCase();
            const rx = safeToNumber(btn?.rect?.x);
            const ry = safeToNumber(btn?.rect?.y);
            const rw = safeToNumber(btn?.rect?.width);
            const rh = safeToNumber(btn?.rect?.height);
            return {
                label: normalizeAllowedButtonLabel(btn?.label, cleanTag),
                tag: cleanTag,
                disabled: Boolean(btn?.disabled),
                ariaDisabled: Boolean(btn?.ariaDisabled),
                pointerEvents: btn?.pointerEvents ? sanitizeTelemetryText(btn.pointerEvents, 24) : null,
                opacity: btn?.opacity !== undefined && btn?.opacity !== null ? sanitizeTelemetryText(btn.opacity, 16) : null,
                rect: btn?.rect && typeof btn.rect === 'object' ? {
                    x: Number.isFinite(rx) ? Math.round(rx) : 0,
                    y: Number.isFinite(ry) ? Math.round(ry) : 0,
                    width: Number.isFinite(rw) ? Math.round(rw) : 0,
                    height: Number.isFinite(rh) ? Math.round(rh) : 0
                } : null,
                occluded: Boolean(btn?.occluded),
                topHitTag: btn?.topHitTag ? sanitizeTelemetryText(btn.topHitTag, 24).toLowerCase() : null,
                topHitId: btn?.topHitId ? sanitizeTelemetryText(btn.topHitId, 80) : null,
                topHitClass: btn?.topHitClass ? sanitizeTelemetryText(btn.topHitClass, 120) : null,
                topHitIsIframe: Boolean(btn?.topHitIsIframe),
                topHitPointerEvents: btn?.topHitPointerEvents ? sanitizeTelemetryText(btn.topHitPointerEvents, 24) : null
            };
        })
        : [];

    const fixedOverlays = Array.isArray(rawDom?.fixedOverlays)
        ? rawDom.fixedOverlays.slice(0, 10).map((ov) => {
            const zNum = safeToNumber(ov?.zIndex);
            const ox = safeToNumber(ov?.rect?.x);
            const oy = safeToNumber(ov?.rect?.y);
            const ow = safeToNumber(ov?.rect?.width);
            const oh = safeToNumber(ov?.rect?.height);
            const cov = safeToNumber(ov?.coversViewportRatio);
            return {
                tag: sanitizeTelemetryText(ov?.tag || '', 24).toLowerCase(),
                id: ov?.id ? sanitizeTelemetryText(ov.id, 80) : null,
                className: ov?.className ? sanitizeTelemetryText(ov.className, 120) : null,
                position: ov?.position ? sanitizeTelemetryText(ov.position, 16) : null,
                zIndex: Number.isFinite(zNum) ? Math.trunc(zNum) : 0,
                pointerEvents: ov?.pointerEvents ? sanitizeTelemetryText(ov.pointerEvents, 24) : null,
                opacity: ov?.opacity !== undefined && ov?.opacity !== null ? sanitizeTelemetryText(ov.opacity, 16) : null,
                rect: ov?.rect && typeof ov.rect === 'object' ? {
                    x: Number.isFinite(ox) ? Math.round(ox) : 0,
                    y: Number.isFinite(oy) ? Math.round(oy) : 0,
                    width: Number.isFinite(ow) ? Math.round(ow) : 0,
                    height: Number.isFinite(oh) ? Math.round(oh) : 0
                } : null,
                isIframe: Boolean(ov?.isIframe),
                coversViewportRatio: Number.isFinite(cov) ? cov : 0
            };
        })
        : [];

    const rawSignals = rawDom?.challengeSignals || {};
    const challengeSignals = {
        hasCloudflareChallenge: Boolean(rawSignals.hasCloudflareChallenge || iframes.some((f) => f.isCloudflareChallenge)),
        hasTurnstile: Boolean(rawSignals.hasTurnstile || iframes.some((f) => f.isCloudflareChallenge)),
        hasGoogleOneTap: Boolean(rawSignals.hasGoogleOneTap || iframes.some((f) => f.isGoogleGsi)),
        matchedSelectors: Array.isArray(rawSignals.matchedSelectors)
            ? rawSignals.matchedSelectors.slice(0, 12).map((s) => sanitizeTelemetryText(s, 80))
            : []
    };

    const rawActive = rawDom?.activeElement && typeof rawDom.activeElement === 'object' ? rawDom.activeElement : null;
    const activeElement = rawActive ? {
        tag: sanitizeTelemetryText(rawActive.tag || '', 24).toLowerCase(),
        id: rawActive.id ? sanitizeTelemetryText(rawActive.id, 80) : null,
        role: rawActive.role ? sanitizeTelemetryText(rawActive.role, 32) : null,
        type: rawActive.type ? sanitizeTelemetryText(rawActive.type, 32) : null,
        disabled: Boolean(rawActive.disabled),
        ariaDisabled: Boolean(rawActive.ariaDisabled)
    } : null;

    const rawVp = rawDom?.viewport && typeof rawDom.viewport === 'object' ? rawDom.viewport : {};
    const vpW = safeToNumber(rawVp.innerWidth);
    const vpH = safeToNumber(rawVp.innerHeight);
    const vpDpr = safeToNumber(rawVp.devicePixelRatio);
    const viewport = {
        innerWidth: Number.isFinite(vpW) ? Math.round(vpW) : 0,
        innerHeight: Number.isFinite(vpH) ? Math.round(vpH) : 0,
        devicePixelRatio: Number.isFinite(vpDpr) ? vpDpr : 1
    };

    return {
        page: {
            url: urlInfo.sanitized,
            origin: urlInfo.origin,
            host: urlInfo.host,
            pathname: urlInfo.pathname,
            title: sanitizeTelemetryText(rawDom?.title || '', 160),
            readyState: sanitizeTelemetryText(rawDom?.readyState || '', 24),
            visibilityState: sanitizeTelemetryText(rawDom?.visibilityState || '', 24),
            hasFocus: Boolean(rawDom?.hasFocus),
            viewport,
            activeElement,
            ...(rawDom?._evalError ? { evalError: sanitizeTelemetryText(rawDom._evalError, 200) } : {})
        },
        iframes,
        challengeSignals,
        interactiveButtons,
        fixedOverlays
    };
}

function safeStringifySnapshot(obj) {
    try {
        return JSON.stringify(obj);
    } catch {
        const seen = new WeakSet();
        return JSON.stringify(obj, (key, val) => {
            if (key && SENSITIVE_KEY_RE.test(key)) return undefined;
            if (typeof val === 'bigint') return sanitizeTelemetryText(val.toString(), 64);
            if (typeof val === 'symbol') return '[Symbol]';
            if (typeof val === 'function') return undefined;
            if (val && typeof val === 'object') {
                if (seen.has(val)) return '[circular]';
                seen.add(val);
            }
            return val;
        }) || '{}';
    }
}

function enforceSnapshotSizeCap(snapshot, maxBytes = MAX_DIAGNOSTIC_PAYLOAD_BYTES) {
    const measure = (obj) => Buffer.byteLength(safeStringifySnapshot(obj), 'utf8');
    const syncPayloadBytes = (obj) => {
        let b = measure(obj);
        obj.payloadBytes = b;
        let next = measure(obj);
        if (next !== b) {
            obj.payloadBytes = next;
            next = measure(obj);
            obj.payloadBytes = next;
        }
        return obj.payloadBytes;
    };

    snapshot.truncated = false;
    let bytes = syncPayloadBytes(snapshot);
    if (bytes <= maxBytes) {
        return snapshot;
    }

    snapshot.truncated = true;

    const trimSteps = [
        () => {
            if (Array.isArray(snapshot.recentNetdLines) && snapshot.recentNetdLines.length > 15) {
                snapshot.recentNetdLines = snapshot.recentNetdLines.slice(-15).map((l) => sanitizeTelemetryText(l, 180));
            }
        },
        () => {
            if (snapshot.recentPopups?.length > 5) snapshot.recentPopups = snapshot.recentPopups.slice(-5);
            if (Array.isArray(snapshot.recentNetAnomalies) && snapshot.recentNetAnomalies.length > 15) {
                snapshot.recentNetAnomalies = snapshot.recentNetAnomalies.slice(-15);
            }
            if (Array.isArray(snapshot.recentBrowserNetErrors) && snapshot.recentBrowserNetErrors.length > 15) {
                snapshot.recentBrowserNetErrors = snapshot.recentBrowserNetErrors.slice(-15);
            }
            if (Array.isArray(snapshot.recentPageErrors) && snapshot.recentPageErrors.length > 15) {
                snapshot.recentPageErrors = snapshot.recentPageErrors.slice(-15);
            }
        },
        () => {
            if (Array.isArray(snapshot.interactiveButtons) && snapshot.interactiveButtons.length > 12) {
                const priority = snapshot.interactiveButtons.filter((b) => b.occluded || b.disabled || b.ariaDisabled);
                const rest = snapshot.interactiveButtons.filter((b) => !b.occluded && !b.disabled && !b.ariaDisabled);
                snapshot.interactiveButtons = [...priority, ...rest].slice(0, 12);
            }
            if (Array.isArray(snapshot.fixedOverlays) && snapshot.fixedOverlays.length > 5) {
                snapshot.fixedOverlays = snapshot.fixedOverlays.slice(0, 5);
            }
            if (Array.isArray(snapshot.iframes) && snapshot.iframes.length > 8) {
                snapshot.iframes = snapshot.iframes.slice(0, 8);
            }
        },
        () => {
            if (snapshot.selfAudit && typeof snapshot.selfAudit === 'object') {
                snapshot.selfAudit = {
                    status: snapshot.selfAudit.status ?? null,
                    fingerprintEffective: snapshot.selfAudit.fingerprintEffective ?? null,
                    webrtcLeakDetected: snapshot.selfAudit.webrtcLeakDetected ?? null,
                    ...(snapshot.selfAudit.webrtcSrflxStatus !== undefined ? { webrtcSrflxStatus: snapshot.selfAudit.webrtcSrflxStatus } : {}),
                    ...(snapshot.selfAudit.mediaDevicesTimedOut !== undefined ? { mediaDevicesTimedOut: snapshot.selfAudit.mediaDevicesTimedOut } : {}),
                    truncated: true
                };
            }
            if (snapshot.vpnEffective && typeof snapshot.vpnEffective === 'object') {
                snapshot.vpnEffective = {
                    vpnEffective: snapshot.vpnEffective.vpnEffective ?? null,
                    engine: snapshot.vpnEffective.engine ?? null,
                    exitIpVerified: snapshot.vpnEffective.exitIpVerified ?? null,
                    fallbackFromNetd: snapshot.vpnEffective.fallbackFromNetd ?? null,
                    truncated: true
                };
            }
            if (snapshot.extraContext) {
                snapshot.extraContext = { truncated: true };
            }
        },
        () => {
            snapshot.recentNetdLines = Array.isArray(snapshot.recentNetdLines) ? snapshot.recentNetdLines.slice(-5) : [];
            snapshot.recentNetAnomalies = Array.isArray(snapshot.recentNetAnomalies) ? snapshot.recentNetAnomalies.slice(-5) : [];
            snapshot.recentBrowserNetErrors = Array.isArray(snapshot.recentBrowserNetErrors) ? snapshot.recentBrowserNetErrors.slice(-5) : [];
            snapshot.recentPageErrors = Array.isArray(snapshot.recentPageErrors) ? snapshot.recentPageErrors.slice(-5) : [];
            snapshot.interactiveButtons = Array.isArray(snapshot.interactiveButtons) ? snapshot.interactiveButtons.slice(0, 6) : [];
            snapshot.fixedOverlays = Array.isArray(snapshot.fixedOverlays) ? snapshot.fixedOverlays.slice(0, 3) : [];
        }
    ];

    for (const step of trimSteps) {
        step();
        bytes = syncPayloadBytes(snapshot);
        if (bytes <= maxBytes) break;
    }

    // Absolute hard guarantee even if caller stuffed giant strings in remaining fields
    if (bytes > maxBytes) {
        snapshot.recentNetdLines = [];
        snapshot.recentNetAnomalies = [];
        snapshot.recentBrowserNetErrors = [];
        snapshot.recentPageErrors = [];
        snapshot.recentPopups = [];
        snapshot.fixedOverlays = [];
        snapshot.iframes = [];
        snapshot.interactiveButtons = [];
        snapshot.selfAudit = null;
        snapshot.vpnEffective = null;
        snapshot.extraContext = null;
        bytes = syncPayloadBytes(snapshot);
    }

    if (bytes > maxBytes) {
        snapshot.proxy = null;
        if (snapshot.page && typeof snapshot.page === 'object') {
            snapshot.page = {
                url: safeToString(snapshot.page.url).slice(0, 260),
                origin: safeToString(snapshot.page.origin).slice(0, MAX_TELEMETRY_URL_ORIGIN_LEN),
                host: safeToString(snapshot.page.host).slice(0, MAX_TELEMETRY_URL_HOST_LEN),
                pathname: safeToString(snapshot.page.pathname).slice(0, 220),
                title: safeToString(snapshot.page.title).slice(0, 160),
                readyState: safeToString(snapshot.page.readyState).slice(0, 24),
                visibilityState: safeToString(snapshot.page.visibilityState).slice(0, 24),
                hasFocus: Boolean(snapshot.page.hasFocus),
                viewport: { innerWidth: 0, innerHeight: 0, devicePixelRatio: 1 },
                activeElement: null
            };
        }
        if (snapshot.summary && typeof snapshot.summary === 'object') {
            snapshot.summary.urlHost = safeToString(snapshot.summary.urlHost).slice(0, MAX_TELEMETRY_URL_HOST_LEN);
        }
        snapshot.profileId = safeToString(snapshot.profileId).slice(0, 96);
        snapshot.profileName = safeToString(snapshot.profileName).slice(0, 120);
        snapshot.source = safeToString(snapshot.source).slice(0, 40);
        bytes = syncPayloadBytes(snapshot);
    }

    return snapshot;
}

/**
 * Creates a per-profile telemetry observer combining:
 * - Layer 1: Network/proxy anomaly classification + sliding-window burst dedup
 * - Layer 2: Pure passive Playwright browser network/page-error listeners
 * - Layer 3: On-demand strictly read-only active page diagnostic snapshots
 */
export function createProfileTelemetryObserver({
    profileId = '',
    profileName = '',
    browserSessionId = '',
    proxySummary = null,
    emitEvent = null,
    maxRecent = DEFAULT_MAX_RECENT,
    burstWindowMs = DEFAULT_BURST_WINDOW_MS,
    maxEmitsPerWindow = DEFAULT_MAX_EMITS_PER_WINDOW,
    nowFn = Date.now
} = {}) {
    const cleanProfileId = sanitizeTelemetryText(profileId || '', 96);
    const cleanProfileName = sanitizeTelemetryText(profileName || '', 120);
    const cap = Number.isInteger(maxRecent) && maxRecent > 0 ? Math.min(200, Math.max(5, maxRecent)) : DEFAULT_MAX_RECENT;
    const parsedBurstWin = safeToNumber(burstWindowMs);
    const windowMs = Number.isFinite(parsedBurstWin) && parsedBurstWin >= 100
        ? parsedBurstWin
        : DEFAULT_BURST_WINDOW_MS;
    const profileEmitCap = Number.isInteger(maxEmitsPerWindow) && maxEmitsPerWindow > 0
        ? Math.min(100, Math.max(1, maxEmitsPerWindow))
        : DEFAULT_MAX_EMITS_PER_WINDOW;
    const getNow = typeof nowFn === 'function' ? nowFn : Date.now;
    let currentProxySummary = sanitizeProxySummary(proxySummary);

    // Bounded in-memory ring buffers
    const recentNetAnomalies = [];
    const recentBrowserNetErrors = [];
    const recentPageErrors = [];
    const recentPopups = [];
    const popupCounts = { blocked: 0, requested: 0, recovered: 0, unconfirmed: 0, opened: 0 };

    // Counters
    const counts = {
        netAnomalies: 0,
        netAnomalyNoise: 0,
        browserNetErrors: 0,
        pageErrors: 0,
        rateLimited: 0
    };

    // Sliding-window burst aggregation buckets (bounded) + per-profile global emission cap
    const burstBuckets = new Map();
    const emittedTimestamps = [];
    let pendingProfileRateSuppressed = 0;

    // WeakSet ensures each Playwright page gets passive listeners at most once
    const attachedPages = new WeakSet();
    const attachedContexts = new WeakSet();
    const detachCallbacks = new Set();
    let detached = false;

    function pushBounded(ring, item) {
        ring.push(item);
        if (ring.length > cap) {
            ring.splice(0, ring.length - cap);
        }
    }

    function safeEmit(eventPayload) {
        if (typeof emitEvent !== 'function') return;
        try {
            emitEvent(eventPayload);
        } catch {
            // Telemetry emission must never disrupt browser or proxy execution
        }
    }

    function pruneBurstBuckets(now) {
        if (burstBuckets.size < MAX_BURST_BUCKETS) return;
        for (const [k, b] of burstBuckets) {
            if (now - b.lastSeenAt >= windowMs * 2) {
                burstBuckets.delete(k);
            }
        }
        while (burstBuckets.size >= MAX_BURST_BUCKETS) {
            const oldestKey = burstBuckets.keys().next().value;
            if (oldestKey === undefined) break;
            burstBuckets.delete(oldestKey);
        }
    }

    function checkBurstWindow(key, now) {
        pruneBurstBuckets(now);
        const existing = burstBuckets.get(key);
        if (!existing || now - existing.firstSeenAt >= windowMs) {
            const previousWindowSuppressed = existing ? Math.max(0, existing.count - 1) : 0;
            burstBuckets.set(key, {
                firstSeenAt: now,
                lastSeenAt: now,
                count: 1
            });
            return { shouldEmit: true, burstCount: 1, previousWindowSuppressed };
        }
        existing.count += 1;
        existing.lastSeenAt = now;
        return { shouldEmit: false, burstCount: existing.count, previousWindowSuppressed: 0 };
    }

    function consumeProfileEmitBudget(now) {
        const cutoff = now - windowMs;
        while (emittedTimestamps.length > 0 && emittedTimestamps[0] <= cutoff) {
            emittedTimestamps.shift();
        }
        if (emittedTimestamps.length >= profileEmitCap) {
            counts.rateLimited += 1;
            pendingProfileRateSuppressed += 1;
            return { allowed: false, profileRateSuppressed: 0 };
        }
        emittedTimestamps.push(now);
        const suppressed = pendingProfileRateSuppressed;
        pendingProfileRateSuppressed = 0;
        return { allowed: true, profileRateSuppressed: suppressed };
    }

    function recordNetAnomaly(raw = {}) {
        try {
            const now = getNow();
            const inferredProxyKind = raw?.proxyKind
                || (currentProxySummary?.ipv4Only ? 'ipv4' : currentProxySummary?.kind)
                || 'ipv4';
            const inferredIpv4Only = typeof raw?.ipv4Only === 'boolean'
                ? raw.ipv4Only
                : (typeof currentProxySummary?.ipv4Only === 'boolean' ? currentProxySummary.ipv4Only : null);
            const classified = classifyNetAnomaly({
                targetHost: raw?.targetHost ?? raw?.host ?? null,
                targetPort: raw?.targetPort ?? raw?.port ?? null,
                reason: raw?.reason ?? null,
                repCode: raw?.repCode ?? raw?.rep ?? null,
                stage: raw?.stage ?? null,
                proxyKind: inferredProxyKind,
                ipv4Only: inferredIpv4Only
            });

            const parsedElapsedMs = raw?.elapsedMs === null || raw?.elapsedMs === undefined || raw?.elapsedMs === ''
                ? Number.NaN
                : safeToNumber(raw.elapsedMs);
            const entry = {
                ts: safeIsoTimestamp(now),
                source: sanitizeTelemetryText(raw?.source || 'netd', 40) || 'netd',
                profileId: cleanProfileId,
                profileName: cleanProfileName,
                component: raw?.component ? (sanitizeTelemetryText(raw.component, 32) || null) : null,
                targetHost: classified.targetHost,
                targetPort: classified.targetPort,
                stage: classified.stage,
                reason: classified.reason,
                repCode: classified.repCode,
                repName: classified.repName,
                elapsedMs: Number.isFinite(parsedElapsedMs) && parsedElapsedMs >= 0 ? parsedElapsedMs : null,
                errno: normalizeTelemetryErrno(raw?.errno),
                expectedIpv6Probe: classified.expectedIpv6Probe,
                isCriticalDomain: classified.isCriticalDomain,
                severity: classified.severity,
                classification: classified.classification,
                message: raw?.message
                    ? sanitizeTelemetryText(raw.message, 280)
                    : (raw?.error ? sanitizeTelemetryText(raw.error, 280) : null)
            };

            pushBounded(recentNetAnomalies, entry);

            if (classified.expectedIpv6Probe || classified.severity === 'noise' || classified.suppressAlert) {
                counts.netAnomalyNoise += 1;
                const suppressReason = classified.expectedIpv6Probe
                    ? 'expected_ipv6_probe'
                    : (classified.classification || 'benign_noise');
                return { emitted: false, suppressed: true, suppressReason, entry };
            }

            counts.netAnomalies += 1;

            const burstKey = `net|${classified.targetHost || ''}|${classified.reason || ''}|${classified.repCode ?? ''}`;
            const burst = checkBurstWindow(burstKey, now);
            if (!burst.shouldEmit) {
                return { emitted: false, suppressed: true, suppressReason: 'burst_dedup', burstCount: burst.burstCount, entry };
            }

            const budget = consumeProfileEmitBudget(now);
            if (!budget.allowed) {
                return { emitted: false, suppressed: true, suppressReason: 'profile_rate_limit', burstCount: burst.burstCount, entry };
            }

            const targetDesc = classified.targetHost
                ? `${classified.targetHost}${classified.targetPort ? `:${classified.targetPort}` : ''}`
                : 'unknown';
            const repSuffix = classified.repCode !== null ? ` rep=${classified.repCode}` : '';
            const label = cleanProfileName || cleanProfileId || 'profile';

            safeEmit({
                level: classified.severity === 'error' ? 'error' : 'warn',
                category: 'net-anomaly',
                message: `[net-anomaly] ${label} ${classified.classification} target=${targetDesc}${repSuffix}`,
                context: {
                    profileId: cleanProfileId,
                    profileName: cleanProfileName,
                    proxy: currentProxySummary,
                    ...entry,
                    burstCount: burst.burstCount,
                    burstWindowMs: windowMs,
                    ...(burst.previousWindowSuppressed > 0 ? { previousWindowSuppressed: burst.previousWindowSuppressed } : {}),
                    ...(budget.profileRateSuppressed > 0 ? { profileRateSuppressed: budget.profileRateSuppressed } : {})
                }
            });

            return {
                emitted: true,
                suppressed: false,
                burstCount: burst.burstCount,
                previousWindowSuppressed: burst.previousWindowSuppressed,
                entry
            };
        } catch {
            return { emitted: false, suppressed: true, suppressReason: 'internal_error', entry: null };
        }
    }

    function recordBrowserEvent(kind, {
        level = 'warn',
        urlInfo,
        method = null,
        resourceType = null,
        status = null,
        statusText = null,
        failureText = null,
        errorName = null,
        errorCategory = null,
        stackFrameCount = null,
        message = '',
        ring = 'net',
        suppressEmit = false,
        dedupExtra = ''
    }) {
        const now = getNow();
        const entry = {
            ts: safeIsoTimestamp(now),
            kind,
            ...(level ? { level } : {}),
            url: urlInfo.sanitized,
            origin: urlInfo.origin,
            host: urlInfo.host,
            pathname: urlInfo.pathname,
            ...(method ? { method } : {}),
            ...(resourceType ? { resourceType } : {}),
            ...(status !== null ? { status } : {}),
            ...(statusText ? { statusText } : {}),
            ...(failureText ? { failureText } : {}),
            ...(errorName ? { errorName } : {}),
            ...(errorCategory ? { errorCategory } : {}),
            ...(Number.isInteger(stackFrameCount) ? { stackFrameCount } : {}),
            ...(message ? { message } : {})
        };

        if (ring === 'page') {
            pushBounded(recentPageErrors, entry);
            if (!suppressEmit) counts.pageErrors += 1;
        } else {
            pushBounded(recentBrowserNetErrors, entry);
            if (!suppressEmit) counts.browserNetErrors += 1;
        }

        if (suppressEmit) {
            return;
        }

        const burstKey = `bw|${kind}|${urlInfo.host || ''}|${urlInfo.pathname || ''}|${dedupExtra}`;
        const burst = checkBurstWindow(burstKey, now);
        if (!burst.shouldEmit) return;

        const budget = consumeProfileEmitBudget(now);
        if (!budget.allowed) return;

        const label = cleanProfileName || cleanProfileId || 'profile';
        const summaryPart = status !== null
            ? `HTTP ${status} ${urlInfo.sanitized}`
            : (failureText ? `${failureText} ${urlInfo.sanitized}` : `${message || kind} ${urlInfo.sanitized}`);

        safeEmit({
            level,
            category: 'browser-net-error',
            message: `[browser-net-error] ${label} ${kind}: ${sanitizeTelemetryText(summaryPart, 260)}`,
            context: {
                profileId: cleanProfileId,
                profileName: cleanProfileName,
                proxy: currentProxySummary,
                ...entry,
                burstCount: burst.burstCount,
                burstWindowMs: windowMs,
                ...(burst.previousWindowSuppressed > 0 ? { previousWindowSuppressed: burst.previousWindowSuppressed } : {}),
                ...(budget.profileRateSuppressed > 0 ? { profileRateSuppressed: budget.profileRateSuppressed } : {})
            }
        });
    }

    const popupDecisions = new Set([
        'frame', 'source_origin', 'unknown_destination', 'destination_origin', 'background', 'multiple_blocked',
        'redirect_blocked', 'dismissed', 'policy', 'site_permission', 'first_party'
    ]);
    // Opened counts are passive Playwright observations. A recovered popup can
    // also appear there. Only native confirmation proves a recovery succeeded.
    function recordPopup(kind, sourceHost, targetHost, native = null) {
        if (detached || !sourceHost || sourceHost === 'canvas-probe.camoufox.invalid') return;
        const now = getNow();
        const requested = native?.recoveryRequested === true;
        const entry = {
            kind, sourceHost, targetHost,
            ts: safeIsoTimestamp(Number.isSafeInteger(native?.at) ? native.at : now),
            ...(native ? {
                popupId: native.id, isFrame: native.isFrame === true, recoveryRequested: requested,
                decision: popupDecisions.has(native.decision) ? native.decision : 'unknown'
            } : {})
        };
        popupCounts[kind]++;
        if (kind === 'blocked' && requested) popupCounts.requested++;
        pushBounded(recentPopups, entry);
        const burst = checkBurstWindow(`popup|${kind}|${sourceHost}|${targetHost}|${entry.decision}|${requested}`, now);
        if (!burst.shouldEmit) return;
        const budget = consumeProfileEmitBudget(now);
        if (!budget.allowed) return;
        safeEmit({
            category: 'browser-popup',
            level: kind === 'blocked' || kind === 'unconfirmed' ? 'warn' : 'info',
            message: `[browser-popup] ${kind} ${sourceHost} -> ${targetHost || '(unknown)'}`,
            context: {
                profileId: cleanProfileId, profileName: cleanProfileName, browserSessionId,
                ...entry, previousWindowSuppressed: burst.previousWindowSuppressed,
                profileRateSuppressed: budget.profileRateSuppressed
            }
        });
    }

    function recordNativePopup(row) {
        if (!['blocked', 'recovered', 'unconfirmed'].includes(row?.kind) ||
            !Number.isSafeInteger(row.id) || row.id < 1) return;
        const host = value => typeof value === 'string' && /^[a-z0-9.:-]{1,253}$/i.test(value) ? value.toLowerCase() : '';
        recordPopup(row.kind, host(row.sourceHost), host(row.targetHost), row);
    }

    function attachSinglePage(page) {
        if (detached || !page || typeof page.on !== 'function') return;
        if (attachedPages.has(page)) return;
        attachedPages.add(page);

        const safePageUrlInfo = () => {
            try {
                const raw = typeof page.url === 'function' ? page.url() : '';
                if (isInternalTelemetryUrl(raw)) return null;
                return sanitizeTelemetryUrl(raw);
            } catch {
                return null;
            }
        };

        const onRequestFailed = (request) => {
            try {
                if (detached || !request) return;
                const rawUrl = typeof request.url === 'function' ? request.url() : '';
                if (isInternalTelemetryUrl(rawUrl)) return;
                const urlInfo = sanitizeTelemetryUrl(rawUrl);
                const method = sanitizeTelemetryText(typeof request.method === 'function' ? request.method() : 'GET', 16).toUpperCase();
                const resourceType = sanitizeTelemetryText(typeof request.resourceType === 'function' ? request.resourceType() : 'other', 32).toLowerCase();
                const failureObj = typeof request.failure === 'function' ? request.failure() : null;
                const failureText = normalizeBrowserNetFailureCode(failureObj?.errorText);

                // Stock Firefox 159 Standard ETP blocks third-party trackers/fingerprinters with
                // NS_ERROR_FINGERPRINTING_URI / NS_ERROR_TRACKING_URI. Payment & KYC anti-fraud frames
                // (e.g. m.stripe.network/inner.html, withpersona.com) are exempted via urlclassifier skipURLs;
                // if one is ever still blocked, surface it as 'etp_antifraud_blocked' warning rather than silencing it.
                const isEtpClassifierBlock = /NS_ERROR_(?:FINGERPRINTING|TRACKING|CRYPTOMINING|SOCIALTRACKING)_URI/i.test(failureText);
                const isAntiFraudEtpBlocked = isEtpClassifierBlock && isPaymentOrVerificationAntiFraudHost(urlInfo.host);
                const isBenignEtpBlock = isEtpClassifierBlock && !isAntiFraudEtpBlocked;
                const isBenignAbort = (resourceType !== 'document' && /NS_BINDING_ABORTED|ERR_ABORTED/i.test(failureText))
                    || isBenignEtpBlock;
                const critical = !isBenignEtpBlock && isCriticalHost(urlInfo.host);
                const level = isBenignEtpBlock
                    ? 'info'
                    : (isAntiFraudEtpBlocked
                        ? 'warn'
                        : ((critical || resourceType === 'document') ? 'error' : 'warn'));
                const etpCategory = isAntiFraudEtpBlocked
                    ? 'etp_antifraud_blocked'
                    : (isBenignEtpBlock ? 'etp_content_blocking' : null);

                recordBrowserEvent('requestfailed', {
                    level,
                    urlInfo,
                    method,
                    resourceType,
                    failureText,
                    ...(etpCategory ? { errorCategory: etpCategory } : {}),
                    ring: 'net',
                    suppressEmit: isBenignAbort,
                    dedupExtra: failureText.slice(0, 64)
                });
            } catch {
                // passive listener must never throw
            }
        };

        const onResponse = (response) => {
            try {
                if (detached || !response) return;
                const status = safeToNumber(typeof response.status === 'function' ? response.status() : 0);
                if (!Number.isInteger(status) || status < 400) return;

                const rawUrl = typeof response.url === 'function' ? response.url() : '';
                if (isInternalTelemetryUrl(rawUrl)) return;
                const urlInfo = sanitizeTelemetryUrl(rawUrl);

                const req = typeof response.request === 'function' ? response.request() : null;
                const method = sanitizeTelemetryText(req && typeof req.method === 'function' ? req.method() : 'GET', 16).toUpperCase();
                const resourceType = sanitizeTelemetryText(req && typeof req.resourceType === 'function' ? req.resourceType() : 'other', 32).toLowerCase();
                const statusText = HTTP_STATUS_LABELS[status] || 'HTTP Error';

                const critical = isCriticalHost(urlInfo.host);
                const accountRiskCategory = classifyAccountRiskHttpCategory(urlInfo, status);
                const isBenignAsset404 = status === 404 && !critical && ['image', 'font', 'media'].includes(resourceType);
                const level = (status >= 500 || status === 407 || accountRiskCategory || (critical && (status === 401 || status === 403 || status === 429)))
                    ? 'error'
                    : 'warn';

                recordBrowserEvent('http_error', {
                    level,
                    urlInfo,
                    method,
                    resourceType,
                    status,
                    statusText,
                    ...(accountRiskCategory ? { errorCategory: accountRiskCategory } : {}),
                    ring: 'net',
                    suppressEmit: isBenignAsset404,
                    dedupExtra: String(status)
                });
            } catch {
                // passive listener must never throw
            }
        };

        const onPageError = (err) => {
            try {
                if (detached) return;
                const urlInfo = safePageUrlInfo();
                if (!urlInfo) return;
                const errorName = normalizeAllowedErrorName(err?.name || 'Error');
                const errorCategory = classifyBrowserErrorCategory(
                    err?.name,
                    err?.message ?? safeToString(err),
                    'runtime_error'
                );
                const stackFrameCount = typeof err?.stack === 'string'
                    ? Math.max(0, err.stack.split('\n').length - 1)
                    : 0;

                // Fixed allowlisted category only — never persist or emit arbitrary error text/stack
                recordBrowserEvent('pageerror', {
                    level: 'error',
                    urlInfo,
                    errorName,
                    errorCategory,
                    stackFrameCount,
                    message: `${errorName}:${errorCategory}`,
                    ring: 'page',
                    dedupExtra: `${errorName}|${errorCategory}`
                });
            } catch {
                // passive listener must never throw
            }
        };

        const onConsole = (msg) => {
            try {
                if (detached || !msg) return;
                const type = typeof msg.type === 'function' ? safeToString(msg.type()).toLowerCase() : '';
                if (type !== 'error') return;
                const urlInfo = safePageUrlInfo();
                if (!urlInfo) return;
                const rawText = typeof msg.text === 'function' ? safeToString(msg.text()) : '';
                if (!rawText.trim()) return;
                const errorCategory = classifyBrowserErrorCategory('', rawText, 'console_error');

                // Fixed allowlisted category only — never persist or emit arbitrary console text
                recordBrowserEvent('console_error', {
                    level: 'warn',
                    urlInfo,
                    errorCategory,
                    message: `console_error:${errorCategory}`,
                    ring: 'page',
                    dedupExtra: errorCategory
                });
            } catch {
                // passive listener must never throw
            }
        };

        const onCrash = () => {
            try {
                if (detached) return;
                const urlInfo = safePageUrlInfo() || { origin: '', host: '', pathname: '', sanitized: '' };
                recordBrowserEvent('page_crash', {
                    level: 'error',
                    urlInfo,
                    message: 'Browser page process crashed',
                    ring: 'page',
                    dedupExtra: 'crash'
                });
            } catch {
                // passive listener must never throw
            }
        };

        const onPopup = popup => {
            try {
                const source = safePageUrlInfo();
                if (!/^https?:\/\//.test(source?.origin)) return;
                const target = sanitizeTelemetryUrl(popup?.url?.());
                recordPopup('opened', new URL(source.origin).hostname,
                    /^https?:\/\//.test(target.origin) ? new URL(target.origin).hostname : '');
            } catch { /* closing pages can disappear before the event is handled */ }
        };
        const detachPage = () => {
            detachCallbacks.delete(detachPage);
            const off = typeof page.off === 'function'
                ? page.off.bind(page)
                : (typeof page.removeListener === 'function' ? page.removeListener.bind(page) : null);
            if (!off) return;
            try { off('requestfailed', onRequestFailed); } catch {}
            try { off('response', onResponse); } catch {}
            try { off('pageerror', onPageError); } catch {}
            try { off('console', onConsole); } catch {}
            try { off('crash', onCrash); } catch {}
            try { off('popup', onPopup); } catch {}
            try { off('close', detachPage); } catch {}
        };

        page.on('requestfailed', onRequestFailed);
        page.on('response', onResponse);
        page.on('pageerror', onPageError);
        page.on('console', onConsole);
        page.on('crash', onCrash);
        page.on('popup', onPopup);
        if (typeof page.once === 'function') {
            page.once('close', detachPage);
        } else {
            page.on('close', detachPage);
        }
        detachCallbacks.add(detachPage);
    }

    /**
     * Attaches PURE PASSIVE listeners to a Playwright BrowserContext and its pages.
     * NEVER calls addInitScript(), NEVER registers content_scripts, NEVER mutates pages.
     */
    function attachPwContext(pwContext) {
        if (detached || !pwContext || typeof pwContext.on !== 'function') return false;

        if (!attachedContexts.has(pwContext)) {
            attachedContexts.add(pwContext);

            const onNewPage = (page) => {
                try {
                    attachSinglePage(page);
                } catch {
                    // ignore
                }
            };

            const detachCtx = () => {
                detachCallbacks.delete(detachCtx);
                const off = typeof pwContext.off === 'function'
                    ? pwContext.off.bind(pwContext)
                    : (typeof pwContext.removeListener === 'function' ? pwContext.removeListener.bind(pwContext) : null);
                if (!off) return;
                try { off('page', onNewPage); } catch {}
                try { off('close', detachCtx); } catch {}
            };

            pwContext.on('page', onNewPage);
            if (typeof pwContext.once === 'function') {
                pwContext.once('close', detachCtx);
            }
            detachCallbacks.add(detachCtx);
        }

        // Attach to all currently open pages (WeakSet prevents duplicates)
        try {
            const pages = typeof pwContext.pages === 'function' ? pwContext.pages() : [];
            for (const page of pages) {
                attachSinglePage(page);
            }
        } catch {
            // ignore
        }

        return true;
    }

    async function pickActiveWebPage(pwContext, {
        budgetMs = DEFAULT_PICK_PAGE_BUDGET_MS,
        concurrency = MAX_FOCUS_PROBE_CONCURRENCY
    } = {}) {
        if (!pwContext || typeof pwContext.pages !== 'function') return null;
        let pages = [];
        try {
            pages = pwContext.pages() || [];
        } catch {
            return null;
        }
        const candidates = pages.filter((p) => {
            if (!p) return false;
            try {
                if (typeof p.isClosed === 'function' && p.isClosed()) return false;
                const url = typeof p.url === 'function' ? p.url() : '';
                return !isInternalTelemetryUrl(url);
            } catch {
                return false;
            }
        });
        if (candidates.length === 0) return null;
        if (candidates.length === 1) return candidates[0];

        // Probe most-recently-opened tabs first with bounded concurrency and a strict total time budget
        // so hung tabs can never exhaust the HUD RPC timeout.
        const probeList = candidates.slice(-MAX_FOCUS_PROBE_TABS).reverse();
        const parsedBudget = safeToNumber(budgetMs);
        const totalBudgetMs = Number.isFinite(parsedBudget) && parsedBudget > 0
            ? Math.min(3_000, Math.max(40, parsedBudget))
            : DEFAULT_PICK_PAGE_BUDGET_MS;
        const batchSize = Number.isInteger(concurrency) && concurrency > 0
            ? Math.min(8, concurrency)
            : MAX_FOCUS_PROBE_CONCURRENCY;
        const perProbeCapMs = Math.min(450, Math.max(30, Math.floor(totalBudgetMs / 2)));
        const deadline = Date.now() + totalBudgetMs;

        let bestVisibleFocused = null;
        let bestVisible = null;

        for (let i = 0; i < probeList.length; i += batchSize) {
            const remaining = deadline - Date.now();
            if (remaining <= 0) break;
            const batch = probeList.slice(i, i + batchSize);
            const probeTimeout = Math.max(20, Math.min(perProbeCapMs, remaining));
            const results = await Promise.all(
                batch.map((page) => {
                    if (typeof page.evaluate !== 'function') {
                        return Promise.resolve({ page, state: null });
                    }
                    return withTimeout(page.evaluate(readOnlyPageFocusProbe), probeTimeout, 'focus_probe_timeout')
                        .then((state) => ({ page, state }))
                        .catch(() => ({ page, state: null }));
                })
            );
            for (const { page, state } of results) {
                if (state?.visibilityState === 'visible') {
                    if (!bestVisible) bestVisible = page;
                    if (state.hasFocus && !bestVisibleFocused) {
                        bestVisibleFocused = page;
                    }
                }
            }
            if (bestVisibleFocused) break;
        }
        return bestVisibleFocused || bestVisible || candidates[candidates.length - 1];
    }

    /**
     * ON-DEMAND strictly read-only diagnostic snapshot of the active web page,
     * combined with bounded ring buffers and extraContext (< 64 KB).
     */
    async function captureActivePageDiagnostic(pwContext, extraContext = {}) {
        const safeExtra = extraContext && typeof extraContext === 'object' ? extraContext : {};
        const parsedEvalTimeout = safeToNumber(safeExtra.timeoutMs);
        const evalTimeoutMs = Number.isFinite(parsedEvalTimeout) && parsedEvalTimeout > 0
            ? Math.min(15_000, Math.max(50, parsedEvalTimeout))
            : DEFAULT_DIAGNOSTIC_TIMEOUT_MS;
        const parsedPickBudget = safeToNumber(safeExtra.pickPageBudgetMs);
        const pickBudgetMs = Number.isFinite(parsedPickBudget) && parsedPickBudget > 0
            ? parsedPickBudget
            : Math.min(DEFAULT_PICK_PAGE_BUDGET_MS, Math.max(150, Math.floor(evalTimeoutMs * 0.4)));

        const page = await pickActiveWebPage(pwContext, { budgetMs: pickBudgetMs });
        if (!page) {
            return {
                ok: false,
                code: 'no_web_page',
                error: 'No active web page open',
                snapshot: null,
                summary: null
            };
        }

        let rawDom;
        try {
            if (typeof page.evaluate !== 'function') {
                throw new Error('page.evaluate unavailable');
            }
            rawDom = await withTimeout(
                page.evaluate(readOnlyDomDiagnosticProbe),
                evalTimeoutMs,
                'diagnostic_timeout'
            );
        } catch (err) {
            if (err?.code === 'diagnostic_timeout') {
                return {
                    ok: false,
                    code: 'diagnostic_timeout',
                    error: `Page diagnostic timed out after ${evalTimeoutMs}ms`,
                    snapshot: null,
                    summary: null
                };
            }
            return {
                ok: false,
                code: 'diagnostic_eval_failed',
                error: sanitizeTelemetryText(err?.message || safeToString(err) || 'evaluate failed', 200) || 'evaluate failed',
                snapshot: null,
                summary: null
            };
        }

        const fallbackUrl = (() => {
            try { return typeof page.url === 'function' ? page.url() : ''; } catch { return ''; }
        })();
        const dom = sanitizeDomDiagnosticResult(rawDom, fallbackUrl);

        const occludedCount = dom.interactiveButtons.filter((b) => b.occluded).length;
        const disabledCount = dom.interactiveButtons.filter((b) => b.disabled || b.ariaDisabled).length;
        const hasChallenge = Boolean(dom.challengeSignals.hasCloudflareChallenge || dom.challengeSignals.hasTurnstile);
        const hasGoogleOneTap = Boolean(dom.challengeSignals.hasGoogleOneTap);

        const summary = {
            occludedCount,
            disabledCount,
            hasChallenge,
            hasGoogleOneTap,
            netErrorCount: recentBrowserNetErrors.length,
            pageErrorCount: recentPageErrors.length,
            netAnomalyCount: recentNetAnomalies.filter((a) => !a.expectedIpv6Probe).length,
            urlHost: dom.page.host || ''
        };

        const safeRecentNetdLines = Array.isArray(safeExtra.recentNetdLines)
            ? safeExtra.recentNetdLines.slice(-cap).map((l) => sanitizeTelemetryText(l, 260)).filter(Boolean)
            : [];
        const safeVpnEffective = safeExtra.vpnEffective
            ? sanitizeStructuredValue(safeExtra.vpnEffective)
            : null;
        const safeSelfAudit = safeExtra.selfAudit
            ? sanitizeStructuredValue(safeExtra.selfAudit)
            : null;
        const safeSource = sanitizeTelemetryText(safeExtra.source || 'hud', 40) || 'hud';

        // Include any additional non-sensitive extraContext keys cleanly without prototype pollution
        const knownExtraKeys = new Set(['vpnEffective', 'selfAudit', 'recentNetdLines', 'source', 'timeoutMs', 'pickPageBudgetMs']);
        const remainingExtra = {};
        let extraKeys = [];
        try {
            extraKeys = Object.keys(safeExtra);
        } catch {
            extraKeys = [];
        }
        for (const k of extraKeys) {
            if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
            if (knownExtraKeys.has(k) || SENSITIVE_KEY_RE.test(k)) continue;
            let cleanExtraVal;
            try {
                cleanExtraVal = sanitizeStructuredValue(safeExtra[k]);
            } catch {
                cleanExtraVal = '[unserializable]';
            }
            Object.defineProperty(remainingExtra, k, {
                value: cleanExtraVal,
                enumerable: true,
                writable: true,
                configurable: true
            });
        }

        const snapshot = {
            capturedAt: safeIsoTimestamp(getNow()),
            source: safeSource,
            profileId: cleanProfileId,
            profileName: cleanProfileName,
            browserSessionId,
            proxy: currentProxySummary,
            summary,
            page: dom.page,
            iframes: dom.iframes,
            challengeSignals: dom.challengeSignals,
            interactiveButtons: dom.interactiveButtons,
            fixedOverlays: dom.fixedOverlays,
            recentNetAnomalies: recentNetAnomalies.slice(),
            recentBrowserNetErrors: recentBrowserNetErrors.slice(),
            recentPageErrors: recentPageErrors.slice(),
            recentPopups: recentPopups.slice(),
            recentNetdLines: safeRecentNetdLines,
            vpnEffective: safeVpnEffective,
            selfAudit: safeSelfAudit,
            ...(Object.keys(remainingExtra).length > 0 ? { extraContext: remainingExtra } : {}),
            truncated: false,
            payloadBytes: 0
        };

        enforceSnapshotSizeCap(snapshot, MAX_DIAGNOSTIC_PAYLOAD_BYTES);

        return {
            ok: true,
            snapshot,
            summary
        };
    }

    function detach() {
        detached = true;
        for (const fn of [...detachCallbacks]) {
            try { fn(); } catch {}
        }
        detachCallbacks.clear();
        burstBuckets.clear();
        emittedTimestamps.length = 0;
    }

    function setProxySummary(nextProxySummary) {
        currentProxySummary = sanitizeProxySummary(nextProxySummary);
    }

    function getAnomalyCounts() {
        return {
            netAnomalies: counts.netAnomalies,
            netAnomalyNoise: counts.netAnomalyNoise,
            browserNetErrors: counts.browserNetErrors,
            pageErrors: counts.pageErrors,
            rateLimited: counts.rateLimited,
            total: counts.netAnomalies + counts.browserNetErrors + counts.pageErrors
        };
    }

    function getRecentBuffers() {
        return {
            recentNetAnomalies: recentNetAnomalies.slice(),
            recentBrowserNetErrors: recentBrowserNetErrors.slice(),
            recentPageErrors: recentPageErrors.slice(),
            recentPopups: recentPopups.slice()
        };
    }

    return {
        recordNetAnomaly,
        recordNativePopup,
        getPopupCounts: () => ({ ...popupCounts }),
        attachPwContext,
        captureActivePageDiagnostic,
        detach,
        setProxySummary,
        getAnomalyCounts,
        getRecentBuffers
    };
}
