// SPDX-License-Identifier: AGPL-3.0-or-later
// Multi-source IP reputation, purity, blacklist, leak & split-routing analyzer.
// Integrates:
//   1. IPPure      (https://ippure.com      -> https://my.ippure.com/v1/info)
//   2. Ping0       (https://ping0.cc        -> https://ping0.cc/geo + /ip/<ip>)
//   3. Scamalytics (https://scamalytics.com -> https://scamalytics.com/ip/<ip>)
//   4. Spamhaus    (https://spamhaus.org    -> zen.spamhaus.org via Quad9 DNS / DoH)
//   5. Whoer       (https://whoer.net       -> https://whoer.net/resolve + leak audit)
//   6. ip.skk.moe  (https://ip.skk.moe      -> /cdn-cgi/trace + Google 204 + split-routing)

import { spawn } from 'child_process';
import dns from 'dns';
import net from 'net';

export const IP_REPUTATION_SCHEMA_VERSION = 2;
const DEFAULT_CACHE_TTL_MS = 15 * 60 * 1000;
const DEFAULT_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const reputationCache = new Map();

function clampScore(value, fallback = null) {
    const n = Number(value);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(0, Math.min(100, Math.round(n)));
}

function escapeCurlConfigString(value) {
    return String(value ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]/g, '');
}

function formatHostPort(host, port) {
    const cleanHost = String(host || '').trim().replace(/^\[|\]$/g, '');
    const bracketed = cleanHost.includes(':') ? `[${cleanHost}]` : cleanHost;
    return `${bracketed}:${port}`;
}

function parseStrictIpv4Octets(ipStr) {
    const s = String(ipStr || '').trim();
    if (!net.isIPv4(s)) return null;
    const parts = s.split('.').map((n) => Number.parseInt(n, 10));
    return parts.length === 4 && parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) ? parts : null;
}

function isPrivateOrLoopbackIpv4Octets(octets) {
    if (!octets || octets.length !== 4) return false;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // RFC 6598 CGNAT
    if (a === 169 && b === 254) return true;           // RFC 3927 link-local
    if (a === 172 && b >= 16 && b <= 31) return true;  // RFC 1918
    if (a === 192 && b === 168) return true;           // RFC 1918
    if (a >= 224) return true;                         // Multicast / reserved / broadcast
    return false;
}

function expandIpv6Words(ipStr) {
    const cleaned = String(ipStr || '').trim().replace(/^\[|\]$/g, '').split('%')[0];
    if (!net.isIPv6(cleaned)) return null;
    let normalized = cleaned.toLowerCase();
    const lastColon = normalized.lastIndexOf(':');
    if (lastColon !== -1 && normalized.slice(lastColon + 1).includes('.')) {
        const v4 = parseStrictIpv4Octets(normalized.slice(lastColon + 1));
        if (!v4) return null;
        const hi = ((v4[0] << 8) | v4[1]).toString(16);
        const lo = ((v4[2] << 8) | v4[3]).toString(16);
        normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
    }
    const halves = normalized.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
    if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;
    const words = [...left, ...Array(missing).fill('0'), ...right].map((w) => Number.parseInt(w, 16));
    return words.length === 8 && words.every((n) => Number.isInteger(n) && n >= 0 && n <= 0xffff) ? words : null;
}

function normalizeIpForCompare(ip) {
    const trimmed = String(ip || '').trim().replace(/^\[|\]$/g, '');
    const v4 = parseStrictIpv4Octets(trimmed);
    if (v4) return v4.join('.');
    const v6 = expandIpv6Words(trimmed);
    if (v6) return v6.map((w) => w.toString(16).padStart(4, '0')).join(':');
    return trimmed.toLowerCase();
}

function isPrivateOrLoopbackExitIp(ip) {
    const trimmed = String(ip || '').trim().replace(/^\[|\]$/g, '');
    if (!trimmed) return false;
    const v4 = parseStrictIpv4Octets(trimmed);
    if (v4) return isPrivateOrLoopbackIpv4Octets(v4);
    const w = expandIpv6Words(trimmed);
    if (!w) return false;
    const allZeroPrefix = w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0;
    if (allZeroPrefix && w[5] === 0 && w[6] === 0 && (w[7] === 0 || w[7] === 1)) return true;
    if ((w[0] & 0xfe00) === 0xfc00) return true;
    if ((w[0] & 0xffc0) === 0xfe80) return true;
    if ((w[0] & 0xff00) === 0xff00) return true;
    if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) return true;
    if (allZeroPrefix && (w[5] === 0xffff || w[5] === 0)) {
        return isPrivateOrLoopbackIpv4Octets([w[6] >> 8, w[6] & 0xff, w[7] >> 8, w[7] & 0xff]);
    }
    if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0xffff && w[5] === 0) {
        return isPrivateOrLoopbackIpv4Octets([w[6] >> 8, w[6] & 0xff, w[7] >> 8, w[7] & 0xff]);
    }
    if (w[0] === 0x0064 && w[1] === 0xff9b && ((w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) || w[2] === 0x0001)) {
        return isPrivateOrLoopbackIpv4Octets([w[6] >> 8, w[6] & 0xff, w[7] >> 8, w[7] & 0xff]);
    }
    if (w[0] === 0x2002) {
        return isPrivateOrLoopbackIpv4Octets([w[1] >> 8, w[1] & 0xff, w[2] >> 8, w[2] & 0xff]);
    }
    return false;
}

export function isChallengeHtml(body, statusCode = 200, headersRaw = '') {
    const text = String(body || '');
    const headers = String(headersRaw || '').toLowerCase();
    if (headers.includes('cf-mitigated: challenge')) return true;
    if (statusCode === 403 || statusCode === 503) {
        if (/just a moment|cf-turnstile|captcha-element|challenges\.cloudflare\.com|captcha\s*\|\s*sukka|aliyuncaptchaconfig/i.test(text)) {
            return true;
        }
    }
    const hasRealPing0ActiveBar = /class=["'][^"']*\briskcurrent\b[^"']*["'][^>]*>[\s\S]{0,200}?<span[^>]*class=["'][^"']*\bvalue\b[^"']*["'][^>]*>\s*\d{1,3}\s*%/i.test(text);
    if (!hasRealPing0ActiveBar && /cf-turnstile|captcha-element|challenges\.cloudflare\.com\/turnstile|aliyuncaptchaconfig|<title>\s*Just a moment\.\.\.\s*<\/title>/i.test(text)) {
        return true;
    }
    return false;
}

/**
 * Execute an HTTP GET request via curl, optionally routed through a parsed proxy.
 * Uses curl `--config -` on stdin so credentials never appear in `ps` args.
 */
/**
 * Build the `curl --config -` line list for a single GET.
 * Exported so unit tests can assert header/cookie assembly without spawning curl.
 */
export function buildCurlConfigLines(url, {
    proxy = null,
    timeoutSec = 7,
    userAgent = DEFAULT_UA,
    includeStatus = true,
    cookie = null,
    extraHeaders = null
} = {}) {
    const cfgLines = [
        'silent',
        'show-error',
        'location',
        `connect-timeout = "${Math.max(2, Math.min(5, Math.ceil((Number(timeoutSec) || 7) * 0.6)))}"`,
        `max-time = "${Math.max(2, Math.min(20, Number(timeoutSec) || 7))}"`,
        `user-agent = "${escapeCurlConfigString(userAgent)}"`,
        `url = "${escapeCurlConfigString(url)}"`
    ];
    if (cookie) {
        const cookieText = typeof cookie === 'string'
            ? cookie
            : Object.entries(cookie).map(([k, v]) => `${k}=${v}`).join('; ');
        if (cookieText) cfgLines.push(`header = "Cookie: ${escapeCurlConfigString(cookieText)}"`);
    }
    if (extraHeaders && typeof extraHeaders === 'object') {
        for (const [name, value] of Object.entries(extraHeaders)) {
            if (value === null || value === undefined) continue;
            cfgLines.push(`header = "${escapeCurlConfigString(`${name}: ${value}`)}"`);
        }
    }
    if (proxy && proxy.host && proxy.port && proxy.kind !== 'wireguard') {
        const hostPort = formatHostPort(proxy.host, proxy.port);
        const proto = String(proxy.kind || 'socks5').trim().toLowerCase();
        if (proto === 'socks5' || proto === 'socks5h' || proto === 'auto') {
            cfgLines.push(`socks5-hostname = "${escapeCurlConfigString(hostPort)}"`);
        } else if (proto === 'https') {
            cfgLines.push(`proxy = "${escapeCurlConfigString(`https://${hostPort}`)}"`);
        } else {
            cfgLines.push(`proxy = "${escapeCurlConfigString(`http://${hostPort}`)}"`);
        }
        if (proxy.username || proxy.password) {
            cfgLines.push(`proxy-user = "${escapeCurlConfigString(`${proxy.username || ''}:${proxy.password || ''}`)}"`);
        }
    }
    if (includeStatus) cfgLines.push('dump-header = "-"');
    return cfgLines;
}

export function curlFetchText(url, { proxy = null, timeoutSec = 7, maxBytes = 256 * 1024, userAgent = DEFAULT_UA, includeStatus = true, cookie = null, extraHeaders = null } = {}) {
    return new Promise((resolve) => {
        const started = Date.now();
        const cfgLines = buildCurlConfigLines(url, { proxy, timeoutSec, userAgent, includeStatus, cookie, extraHeaders });
        const args = ['--config', '-'];
        const child = spawn('curl', args, { stdio: ['pipe', 'pipe', 'pipe'] });
        const chunks = [];
        let totalBytes = 0;
        let errText = '';
        child.stdout.on('data', (chunk) => {
            if (totalBytes < maxBytes) {
                const remain = maxBytes - totalBytes;
                chunks.push(chunk.length > remain ? chunk.subarray(0, remain) : chunk);
                totalBytes += Math.min(chunk.length, remain);
            }
        });
        child.stderr.on('data', (d) => {
            if (errText.length < 400) errText += String(d);
        });
        child.on('error', (err) => {
            resolve({ ok: false, status: 0, headers: '', body: '', error: err.message, ms: Date.now() - started });
        });
        child.on('close', (code) => {
            const ms = Date.now() - started;
            const raw = Buffer.concat(chunks).toString('utf8');
            if (!includeStatus) {
                resolve({ ok: code === 0, status: code === 0 ? 200 : 0, headers: '', body: raw, error: code === 0 ? null : (errText.trim() || `curl exit ${code}`), ms });
                return;
            }
            // Split HTTP headers (may have proxy CONNECT + redirect blocks) from final body
            let headers = '';
            let body = raw;
            let status = 0;
            const sepRe = /\r?\n\r?\n/g;
            let lastHeaderEnd = 0;
            let cursor = 0;
            while (cursor < raw.length && /^HTTP\/\d(?:\.\d)?\s+\d{3}/i.test(raw.slice(cursor))) {
                sepRe.lastIndex = cursor;
                const match = sepRe.exec(raw);
                if (!match) break;
                const block = raw.slice(cursor, match.index);
                headers += (headers ? '\n\n' : '') + block;
                const statusMatch = block.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/i);
                if (statusMatch) status = Number.parseInt(statusMatch[1], 10);
                cursor = match.index + match[0].length;
                lastHeaderEnd = cursor;
            }
            body = raw.slice(lastHeaderEnd);
            resolve({
                ok: code === 0 && status > 0,
                status,
                headers,
                body,
                error: code === 0 ? null : (errText.trim() || `curl exit ${code}`),
                ms
            });
        });
        try {
            child.stdin.end(cfgLines.join('\n') + '\n');
        } catch (err) {
            resolve({ ok: false, status: 0, headers: '', body: '', error: err.message, ms: Date.now() - started });
        }
    });
}

// ---------------------------------------------------------------------------
// 1. IPPure parser & probe (https://my.ippure.com/v1/info)
// ---------------------------------------------------------------------------

export function parseIpPureResponse(body, ms = null) {
    let data = null;
    try {
        data = typeof body === 'string' ? JSON.parse(body) : body;
    } catch {
        return null;
    }
    if (!data || typeof data !== 'object' || !data.ip) return null;
    const fraudScore = clampScore(data.fraudScore, null);
    const purityScore = fraudScore !== null ? clampScore(100 - fraudScore, null) : null;
    const isResidential = typeof data.isResidential === 'boolean' ? data.isResidential : null;
    const isBroadcast = typeof data.isBroadcast === 'boolean' ? data.isBroadcast : null;
    const isNative = isBroadcast === null ? null : !isBroadcast;
    const typeLabelZh = isResidential === true ? '住宅IP' : isResidential === false ? '机房/非住宅' : '类型未知';
    const nativeLabelZh = isNative === true ? '原生IP' : isNative === false ? '广播IP' : '原生未知';
    const typeLabelEn = isResidential === true ? 'Residential' : isResidential === false ? 'Datacenter/Non-Res' : 'Unknown type';
    const nativeLabelEn = isNative === true ? 'Native' : isNative === false ? 'Broadcast' : 'Unknown origin';
    const scorePartZh = fraudScore !== null ? `风险 ${fraudScore}/100 (纯净度 ${purityScore})` : '无评分';
    const scorePartEn = fraudScore !== null ? `Risk ${fraudScore}/100 (Purity ${purityScore})` : 'No score';
    return {
        id: 'ippure',
        name: 'IPPure',
        url: 'https://ippure.com/',
        status: 'ok',
        score: purityScore,
        riskScore: fraudScore,
        summaryZh: `${scorePartZh} · ${typeLabelZh} · ${nativeLabelZh}`,
        summaryEn: `${scorePartEn} · ${typeLabelEn} · ${nativeLabelEn}`,
        ms,
        details: {
            ip: String(data.ip),
            asn: data.asn ?? null,
            org: data.asOrganization || null,
            countryCode: data.countryCode || null,
            city: data.city || null,
            timezone: data.timezone || null,
            fraudScore,
            purityScore,
            isResidential,
            isBroadcast,
            isNative
        }
    };
}

export async function probeIpPure({ proxy = null, fetchFn = curlFetchText, timeoutSec = 7 } = {}) {
    const res = await fetchFn('https://my.ippure.com/v1/info', { proxy, timeoutSec });
    if (!res.ok) {
        return {
            id: 'ippure',
            name: 'IPPure',
            url: 'https://ippure.com/',
            status: 'error',
            score: null,
            riskScore: null,
            summaryZh: `检测失败 (${res.error || `HTTP ${res.status}`})`,
            summaryEn: `Failed (${res.error || `HTTP ${res.status}`})`,
            ms: res.ms ?? null,
            details: { error: res.error || `HTTP ${res.status}` }
        };
    }
    if (isChallengeHtml(res.body, res.status, res.headers)) {
        return {
            id: 'ippure',
            name: 'IPPure',
            url: 'https://ippure.com/',
            status: 'challenge',
            score: null,
            riskScore: null,
            summaryZh: '触发人机验证，请在浏览器内打开 IPPure 查看',
            summaryEn: 'Challenge gated; open IPPure in browser',
            ms: res.ms ?? null,
            details: { challenge: true }
        };
    }
    const parsed = parseIpPureResponse(res.body, res.ms ?? null);
    if (!parsed) {
        return {
            id: 'ippure',
            name: 'IPPure',
            url: 'https://ippure.com/',
            status: 'error',
            score: null,
            riskScore: null,
            summaryZh: `返回格式无法解析 (HTTP ${res.status})`,
            summaryEn: `Unparseable response (HTTP ${res.status})`,
            ms: res.ms ?? null,
            details: { status: res.status }
        };
    }
    return parsed;
}

// ---------------------------------------------------------------------------
// 2. Ping0 parser & probe (https://ping0.cc/geo + https://ping0.cc/ip/<ip>)
// ---------------------------------------------------------------------------

export function parsePing0Geo(body) {
    const lines = String(body || '')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
    if (lines.length === 0 || !net.isIP(lines[0])) return null;
    return {
        ip: lines[0],
        location: lines[1] || null,
        asn: lines[2] || null,
        org: lines[3] || null
    };
}

export function parsePing0DetailHtml(body) {
    const html = String(body || '');
    if (!html.trim()) {
        return { challenge: false, parsed: false };
    }
    if (isChallengeHtml(html, 200)) {
        return { challenge: true };
    }
    // Strip non-content blocks (<head>/<title>/<style>/<script>/HTML comments, including unclosed blocks on truncation)
    const cleanedHtml = html
        .replace(/<!--[\s\S]*?(?:-->|$)/g, '')
        .replace(/<(?:script|style|title|head)\b[^>]*>[\s\S]*?(?:<\/(?:script|style|title|head)>|$)/gi, '');
    // Strip explanatory tooltip/inline-CSS attributes (including unclosed attributes at truncation boundary)
    const stripped = cleanedHtml
        .replace(/\b(?:title|style|alt|placeholder)=(?:"[^"]*"|'[^']*')/gi, '')
        .replace(/\b(?:title|style|alt|placeholder)=(?:"[^"]*$|'[^']*$)/gi, '');
    const hasRiskBarContainer = /class=["'][^"']*\b(?:riskbar|riskitem)\b/i.test(cleanedHtml);

    // 1. Prefer Ping0's exact active risk bar DOM: <div class="riskitem riskcurrent"...><span class="value">8%</span><span class="lab"> 极度纯净</span></div>
    let riskPercent = null;
    let riskLabel = null;
    const riskCurMatch = cleanedHtml.match(/class=["'][^"']*\briskcurrent\b[^"']*["'][^>]*>[\s\S]{0,200}?<span[^>]*class=["'][^"']*\bvalue\b[^"']*["'][^>]*>\s*(\d{1,3})\s*%(?:[\s\S]{0,120}?<span[^>]*class=["'][^"']*\blab\b[^"']*["'][^>]*>([^<]+)<\/span>)?/i);
    if (riskCurMatch) {
        riskPercent = clampScore(riskCurMatch[1], null);
        if (riskCurMatch[2]) riskLabel = riskCurMatch[2].trim();
    } else if (!hasRiskBarContainer) {
        // Fallback ONLY for compact/test snippets that do not contain a partial/truncated .riskbar legend
        const pctMatch =
            stripped.match(/(?:风控值|风险值|risk)[\s\S]{0,180}?(\d{1,3})\s*%/i) ||
            stripped.match(/class=["'][^"']*\bvalue\b[^"']*["'][^>]*>\s*(\d{1,3})\s*%/i);
        if (pctMatch) {
            riskPercent = clampScore(pctMatch[1], null);
        }
    }

    // 2. Parse actual badge spans (avoiding title="..." FAQ tooltips which mention all keywords)
    const strippedForBadges = stripped;
    let ipType = null;
    const typeSpanMatch = strippedForBadges.match(/<span[^>]*class=["'][^"']*\blabel\b[^"']*["'][^>]*>\s*(家庭宽带\s*IP|家宽|住宅\s*IP|IDC\s*机房\s*IP|IDC\s*机房|机房\s*IP|商业宽带\s*IP|移动[^<]{0,12}IP)\s*<\/span>/i);
    if (typeSpanMatch) {
        const t = typeSpanMatch[1];
        if (/家庭宽带|家宽|住宅/i.test(t)) ipType = 'residential';
        else if (/IDC|机房/i.test(t)) ipType = 'datacenter';
        else if (/商业/i.test(t)) ipType = 'business';
        else if (/移动/i.test(t)) ipType = 'mobile';
    } else if (!hasRiskBarContainer) {
        if (/家庭宽带|家宽|住宅\s*IP|Residential/i.test(strippedForBadges)) ipType = 'residential';
        else if (/IDC|机房|数据中心|Hosting|Datacenter/i.test(strippedForBadges)) ipType = 'datacenter';
        else if (/商业宽带|商业\s*IP|Business/i.test(strippedForBadges)) ipType = 'business';
        else if (/移动|蜂窝|Mobile/i.test(strippedForBadges)) ipType = 'mobile';
    }

    let isNative = null;
    const nativeSpanMatch = strippedForBadges.match(/<span[^>]*class=["'][^"']*\blabel\b[^"']*["'][^>]*>\s*(原生\s*IP|广播\s*IP|Native\s*IP|Broadcast\s*IP)\s*<\/span>/i);
    if (nativeSpanMatch) {
        isNative = /原生|Native/i.test(nativeSpanMatch[1]);
    } else if (!hasRiskBarContainer) {
        if (/原生\s*IP|Native\s*IP/i.test(strippedForBadges)) isNative = true;
        else if (/广播\s*IP|Broadcast\s*IP/i.test(strippedForBadges)) isNative = false;
    }

    const asnMatch = cleanedHtml.match(/https?:\/\/ping0\.cc\/as\/(AS\d+)/i);
    const asn = asnMatch ? asnMatch[1].toUpperCase() : null;

    const hasAnyMetric = riskPercent !== null || ipType !== null || isNative !== null;
    if (!hasAnyMetric) return { challenge: false, parsed: false };
    return {
        challenge: false,
        parsed: true,
        riskPercent,
        riskLabel,
        ipType,
        isNative,
        asn
    };
}

/**
 * Lazily obtain a browser-issued visitor session for ping0.cc.
 * Never throws: any failure degrades to "no session" so the probe keeps working.
 */
export async function acquirePing0Session({ ip = null, proxy = null, sessionFn = null } = {}) {
    // PING0_GATE=off disables the built-in browser collector; an injected sessionFn bypasses it (tests / DI).
    if (!sessionFn && String(process.env.PING0_GATE || '').trim().toLowerCase() === 'off') {
        return { ok: false, reason: 'disabled', ms: 0 };
    }
    const started = Date.now();
    try {
        const fn = sessionFn || (async (args) => {
            const mod = await import('./ping0-gate.mjs');
            return mod.ping0Session(args);
        });
        const session = await fn({ ip, proxy });
        const hasToken = typeof session?.token === 'string' && session.token.trim().length > 0;
        const hasDirectHtml = typeof session?.html === 'string'
            && session.html.trim().length > 0
            && !isChallengeHtml(session.html, 200, '');
        if (session && session.ok && (hasToken || hasDirectHtml)) {
            return hasToken ? session : { ...session, token: null };
        }
        return { ...(session || {}), ok: false, reason: session?.reason || 'no_cookie', ms: session?.ms ?? (Date.now() - started) };
    } catch (err) {
        return { ok: false, reason: 'launch_failed', error: err?.message || String(err), ms: Date.now() - started };
    }
}

function mapPing0GateReason(session, { retryGated = false } = {}) {
    const reason = String(session?.reason || '').toLowerCase();
    if (reason === 'timeout') return 'timeout';
    if (reason === 'disabled' || reason === 'cooldown' || reason === 'no_cookie') return 'token_required';
    if (session?.ok && session?.token) return retryGated ? 'token_rejected' : 'token_required';
    if (session?.ok && !session?.token) return 'token_required';
    return 'solver_failed';
}

export async function probePing0({ ip = null, proxy = null, fetchFn = curlFetchText, timeoutSec = 7, sessionFn = null } = {}) {
    const started = Date.now();
    const targetUrl = ip ? `https://ping0.cc/ip/${encodeURIComponent(ip)}` : 'https://ping0.cc/';
    let resolvedIp = ip && net.isIP(String(ip).trim()) ? String(ip).trim() : null;
    let geo = null;
    let geoRes = null;
    let geoIsSelf = false;

    // Only call /geo first if exit IP is still unknown; otherwise query /ip/<ip> directly to avoid double RTT & timeouts
    if (!resolvedIp) {
        geoRes = await fetchFn('https://ping0.cc/geo', { proxy, timeoutSec: Math.min(5, timeoutSec) });
        geo = geoRes.ok ? parsePing0Geo(geoRes.body) : null;
        geoIsSelf = true;
        if (geo?.ip) resolvedIp = geo.ip;
    }

    let detail = null;
    let detailRes = null;
    let session = null;
    let gateState = 'none';
    if (resolvedIp) {
        const detailUrl = `https://ping0.cc/ip/${encodeURIComponent(resolvedIp)}`;
        detailRes = await fetchFn(detailUrl, { proxy, timeoutSec: Math.min(6, timeoutSec) });
        if (detailRes.ok) {
            detail = isChallengeHtml(detailRes.body, detailRes.status, detailRes.headers)
                ? { challenge: true }
                : parsePing0DetailHtml(detailRes.body);
        }
        // Guide page: obtain the visitor session the site itself issues, then retry with the same UA + cookie.
        if (!detail?.parsed) {
            let retryGated = false;
            session = await acquirePing0Session({ ip: resolvedIp, proxy, sessionFn });
            if (session.ok && session.token) {
                const retryRes = await fetchFn(detailUrl, {
                    proxy,
                    timeoutSec: Math.min(6, timeoutSec),
                    userAgent: session.ua || undefined,
                    cookie: `token=${session.token}; tokentype=${session.tokentype || 'cf'}`
                });
                if (retryRes.ok) {
                    const retryDetail = isChallengeHtml(retryRes.body, retryRes.status, retryRes.headers)
                        ? { challenge: true }
                        : parsePing0DetailHtml(retryRes.body);
                    if (retryDetail?.challenge) retryGated = true;
                    if (retryDetail?.parsed) {
                        detailRes = retryRes;
                        detail = retryDetail;
                    } else if (!detail) {
                        detail = retryDetail;
                    }
                }
            }
            // Fallback to rendered target-IP DOM collected during this session solve when tokenless
            // OR when curl cookie replay encountered a challenge / transient network failure.
            if (!detail?.parsed && session.ok && typeof session.html === 'string' && session.html.trim().length > 0) {
                const fromHtml = isChallengeHtml(session.html, 200, '')
                    ? { challenge: true }
                    : parsePing0DetailHtml(session.html);
                if (fromHtml?.parsed) {
                    detail = fromHtml;
                } else if (!detail) {
                    detail = fromHtml;
                }
            }
            if (!detail?.parsed) gateState = mapPing0GateReason(session, { retryGated });
        }
        // Fallback to direct query for this public IP when proxy route to ping0.cc times out, fails, or hits the guide page
        if ((!detailRes.ok || !detail?.parsed) && proxy) {
            const directRes = await fetchFn(detailUrl, { proxy: null, timeoutSec: Math.min(6, timeoutSec) });
            if (directRes.ok) {
                const directDetail = isChallengeHtml(directRes.body, directRes.status, directRes.headers)
                    ? { challenge: true }
                    : parsePing0DetailHtml(directRes.body);
                if (directDetail?.parsed) {
                    detailRes = directRes;
                    detail = directDetail;
                    gateState = 'none';
                } else if (!detail) {
                    detail = directDetail;
                }
            }
        }
        // If the detail page stayed gated and we haven't queried /geo yet, fetch /geo via proxy for ASN/location
        if (!detail?.parsed && !geo) {
            geoRes = await fetchFn('https://ping0.cc/geo', { proxy, timeoutSec: Math.min(5, timeoutSec) });
            geo = geoRes.ok ? parsePing0Geo(geoRes.body) : null;
            geoIsSelf = true;
        }
    }

    const geoMatchesTarget = Boolean(
        geo && (!resolvedIp || normalizeIpForCompare(geo.ip) === normalizeIpForCompare(resolvedIp))
    );
    const matchedGeo = geoMatchesTarget ? geo : null;

    const totalMs = Date.now() - started;
    if (detail && detail.parsed) {
        const riskScore = detail.riskPercent;
        const score = riskScore !== null ? clampScore(100 - riskScore, null) : (detail.ipType === 'residential' ? 85 : detail.ipType === 'datacenter' ? 45 : null);
        const typeZh = detail.ipType === 'residential' ? '家庭宽带/住宅' : detail.ipType === 'datacenter' ? 'IDC机房' : detail.ipType === 'business' ? '商业宽带' : detail.ipType === 'mobile' ? '移动网络' : '属性未知';
        const typeEn = detail.ipType === 'residential' ? 'Residential' : detail.ipType === 'datacenter' ? 'Datacenter' : detail.ipType === 'business' ? 'Business' : detail.ipType === 'mobile' ? 'Mobile' : 'Unknown';
        const nativeZh = detail.isNative === true ? ' · 原生' : detail.isNative === false ? ' · 广播' : '';
        const nativeEn = detail.isNative === true ? ' · Native' : detail.isNative === false ? ' · Broadcast' : '';
        const riskZh = riskScore !== null ? `风控值 ${riskScore}%${detail.riskLabel ? ` (${detail.riskLabel})` : ''}` : '无风控百分比';
        const riskEn = riskScore !== null ? `Risk ${riskScore}%` : 'No risk %';
        return {
            id: 'ping0',
            name: 'Ping0',
            url: resolvedIp ? `https://ping0.cc/ip/${encodeURIComponent(resolvedIp)}` : targetUrl,
            status: 'ok',
            score,
            riskScore,
            summaryZh: `${riskZh} · ${typeZh}${nativeZh}`,
            summaryEn: `${riskEn} · ${typeEn}${nativeEn}`,
            ms: totalMs || null,
            details: {
                ...(matchedGeo || (resolvedIp ? { ip: resolvedIp } : {})),
                asn: detail.asn || matchedGeo?.asn || null,
                ipType: detail.ipType,
                isNative: detail.isNative,
                riskPercent: riskScore,
                riskLabel: detail.riskLabel || null,
                gate: 'none',
                challenge: false
            }
        };
    }

    if (geo) {
        const gated = Boolean(detail?.challenge) || gateState !== 'none';
        if (!geoMatchesTarget && resolvedIp) {
            return {
                id: 'ping0',
                name: 'Ping0',
                url: `https://ping0.cc/ip/${encodeURIComponent(resolvedIp)}`,
                status: gated ? 'partial' : 'error',
                score: null,
                riskScore: null,
                summaryZh: `${resolvedIp}${gated ? '（详情页需浏览器会话，已降级 /geo；当前出口与目标 IP 不同未复用出口 ASN）' : '（详情页未解析，/geo 仅返回当前出口）'}`,
                summaryEn: `${resolvedIp}${gated ? ' (visitor session required; degraded to /geo; self-exit differs from target IP)' : ' (detail unparsed; /geo reflects self-exit only)'}`,
                ms: totalMs || null,
                details: {
                    ip: resolvedIp,
                    location: null,
                    asn: null,
                    org: null,
                    selfExitIp: geo.ip,
                    gate: gated ? (gateState !== 'none' ? gateState : 'token_required') : 'none',
                    geoIsSelf: true,
                    challenge: gated
                }
            };
        }
        const asnPart = [geo.asn, geo.org].filter(Boolean).join(' ');
        return {
            id: 'ping0',
            name: 'Ping0',
            url: resolvedIp ? `https://ping0.cc/ip/${encodeURIComponent(resolvedIp)}` : targetUrl,
            status: gated ? 'partial' : 'ok',
            score: null,
            riskScore: null,
            summaryZh: `${geo.location || geo.ip}${asnPart ? ` · ${asnPart}` : ''}${gated ? '（详情页需浏览器会话，已降级 /geo）' : ''}`,
            summaryEn: `${geo.location || geo.ip}${asnPart ? ` · ${asnPart}` : ''}${gated ? ' (visitor session required; degraded to /geo)' : ''}`,
            ms: totalMs || null,
            details: {
                ...geo,
                gate: gated ? (gateState !== 'none' ? gateState : 'token_required') : 'none',
                geoIsSelf: geoIsSelf || undefined,
                challenge: gated
            }
        };
    }

    const errMsg = detailRes?.error || geoRes?.error || `HTTP ${detailRes?.status || geoRes?.status || 0}`;
    return {
        id: 'ping0',
        name: 'Ping0',
        url: resolvedIp ? `https://ping0.cc/ip/${encodeURIComponent(resolvedIp)}` : targetUrl,
        status: detail?.challenge ? 'challenge' : 'error',
        score: null,
        riskScore: null,
        summaryZh: detail?.challenge ? '详情页需浏览器会话，请点链接在浏览器查看' : `检测失败 (${errMsg})`,
        summaryEn: detail?.challenge ? 'Visitor session required; open Ping0 in browser' : `Failed (${errMsg})`,
        ms: totalMs || null,
        details: {
            gate: detail?.challenge ? (gateState !== 'none' ? gateState : 'token_required') : 'none',
            challenge: Boolean(detail?.challenge),
            error: errMsg
        }
    };
}

// ---------------------------------------------------------------------------
// 3. Scamalytics parser & probe (https://scamalytics.com/ip/<ip>)
// ---------------------------------------------------------------------------

export function parseScamalyticsHtml(body, ip, ms = null) {
    const html = String(body || '');
    if (!html) return null;

    let fraudScore = null;
    let risk = null;
    let isBlacklistedExternal = null;

    // 1. Parse JSON preview inside <pre>...</pre>
    const preMatch = html.match(/<pre[^>]*>([\s\S]*?)<\/pre>/i);
    if (preMatch) {
        const pre = preMatch[1];
        const scoreM = pre.match(/"score"\s*:\s*"?(\d{1,3})"?/i);
        if (scoreM) fraudScore = clampScore(scoreM[1], null);
        const riskM = pre.match(/"risk"\s*:\s*"([^"]+)"/i);
        if (riskM) risk = riskM[1].trim().toLowerCase();
        const blM = pre.match(/"is_blacklisted_external"\s*:\s*(true|false)/i);
        if (blM) isBlacklistedExternal = blM[1].toLowerCase() === 'true';
    }
    // 2. Fallback to <div class="score">Fraud Score: N</div>
    if (fraudScore === null) {
        const divM = html.match(/Fraud\s+Score\s*:\s*(\d{1,3})/i);
        if (divM) fraudScore = clampScore(divM[1], null);
    }
    if (fraudScore === null) return null;

    const readFlag = (label) => {
        const re = new RegExp(`<th>\\s*${label}\\s*<\\/th>[\\s\\S]{0,120}?<div[^>]*class=["'][^"']*\\brisk\\b[^"']*["'][^>]*>([^<]*)<\\/div>`, 'i');
        const m = html.match(re);
        if (!m) return null;
        const v = m[1].trim().toLowerCase();
        if (v === 'yes') return true;
        if (v === 'no') return false;
        return null;
    };

    const flags = {
        vpn: readFlag('Anonymizing VPN'),
        tor: readFlag('Tor Exit Node'),
        server: readFlag('Server'),
        publicProxy: readFlag('Public Proxy'),
        webProxy: readFlag('Web Proxy'),
        searchRobot: readFlag('Search Engine Robot')
    };

    if (!risk) {
        risk = fraudScore >= 75 ? 'very high' : fraudScore >= 50 ? 'high' : fraudScore >= 25 ? 'medium' : 'low';
    }
    const riskZhMap = { low: '低风险', medium: '中风险', high: '高风险', 'very high': '极高风险' };
    const riskZh = riskZhMap[risk] || risk;
    const hitTagsZh = [];
    const hitTagsEn = [];
    if (flags.tor) { hitTagsZh.push('Tor'); hitTagsEn.push('Tor'); }
    if (flags.publicProxy || flags.webProxy) { hitTagsZh.push('公共代理'); hitTagsEn.push('Proxy'); }
    if (flags.vpn) { hitTagsZh.push('VPN'); hitTagsEn.push('VPN'); }
    if (flags.server) { hitTagsZh.push('机房服务器'); hitTagsEn.push('Server'); }
    if (isBlacklistedExternal) { hitTagsZh.push('外部黑名单'); hitTagsEn.push('Blacklisted'); }

    const purityScore = clampScore(100 - fraudScore, 0);
    return {
        id: 'scamalytics',
        name: 'Scamalytics',
        url: `https://scamalytics.com/ip/${encodeURIComponent(ip)}`,
        status: 'ok',
        score: purityScore,
        riskScore: fraudScore,
        summaryZh: `欺诈分 ${fraudScore}/100 (${riskZh})${hitTagsZh.length ? ` · ${hitTagsZh.join('/')}` : ''}`,
        summaryEn: `Fraud ${fraudScore}/100 (${risk})${hitTagsEn.length ? ` · ${hitTagsEn.join('/')}` : ''}`,
        ms,
        details: {
            ip,
            fraudScore,
            risk,
            isBlacklistedExternal,
            flags
        }
    };
}

export async function probeScamalytics({ ip, proxy = null, fetchFn = curlFetchText, timeoutSec = 8 } = {}) {
    if (!ip || !net.isIP(ip)) {
        return {
            id: 'scamalytics',
            name: 'Scamalytics',
            url: 'https://scamalytics.com/',
            status: 'error',
            score: null,
            riskScore: null,
            summaryZh: '缺少有效出口 IP',
            summaryEn: 'Missing valid exit IP',
            ms: null,
            details: { error: 'missing_ip' }
        };
    }
    const url = `https://scamalytics.com/ip/${encodeURIComponent(ip)}`;
    // Query via proxy first; if proxy fails or is blocked, fallback to direct public query for this IP
    let res = await fetchFn(url, { proxy, timeoutSec });
    if ((!res.ok || isChallengeHtml(res.body, res.status, res.headers)) && proxy) {
        const directRes = await fetchFn(url, { proxy: null, timeoutSec });
        if (directRes.ok && !isChallengeHtml(directRes.body, directRes.status, directRes.headers)) {
            res = directRes;
        }
    }
    if (!res.ok) {
        return {
            id: 'scamalytics',
            name: 'Scamalytics',
            url,
            status: 'error',
            score: null,
            riskScore: null,
            summaryZh: `查询失败 (${res.error || `HTTP ${res.status}`})`,
            summaryEn: `Query failed (${res.error || `HTTP ${res.status}`})`,
            ms: res.ms ?? null,
            details: { error: res.error || `HTTP ${res.status}` }
        };
    }
    if (isChallengeHtml(res.body, res.status, res.headers)) {
        return {
            id: 'scamalytics',
            name: 'Scamalytics',
            url,
            status: 'challenge',
            score: null,
            riskScore: null,
            summaryZh: '触发人机验证，请点链接查看',
            summaryEn: 'Challenge gated; open Scamalytics in browser',
            ms: res.ms ?? null,
            details: { challenge: true }
        };
    }
    const parsed = parseScamalyticsHtml(res.body, ip, res.ms ?? null);
    if (!parsed) {
        return {
            id: 'scamalytics',
            name: 'Scamalytics',
            url,
            status: 'error',
            score: null,
            riskScore: null,
            summaryZh: `未解析到欺诈分 (HTTP ${res.status})`,
            summaryEn: `Could not parse score (HTTP ${res.status})`,
            ms: res.ms ?? null,
            details: { status: res.status }
        };
    }
    return parsed;
}

// ---------------------------------------------------------------------------
// 4. Spamhaus DNSBL parser & probe (zen.spamhaus.org via Quad9 DNS / DoH)
// ---------------------------------------------------------------------------

export function decodeSpamhausRecords(records, ip, ms = null) {
    const url = `https://check.spamhaus.org/listed/?searchterm=${encodeURIComponent(ip)}`;
    const list = Array.isArray(records) ? records.map((r) => String(r).trim()).filter(Boolean) : [];
    const errorCodes = list.filter((r) => r.startsWith('127.255.255.'));
    if (errorCodes.length > 0 && list.length === errorCodes.length) {
        return {
            id: 'spamhaus',
            name: 'Spamhaus',
            url,
            status: 'error',
            score: null,
            riskScore: null,
            summaryZh: `DNSBL 查询受限 (${errorCodes.join(', ')})`,
            summaryEn: `DNSBL query restricted (${errorCodes.join(', ')})`,
            ms,
            details: { ip, codes: list, restricted: true }
        };
    }

    const hits = [];
    let hasPbl = false;
    let hasSevere = false;
    let hasSpam = false;

    for (const code of list) {
        if (code === '127.0.0.2') { hits.push('SBL'); hasSpam = true; }
        else if (code === '127.0.0.3') { hits.push('SBL-CSS'); hasSpam = true; }
        else if (code === '127.0.0.4' || code === '127.0.0.5' || code === '127.0.0.6' || code === '127.0.0.7') {
            if (!hits.includes('XBL')) hits.push('XBL');
            hasSevere = true;
        } else if (code === '127.0.0.9') {
            hits.push('DROP');
            hasSevere = true;
        } else if (code === '127.0.0.10' || code === '127.0.0.11') {
            hasPbl = true;
        }
    }

    const listed = hits.length > 0;
    const score = hasSevere ? 0 : hasSpam ? 15 : 100;
    const riskScore = 100 - score;

    let summaryZh;
    let summaryEn;
    if (listed) {
        summaryZh = `命中黑名单: ${hits.join(' / ')}${hasPbl ? ' (+PBL)' : ''}`;
        summaryEn = `Blacklisted: ${hits.join(' / ')}${hasPbl ? ' (+PBL)' : ''}`;
    } else if (hasPbl) {
        summaryZh = '未命中滥用黑名单（仅 PBL 住宅宽带策略段，属正常家宽特征）';
        summaryEn = 'Clean (PBL residential ISP range only, normal)';
    } else {
        summaryZh = '干净 · 未列入 Spamhaus ZEN 黑名单';
        summaryEn = 'Clean · Not listed on Spamhaus ZEN';
    }

    return {
        id: 'spamhaus',
        name: 'Spamhaus',
        url,
        status: 'ok',
        score,
        riskScore,
        summaryZh,
        summaryEn,
        ms,
        details: {
            ip,
            listed,
            hits,
            pblOnly: !listed && hasPbl,
            hasPbl,
            rawCodes: list
        }
    };
}

export async function querySpamhausZen(ip, { resolve4Fn = null, fetchFn = curlFetchText, timeoutMs = 5000 } = {}) {
    const started = Date.now();
    if (!ip || net.isIPv4(ip) !== true) {
        return {
            id: 'spamhaus',
            name: 'Spamhaus',
            url: ip ? `https://check.spamhaus.org/listed/?searchterm=${encodeURIComponent(ip)}` : 'https://check.spamhaus.org/',
            status: 'partial',
            score: null,
            riskScore: null,
            summaryZh: ip ? '仅支持 IPv4 DNSBL 实时查询，请点链接查 IPv6' : '缺少有效 IPv4',
            summaryEn: ip ? 'IPv4 DNSBL only; open link for IPv6' : 'Missing valid IPv4',
            ms: null,
            details: { ip: ip || null, ipv6Unsupported: Boolean(ip) }
        };
    }
    const reversed = ip.split('.').reverse().join('.');
    const queryHost = `${reversed}.zen.spamhaus.org`;

    if (resolve4Fn) {
        try {
            const addrs = await resolve4Fn(queryHost);
            return decodeSpamhausRecords(addrs, ip, Date.now() - started);
        } catch (err) {
            if (err && (err.code === 'ENOTFOUND' || err.code === 'ENODATA' || err.code === 'NXDOMAIN')) {
                return decodeSpamhausRecords([], ip, Date.now() - started);
            }
            return {
                id: 'spamhaus',
                name: 'Spamhaus',
                url: `https://check.spamhaus.org/listed/?searchterm=${encodeURIComponent(ip)}`,
                status: 'error',
                score: null,
                riskScore: null,
                summaryZh: `DNS 查询失败 (${err?.code || err?.message || 'error'})`,
                summaryEn: `DNS lookup failed (${err?.code || err?.message || 'error'})`,
                ms: Date.now() - started,
                details: { error: err?.code || err?.message || 'error' }
            };
        }
    }

    // Use Quad9 (9.9.9.9 / 149.112.112.112) which forwards Spamhaus ZEN cleanly
    const resolver = new dns.promises.Resolver({ timeout: timeoutMs, tries: 1 });
    resolver.setServers(['9.9.9.9', '149.112.112.112']);
    try {
        const addrs = await resolver.resolve4(queryHost);
        const decoded = decodeSpamhausRecords(addrs, ip, Date.now() - started);
        if (decoded.status === 'ok') return decoded;
    } catch (err) {
        if (err && (err.code === 'ENOTFOUND' || err.code === 'ENODATA')) {
            return decodeSpamhausRecords([], ip, Date.now() - started);
        }
        // Fallback to Quad9 DoH JSON endpoint when UDP/53 is firewalled
        const dohUrl = `https://dns.quad9.net:5053/dns-query?name=${encodeURIComponent(queryHost)}&type=A`;
        const dohRes = await fetchFn(dohUrl, { proxy: null, timeoutSec: 5 });
        if (dohRes.ok && dohRes.body.trim().startsWith('{')) {
            try {
                const j = JSON.parse(dohRes.body);
                if (j.Status === 3) {
                    return decodeSpamhausRecords([], ip, Date.now() - started);
                }
                const answers = Array.isArray(j.Answer) ? j.Answer.map((a) => a.data).filter(Boolean) : [];
                return decodeSpamhausRecords(answers, ip, Date.now() - started);
            } catch {
                // fall through
            }
        }
        return {
            id: 'spamhaus',
            name: 'Spamhaus',
            url: `https://check.spamhaus.org/listed/?searchterm=${encodeURIComponent(ip)}`,
            status: 'error',
            score: null,
            riskScore: null,
            summaryZh: `DNS 查询失败 (${err?.code || err?.message || 'timeout'})`,
            summaryEn: `DNS lookup failed (${err?.code || err?.message || 'timeout'})`,
            ms: Date.now() - started,
            details: { error: err?.code || err?.message || 'timeout' }
        };
    }
    return decodeSpamhausRecords([], ip, Date.now() - started);
}

// ---------------------------------------------------------------------------
// 5. Whoer probe (https://whoer.net + DNS/Proxy-header/Timezone leak audit)
// ---------------------------------------------------------------------------

export async function probeWhoer({
    ip = null,
    proxy = null,
    exitTimezone = null,
    expectedTimezone = null,
    dohEnabled = null,
    fetchFn = curlFetchText,
    timeoutSec = 6
} = {}) {
    const started = Date.now();
    const issuesZh = [];
    const issuesEn = [];
    let score = 100;

    // 1. Optional upstream Whoer resolve probe (never bypass Cloudflare challenge)
    let upstreamStatus = 'untested';
    let upstreamIp = null;
    const whoerRes = await fetchFn('https://whoer.net/resolve', { proxy, timeoutSec });
    if (whoerRes.ok && !isChallengeHtml(whoerRes.body, whoerRes.status, whoerRes.headers)) {
        const trimmed = whoerRes.body.trim();
        if (net.isIP(trimmed)) {
            upstreamStatus = 'ok';
            upstreamIp = trimmed;
        } else if (trimmed.startsWith('{')) {
            try {
                const j = JSON.parse(trimmed);
                const candidateIp = String(j?.ip || j?.query || j?.client_ip || '').trim();
                if (candidateIp && net.isIP(candidateIp)) {
                    upstreamStatus = 'ok';
                    upstreamIp = candidateIp;
                } else {
                    upstreamStatus = 'partial';
                }
            } catch {
                upstreamStatus = 'partial';
            }
        }
        if (upstreamIp && ip && normalizeIpForCompare(upstreamIp) !== normalizeIpForCompare(ip)) {
            score -= 25;
            issuesZh.push(`Whoer 出口与主出口不一致 (${upstreamIp})`);
            issuesEn.push(`Whoer exit differs (${upstreamIp})`);
        }
    } else if (isChallengeHtml(whoerRes.body, whoerRes.status, whoerRes.headers)) {
        upstreamStatus = 'challenge';
    } else {
        upstreamStatus = 'error';
    }

    // 2. Timezone consistency (classic Whoer -10% to -30% deduction)
    const normTz = (v) => String(v || '').trim();
    const tzMismatch = Boolean(normTz(exitTimezone) && normTz(expectedTimezone) && normTz(exitTimezone) !== normTz(expectedTimezone));
    if (tzMismatch) {
        score -= 25;
        issuesZh.push(`时区偏差 (${expectedTimezone} ≠ ${exitTimezone})`);
        issuesEn.push(`TZ mismatch (${expectedTimezone} != ${exitTimezone})`);
    }

    // 3. DNS / SOCKS5h remote DNS protection
    const proxyKind = String(proxy?.kind || '').toLowerCase();
    const remoteDnsProtected = Boolean(dohEnabled === true || proxyKind === 'socks5' || proxyKind === 'socks5h' || proxyKind === 'http' || proxyKind === 'https');
    if (proxy && !remoteDnsProtected) {
        score -= 15;
        issuesZh.push('未确认远端加密 DNS 保护');
        issuesEn.push('Remote DNS protection unconfirmed');
    }

    // 4. Local/private/loopback/reserved exit IP check (IPv4 & IPv6)
    if (isPrivateOrLoopbackExitIp(ip) || (upstreamIp && isPrivateOrLoopbackExitIp(upstreamIp))) {
        score -= 60;
        issuesZh.push('检测到内网/回环出口 IP');
        issuesEn.push('Private/loopback exit IP');
    }

    score = clampScore(score, 0);
    const ms = Date.now() - started;
    const summaryZh = issuesZh.length > 0
        ? `伪装度 ${score}% · ${issuesZh.join('；')}`
        : `伪装基线 ${score}% · 无时区/DNS 泄露${upstreamStatus === 'challenge' ? '（Whoer 网页需浏览器内访问，启动页同步检测 WebRTC）' : ''}`;
    const summaryEn = issuesEn.length > 0
        ? `Anonymity ${score}% · ${issuesEn.join('; ')}`
        : `Baseline ${score}% · No TZ/DNS leak${upstreamStatus === 'challenge' ? ' (Whoer web gated; live WebRTC checked in browser)' : ''}`;

    return {
        id: 'whoer',
        name: 'Whoer',
        url: 'https://whoer.net/',
        status: upstreamStatus === 'ok' ? 'ok' : 'partial',
        score,
        riskScore: 100 - score,
        summaryZh,
        summaryEn,
        ms,
        details: {
            upstreamStatus,
            upstreamIp,
            exitTimezone: exitTimezone || null,
            expectedTimezone: expectedTimezone || null,
            tzMismatch,
            remoteDnsProtected,
            browserWebRtcPending: true,
            issuesZh,
            issuesEn
        }
    };
}

// ---------------------------------------------------------------------------
// 6. ip.skk.moe split-routing & egress connectivity matrix
// ---------------------------------------------------------------------------

export function parseCloudflareTrace(body) {
    const out = {};
    for (const line of String(body || '').split(/\r?\n/)) {
        const idx = line.indexOf('=');
        if (idx <= 0) continue;
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k) out[k] = v;
    }
    return out.ip ? out : null;
}

export async function probeSkkConnectivity({ ip = null, proxy = null, fetchFn = curlFetchText, timeoutSec = 7 } = {}) {
    const started = Date.now();
    const [skkRes, googleRes, altRes] = await Promise.all([
        fetchFn('https://ip.skk.moe/cdn-cgi/trace', { proxy, timeoutSec }),
        fetchFn('https://www.google.com/generate_204', { proxy, timeoutSec }),
        fetchFn('https://api-ipv4.ip.sb/ip', { proxy, timeoutSec })
    ]);

    const trace = skkRes.ok ? parseCloudflareTrace(skkRes.body) : null;
    const skkIp = trace?.ip || null;
    const colo = trace?.colo || null;
    const loc = trace?.loc || null;
    const warp = trace?.warp || null;
    const googleReachable = Boolean(googleRes.ok && (googleRes.status === 204 || googleRes.status === 200));
    const googleMs = googleRes.ms ?? null;
    const altCandidate = altRes.ok ? String(altRes.body || '').trim().split(/\s+/)[0] : '';
    const altIp = net.isIP(altCandidate) ? altCandidate : null;

    const rawObservedIps = [ip, skkIp, altIp].filter((v) => v && net.isIP(String(v).trim()));
    const seenCanonicalIps = new Set();
    const observedIps = [];
    for (const candidate of rawObservedIps) {
        const key = normalizeIpForCompare(candidate);
        if (!seenCanonicalIps.has(key)) {
            seenCanonicalIps.add(key);
            observedIps.push(String(candidate).trim());
        }
    }
    const splitRoutingMismatch = observedIps.length > 1;

    let score = 100;
    const partsZh = [];
    const partsEn = [];

    if (skkIp) {
        partsZh.push(`CF节点 ${colo || '?'}${loc ? `(${loc})` : ''}`);
        partsEn.push(`CF ${colo || '?'}${loc ? `(${loc})` : ''}`);
    } else {
        score -= 25;
        partsZh.push('skk.moe 出口不可达');
        partsEn.push('skk.moe unreachable');
    }

    if (googleReachable) {
        partsZh.push(`Google 连通 ${googleMs ?? '?'}ms`);
        partsEn.push(`Google OK ${googleMs ?? '?'}ms`);
        if (googleMs !== null && googleMs > 2500) score -= 15;
        else if (googleMs !== null && googleMs > 1200) score -= 5;
    } else {
        score -= 40;
        partsZh.push('Google 不可达');
        partsEn.push('Google blocked/unreachable');
    }

    if (splitRoutingMismatch) {
        score -= 30;
        partsZh.push(`分流出口不一致 (${observedIps.join(' ≠ ')})`);
        partsEn.push(`Split-routing mismatch (${observedIps.join(' != ')})`);
    } else if (observedIps.length === 1) {
        partsZh.push('分流出口一致');
        partsEn.push('Exit consistent');
    }

    if (warp && warp !== 'off') {
        score -= 10;
        partsZh.push(`WARP=${warp}`);
        partsEn.push(`WARP=${warp}`);
    }

    score = clampScore(score, 0);
    const anyOk = Boolean(skkIp || googleReachable || altIp);
    return {
        id: 'skk',
        name: 'ip.skk.moe',
        url: 'https://ip.skk.moe/',
        status: anyOk ? 'ok' : 'error',
        score: anyOk ? score : 0,
        riskScore: anyOk ? 100 - score : 100,
        summaryZh: partsZh.join(' · '),
        summaryEn: partsEn.join(' · '),
        ms: Date.now() - started,
        details: {
            skkIp,
            altIp,
            observedIps,
            colo,
            loc,
            warp,
            tls: trace?.tls || null,
            http: trace?.http || null,
            googleReachable,
            googleStatus: googleRes.status ?? 0,
            googleMs,
            skkMs: skkRes.ms ?? null,
            splitRoutingMismatch
        }
    };
}

// ---------------------------------------------------------------------------
// 7. IPQS (ipqualityscore.com), 8. TrustIP (trustip.org), 9. BrowserLeaks (browserleaks.com)
// ---------------------------------------------------------------------------

export function parseIpqsResponse(body, targetIp = null, ms = null) {
    const url = targetIp
        ? `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${encodeURIComponent(targetIp)}`
        : 'https://www.ipqualityscore.com/ip-reputation-check';
    try {
        const data = typeof body === 'string' ? JSON.parse(body) : body;
        if (data && typeof data === 'object' && data.success !== false && data.fraud_score !== undefined) {
            const fraudScore = clampScore(data.fraud_score, 0);
            const vpn = Boolean(data.vpn || data.active_vpn);
            const proxy = Boolean(data.proxy);
            const tor = Boolean(data.tor || data.active_tor);
            const recentAbuse = Boolean(data.recent_abuse);
            const bot = Boolean(data.bot_status || data.bot);
            const tags = [
                `欺诈分 ${fraudScore}/100`,
                vpn ? 'VPN' : null,
                proxy ? 'Proxy' : null,
                tor ? 'Tor' : null,
                recentAbuse ? '近期滥用' : null,
                bot ? 'Bot' : null
            ].filter(Boolean);
            return {
                id: 'ipqs',
                name: 'IPQS',
                url,
                status: 'ok',
                score: clampScore(100 - fraudScore, 50),
                riskScore: fraudScore,
                summaryZh: tags.join(' · '),
                summaryEn: `Fraud ${fraudScore}/100${vpn ? ' · VPN' : ''}${proxy ? ' · Proxy' : ''}${tor ? ' · Tor' : ''}${bot ? ' · Bot' : ''}`,
                ms,
                details: { ip: targetIp, fraudScore, vpn, proxy, tor, recentAbuse, bot, isp: data.ISP || null, asn: data.ASN ? `AS${data.ASN}` : null }
            };
        }
    } catch {
        // Fall through to public HTML lookup parsing
    }
    const html = String(body || '');
    const scoreMatch = html.match(/Fraud\s*Score[^0-9]{0,60}(\d{1,3})\b/i);
    if (!scoreMatch) return null;
    const fraudScore = clampScore(Number.parseInt(scoreMatch[1], 10), null);
    if (fraudScore === null) return null;
    const flagYes = (label) => {
        const re = new RegExp(`(?:^|>)\\s*${label}\\s*(?::|<\\/[^>]+>)\\s*(?:<[^>]+>\\s*)*\\b(Yes|No|True|False|Detected|Clean|None)\\b`, 'i');
        const m = html.match(re);
        if (!m) return false;
        return /^(?:yes|true|detected)$/i.test(m[1]);
    };
    const vpn = flagYes('(?:Active\\s+)?VPN');
    const proxy = flagYes('Proxy(?:\\s+Status)?');
    const tor = flagYes('(?:Active\\s+)?Tor(?:\\s+Node)?');
    const recentAbuse = flagYes('Recent\\s*Abuse');
    const bot = flagYes('Bot(?:\\s+Status)?');
    return {
        id: 'ipqs',
        name: 'IPQS',
        url,
        status: 'ok',
        score: clampScore(100 - fraudScore, 50),
        riskScore: fraudScore,
        summaryZh: [`欺诈分 ${fraudScore}/100`, vpn ? 'VPN' : null, proxy ? 'Proxy' : null, tor ? 'Tor' : null, bot ? 'Bot' : null].filter(Boolean).join(' · '),
        summaryEn: `Fraud ${fraudScore}/100`,
        ms,
        details: { ip: targetIp, fraudScore, vpn, proxy, tor, recentAbuse, bot }
    };
}

export async function probeIpqs({ ip, proxy = null, fetchFn = curlFetchText, timeoutSec = 6, apiKey = process.env.IPQS_API_KEY } = {}) {
    const cleanIp = ip && net.isIP(String(ip).trim()) ? String(ip).trim() : null;
    const pageUrl = cleanIp
        ? `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${encodeURIComponent(cleanIp)}`
        : 'https://www.ipqualityscore.com/ip-reputation-check';
    if (!cleanIp) {
        return { id: 'ipqs', name: 'IPQS', url: pageUrl, status: 'error', score: null, riskScore: null, summaryZh: '缺少出口 IP', summaryEn: 'Missing IP', ms: 0, details: {} };
    }
    const key = String(apiKey || '').trim();
    const targetUrl = key
        ? `https://ipqualityscore.com/api/json/ip/${encodeURIComponent(key)}/${encodeURIComponent(cleanIp)}?strictness=0&allow_public_access_points=true`
        : pageUrl;
    let res = await fetchFn(targetUrl, { proxy, timeoutSec });
    if (proxy && (!res.ok || isChallengeHtml(res.body, res.status, res.headers))) {
        res = await fetchFn(targetUrl, { proxy: null, timeoutSec });
    }
    if (isChallengeHtml(res.body, res.status, res.headers)) {
        return {
            id: 'ipqs', name: 'IPQS', url: pageUrl, status: 'challenge', score: null, riskScore: null,
            summaryZh: '网页需人机验证（点击原站查看，或配置 IPQS_API_KEY）',
            summaryEn: 'Challenge gated (open site or set IPQS_API_KEY)',
            ms: res.ms ?? null, details: { ip: cleanIp }
        };
    }
    const parsed = res.ok && res.status >= 200 && res.status < 300 ? parseIpqsResponse(res.body, cleanIp, res.ms) : null;
    return parsed || {
        id: 'ipqs', name: 'IPQS', url: pageUrl, status: 'error', score: null, riskScore: null,
        summaryZh: `查询未返回评分 (${res.error || `HTTP ${res.status}`})`,
        summaryEn: `Lookup unavailable (${res.error || `HTTP ${res.status}`})`,
        ms: res.ms ?? null, details: { ip: cleanIp }
    };
}

export function parseTrustIpResponse(body, targetIp = null, ms = null) {
    let parsed;
    try {
        parsed = typeof body === 'string' ? JSON.parse(body) : body;
    } catch {
        return null;
    }
    const d = parsed?.data;
    if (!d || typeof d !== 'object') return null;
    const ip = d.ip || targetIp || null;
    const url = ip ? `https://trustip.org/check/${encodeURIComponent(ip)}` : 'https://trustip.org/';
    const netEv = d.evidence?.network || {};
    const proxy = netEv.proxy === true;
    const hosting = netEv.hosting === true || /^hosting$/i.test(String(d.basicInfo?.ipType || ''));
    const torListed = d.evidence?.reputation?.tor?.listed === true;
    const blCount = Number(d.mailServices?.blacklistCount?.blacklisted ?? (Array.isArray(d.blacklistChecks) ? d.blacklistChecks.filter((x) => x?.listed).length : 0)) || 0;
    const asn = String(d.basicInfo?.asn || '').split(/\s+/)[0] || null;
    const org = d.basicInfo?.organization || null;
    const risk = clampScore((torListed ? 85 : 0) + Math.min(60, blCount * 25) + (proxy ? 40 : 0) + (hosting ? 28 : 0), 0);
    const partsZh = [
        hosting ? '机房托管' : (netEv.status === 'checked' ? '非机房托管' : null),
        proxy ? '代理特征' : null,
        torListed ? 'Tor 节点' : null,
        blCount > 0 ? `DNSBL 命中 ${blCount}` : 'DNSBL 干净',
        asn && asn !== 'Unknown' ? asn : null
    ].filter(Boolean);
    return {
        id: 'trustip',
        name: 'TrustIP',
        url,
        status: 'ok',
        score: clampScore(100 - risk, 50),
        riskScore: risk,
        summaryZh: partsZh.join(' · ') || '网络归属正常',
        summaryEn: `${hosting ? 'Hosting' : 'Clean network'} · DNSBL ${blCount}`,
        ms,
        details: { ip, asn: asn !== 'Unknown' ? asn : null, org, proxy, hosting, torListed, blacklistedCount: blCount, timezone: d.basicInfo?.timezone || null }
    };
}

export async function probeTrustIp({ ip, proxy = null, fetchFn = curlFetchText, timeoutSec = 6 } = {}) {
    const cleanIp = ip && net.isIP(String(ip).trim()) ? String(ip).trim() : null;
    const pageUrl = cleanIp ? `https://trustip.org/check/${encodeURIComponent(cleanIp)}` : 'https://trustip.org/';
    if (!cleanIp) {
        return { id: 'trustip', name: 'TrustIP', url: pageUrl, status: 'error', score: null, riskScore: null, summaryZh: '缺少出口 IP', summaryEn: 'Missing IP', ms: 0, details: {} };
    }
    const apiUrl = `https://trustip.org/api/ip/check?ip=${encodeURIComponent(cleanIp)}`;
    let res = await fetchFn(apiUrl, { proxy, timeoutSec });
    if (proxy && (!res.ok || res.status >= 400 || isChallengeHtml(res.body, res.status, res.headers))) {
        res = await fetchFn(apiUrl, { proxy: null, timeoutSec });
    }
    if (isChallengeHtml(res.body, res.status, res.headers)) {
        return { id: 'trustip', name: 'TrustIP', url: pageUrl, status: 'challenge', score: null, riskScore: null, summaryZh: '需人机验证', summaryEn: 'Challenge gated', ms: res.ms ?? null, details: { ip: cleanIp } };
    }
    const parsed = res.ok && res.status >= 200 && res.status < 300 ? parseTrustIpResponse(res.body, cleanIp, res.ms) : null;
    return parsed || {
        id: 'trustip', name: 'TrustIP', url: pageUrl, status: 'error', score: null, riskScore: null,
        summaryZh: `查询失败 (${res.error || `HTTP ${res.status}`})`,
        summaryEn: `Lookup failed (${res.error || `HTTP ${res.status}`})`,
        ms: res.ms ?? null, details: { ip: cleanIp }
    };
}

export function parseBrowserLeaksHtml(body, targetIp = null, ms = null) {
    const html = String(body || '');
    const strip = (s) => String(s || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
    const rowVal = (label) => {
        const m = html.match(new RegExp(`<tr>\\s*<td>\\s*${label}\\s*<\\/td>\\s*<td[^>]*>([\\s\\S]*?)<\\/td>\\s*<\\/tr>`, 'i'));
        return m ? m[1] : '';
    };
    const ipAttr = html.match(/id=["']client-ipv4["'][^>]*data-ip=["']([^"']+)["']/i)?.[1] || targetIp || null;
    const isp = strip(rowVal('ISP')) || null;
    const netRaw = rowVal('Network');
    const usageType = strip(rowVal('Usage Type')) || null;
    const tzRaw = strip(rowVal('Timezone'));
    const timezone = tzRaw ? tzRaw.split(/\s+/)[0] : null;
    if (!isp && !usageType && !netRaw) return null;

    const asn = netRaw.match(/\b(AS\d+)\b/i)?.[1]?.toUpperCase() || null;
    const tagSection = netRaw.match(/class=["']row-tag["'][^>]*>([\s\S]*?)<\/span>\s*$/i)?.[1] || '';
    const tags = [...tagSection.matchAll(/title=["'][^"']+["'][^>]*>([A-Z0-9_-]+)<\/span>/gi)].map((m) => m[1].toUpperCase());
    // Note: BrowserLeaks `Network` row-tags (e.g. VPSH, TOR, BIZNET, EYEBALL, DSL) come from BGP.Tools
    // ASN-wide classification (e.g. national telecom ASNs like VNPT/NTT/Cogent carry TOR/VPSH because
    // *some* customer on the entire ASN hosts a VPS or Tor relay), NOT per-IP threat membership.
    // Only treat Usage Type (per-IP classification) as IP-level Tor/Proxy/VPN/Hosting, and only treat
    // ASN-only VPSH as hosting when the ASN has no consumer/eyeball/broadband tags.
    const hasEyeballAsnTag = tags.some((t) => t === 'EYEBALL' || t === 'DSL' || t === 'RES' || t === 'MOB' || t === 'CABLE');
    const hasCarrierOrBusinessAsnTag = hasEyeballAsnTag || tags.some((t) => t === 'BIZNET' || t === 'ICRIT' || t === 'TIER1' || t === 'EDU' || t === 'GOV');
    const isDatacenterUsage = /hosting|data\s*center|cdn/i.test(usageType || '');
    const isTor = /\btor\b/i.test(usageType || '') || (tags.includes('TOR') && isDatacenterUsage && !hasCarrierOrBusinessAsnTag);
    const isProxy = /\b(?:public\s+|open\s+|web\s+|anonymous\s+)?proxy\b/i.test(usageType || '') || (tags.includes('PROXY') && isDatacenterUsage && !hasCarrierOrBusinessAsnTag);
    const isVpn = /\bvpn\b/i.test(usageType || '') || (tags.includes('VPN') && isDatacenterUsage && !hasCarrierOrBusinessAsnTag);
    const isHosting = isDatacenterUsage || (tags.includes('VPSH') && !hasEyeballAsnTag && !/fixed\s*line\s*isp|residential|mobile\s*isp/i.test(usageType || ''));
    const isResidential = !isHosting && (/fixed\s*line\s*isp|residential|mobile\s*isp/i.test(usageType || '') || (hasEyeballAsnTag && /isp|broadband|mobile/i.test(usageType || '')));
    const risk = clampScore((isTor ? 85 : 0) + (isProxy ? 50 : 0) + (isVpn ? 35 : 0) + (isHosting ? 25 : 0), 0);
    const url = ipAttr ? `https://browserleaks.com/ip/${encodeURIComponent(ipAttr)}` : 'https://browserleaks.com/ip';
    const summaryParts = [usageType, asn, isp, tags.length ? `[${tags.slice(0, 3).join('/')}]` : null].filter(Boolean);
    return {
        id: 'browserleaks',
        name: 'BrowserLeaks',
        url,
        status: 'ok',
        score: clampScore(100 - risk, 50),
        riskScore: risk,
        summaryZh: summaryParts.join(' · '),
        summaryEn: summaryParts.join(' · '),
        ms,
        details: { ip: ipAttr, isp, asn, usageType, timezone, tags, isHosting, isResidential, isVpn, isTor, isProxy }
    };
}

export async function probeBrowserLeaks({ ip, proxy = null, fetchFn = curlFetchText, timeoutSec = 6 } = {}) {
    const cleanIp = ip && net.isIP(String(ip).trim()) ? String(ip).trim() : null;
    const targetUrl = cleanIp ? `https://browserleaks.com/ip/${encodeURIComponent(cleanIp)}` : 'https://browserleaks.com/ip';
    let res = await fetchFn(targetUrl, { proxy, timeoutSec });
    if (cleanIp && proxy && (!res.ok || res.status >= 400 || isChallengeHtml(res.body, res.status, res.headers))) {
        res = await fetchFn(targetUrl, { proxy: null, timeoutSec });
    }
    if (isChallengeHtml(res.body, res.status, res.headers)) {
        return { id: 'browserleaks', name: 'BrowserLeaks', url: targetUrl, status: 'challenge', score: null, riskScore: null, summaryZh: '需人机验证', summaryEn: 'Challenge gated', ms: res.ms ?? null, details: { ip: cleanIp } };
    }
    const parsed = res.ok && res.status >= 200 && res.status < 300 ? parseBrowserLeaksHtml(res.body, cleanIp, res.ms) : null;
    return parsed || {
        id: 'browserleaks', name: 'BrowserLeaks', url: targetUrl, status: 'error', score: null, riskScore: null,
        summaryZh: `查询失败 (${res.error || `HTTP ${res.status}`})`,
        summaryEn: `Lookup failed (${res.error || `HTTP ${res.status}`})`,
        ms: res.ms ?? null, details: { ip: cleanIp }
    };
}

// ---------------------------------------------------------------------------
// Composite Scoring & Adoption Recommendation Engine
// ---------------------------------------------------------------------------

export function evaluateIpAdoption({ ip = null, providers = {} } = {}) {
    const ippure = providers.ippure || null;
    const ping0 = providers.ping0 || null;
    const scamalytics = providers.scamalytics || null;
    const ipqs = providers.ipqs || null;
    const trustip = providers.trustip || null;
    const browserleaks = providers.browserleaks || null;
    const spamhaus = providers.spamhaus || null;
    const whoer = providers.whoer || null;
    const skk = providers.skk || null;

    // Weighted purity score (higher = cleaner/safer)
    const weights = [
        { p: ippure, w: 0.24 },
        { p: scamalytics, w: 0.22 },
        { p: ipqs, w: 0.14 },
        { p: spamhaus, w: 0.14 },
        { p: trustip, w: 0.08 },
        { p: browserleaks, w: 0.06 },
        { p: skk, w: 0.05 },
        { p: whoer, w: 0.04 },
        { p: ping0, w: 0.03 }
    ];

    let weightedSum = 0;
    let totalWeight = 0;
    let sourcesAvailable = 0;
    const allList = [ippure, ping0, scamalytics, ipqs, trustip, browserleaks, spamhaus, whoer, skk].filter(Boolean);
    for (const p of allList) {
        if (p.status === 'ok' || p.status === 'partial') sourcesAvailable++;
    }
    for (const { p, w } of weights) {
        if (p && typeof p.score === 'number' && Number.isFinite(p.score)) {
            weightedSum += p.score * w;
            totalWeight += w;
        }
    }

    let overallScore = totalWeight > 0 ? clampScore(weightedSum / totalWeight, 50) : null;

    // Extract consolidated boolean flags across all 9 providers
    const explicitDatacenter = Boolean(
        ippure?.details?.isResidential === false ||
        ping0?.details?.ipType === 'datacenter' ||
        trustip?.details?.hosting === true ||
        trustip?.details?.isHosting === true ||
        browserleaks?.details?.isHosting === true
    );
    const hasResidentialClaim = Boolean(
        ippure?.details?.isResidential === true ||
        ping0?.details?.ipType === 'residential' ||
        browserleaks?.details?.isResidential === true
    );
    const confirmedResidential = hasResidentialClaim && !explicitDatacenter;
    const explicitBroadcast = Boolean(
        ippure?.details?.isNative === false ||
        ping0?.details?.isNative === false
    );
    const explicitNative = Boolean(
        ippure?.details?.isNative === true ||
        ping0?.details?.isNative === true
    );
    const isNative = explicitBroadcast ? false : (explicitNative ? true : null);
    const ping0Risk = typeof ping0?.riskScore === 'number' && Number.isFinite(ping0.riskScore)
        ? ping0.riskScore
        : (typeof ping0?.details?.riskPercent === 'number' && Number.isFinite(ping0.details.riskPercent)
            ? ping0.details.riskPercent
            : null);
    const ipqsRisk = typeof ipqs?.riskScore === 'number' && Number.isFinite(ipqs.riskScore)
        ? ipqs.riskScore
        : (typeof ipqs?.details?.fraudScore === 'number' && Number.isFinite(ipqs.details.fraudScore)
            ? ipqs.details.fraudScore
            : null);
    const ipqsBot = Boolean(ipqs?.details?.bot === true || ipqs?.details?.bot_status === true || ipqs?.details?.isBot === true);
    const ipqsRecentAbuse = Boolean(ipqs?.details?.recentAbuse === true || ipqs?.details?.recent_abuse === true);
    const anyTor = Boolean(
        scamalytics?.details?.flags?.tor === true ||
        ipqs?.details?.tor === true ||
        trustip?.details?.torListed === true ||
        trustip?.details?.tor === true ||
        browserleaks?.details?.isTor === true
    );
    const anyVpn = Boolean(
        scamalytics?.details?.flags?.vpn === true ||
        ipqs?.details?.vpn === true ||
        trustip?.details?.vpn === true ||
        browserleaks?.details?.isVpn === true
    );
    const openPublicProxy = Boolean(
        scamalytics?.details?.flags?.publicProxy === true ||
        scamalytics?.details?.flags?.webProxy === true
    );
    const secondaryProxySignal = Boolean(
        ipqs?.details?.proxy === true ||
        trustip?.details?.proxy === true ||
        browserleaks?.details?.isProxy === true
    );
    const trustipBlacklistedCount = Number(trustip?.details?.blacklistedCount) || 0;
    const trustipBlacklisted = Boolean(trustipBlacklistedCount > 0 || trustip?.details?.listed === true);
    const hasValidOkScore = (p) => Boolean(
        p &&
        p.status === 'ok' &&
        typeof p.score === 'number' &&
        Number.isFinite(p.score)
    );
    const hasPrimaryFraudScore = Boolean(
        hasValidOkScore(ippure) ||
        hasValidOkScore(scamalytics) ||
        hasValidOkScore(ping0) ||
        hasValidOkScore(ipqs)
    );
    const hasElevatedFraudRisk = Boolean(
        (typeof scamalytics?.riskScore === 'number' && scamalytics.riskScore >= 40) ||
        (typeof ippure?.riskScore === 'number' && ippure.riskScore >= 45) ||
        (ipqsRisk !== null && ipqsRisk >= 65) ||
        ipqsRecentAbuse ||
        ipqsBot ||
        (ping0Risk !== null && ping0Risk >= 65)
    );
    // Scamalytics frequently labels residential ISP fiber ranges (e.g. JP/KR/EU ISPs) as Server=Yes while giving Fraud Score 0.
    // Do not let a lone Scamalytics Server=Yes override confirmed residential evidence from IPPure/Ping0 when Scamalytics risk is low (<30).
    const scamServerOnlyFalsePositive = Boolean(
        confirmedResidential &&
        scamalytics?.details?.flags?.server === true &&
        (typeof scamalytics?.riskScore !== 'number' || scamalytics.riskScore < 30)
    );
    const isDatacenter = Boolean(
        explicitDatacenter ||
        (scamalytics?.details?.flags?.server === true && !scamServerOnlyFalsePositive)
    );
    const isResidential = isDatacenter
        ? false
        : (confirmedResidential ? true : null);
    const isProxyOrVpn = Boolean(
        anyTor ||
        anyVpn ||
        openPublicProxy ||
        secondaryProxySignal
    );
    const isBlacklisted = Boolean(
        spamhaus?.details?.listed === true ||
        scamalytics?.details?.isBlacklistedExternal === true ||
        trustipBlacklisted
    );
    const splitRoutingMismatch = Boolean(skk?.details?.splitRoutingMismatch);
    const googleReachable = skk?.details?.googleReachable ?? null;
    const tzMismatch = Boolean(whoer?.details?.tzMismatch);

    // Subtle bonus/penalty adjustments on overallScore for clear residential/native vs datacenter/broadcast
    if (overallScore !== null) {
        if (isBlacklisted) overallScore = Math.min(overallScore, 20);
        if (anyTor || openPublicProxy) overallScore = Math.min(overallScore, 15);
        if (googleReachable === false) overallScore = Math.min(overallScore, 35);
        if (isDatacenter && isNative === false) {
            overallScore = Math.min(clampScore(overallScore - 15, overallScore), 78);
        } else if (isDatacenter) {
            overallScore = Math.min(clampScore(overallScore - 10, overallScore), 85);
        } else if (isResidential === true && isNative === true && !isBlacklisted && !isProxyOrVpn && !hasElevatedFraudRisk) {
            overallScore = clampScore(overallScore + 4, overallScore);
        } else if (isNative === false) {
            overallScore = Math.min(clampScore(overallScore - 8, overallScore), 86);
        }
    }

    const rejectReasonsZh = [];
    const rejectReasonsEn = [];
    const cautionReasonsZh = [];
    const cautionReasonsEn = [];
    const goodReasonsZh = [];
    const goodReasonsEn = [];

    if (spamhaus?.details?.listed) {
        rejectReasonsZh.push(`命中 Spamhaus 黑名单 (${(spamhaus.details.hits || []).join('/')})`);
        rejectReasonsEn.push(`Listed on Spamhaus (${(spamhaus.details.hits || []).join('/')})`);
    }
    if (scamalytics?.details?.isBlacklistedExternal) {
        rejectReasonsZh.push('Scamalytics 标记外部黑名单');
        rejectReasonsEn.push('Scamalytics external blacklist');
    }
    if (trustipBlacklisted) {
        rejectReasonsZh.push(`TrustIP DNSBL 黑名单命中${trustipBlacklistedCount > 0 ? ` (${trustipBlacklistedCount})` : ''}`);
        rejectReasonsEn.push(`Listed on TrustIP DNSBL${trustipBlacklistedCount > 0 ? ` (${trustipBlacklistedCount})` : ''}`);
    }
    if (anyTor) {
        rejectReasonsZh.push('检测到 Tor 出口节点');
        rejectReasonsEn.push('Tor exit node detected');
    }
    if (openPublicProxy) {
        rejectReasonsZh.push('检测到公共/开放代理');
        rejectReasonsEn.push('Public/open proxy detected');
    }
    if (typeof scamalytics?.riskScore === 'number' && scamalytics.riskScore >= 75) {
        rejectReasonsZh.push(`Scamalytics 欺诈分过高 (${scamalytics.riskScore})`);
        rejectReasonsEn.push(`Scamalytics fraud score too high (${scamalytics.riskScore})`);
    } else if (typeof scamalytics?.riskScore === 'number' && scamalytics.riskScore >= 40) {
        cautionReasonsZh.push(`Scamalytics 欺诈分偏高 (${scamalytics.riskScore})`);
        cautionReasonsEn.push(`Elevated Scamalytics fraud score (${scamalytics.riskScore})`);
    }
    if (typeof ippure?.riskScore === 'number' && ippure.riskScore >= 75) {
        rejectReasonsZh.push(`IPPure 风险值过高 (${ippure.riskScore})`);
        rejectReasonsEn.push(`IPPure fraud score too high (${ippure.riskScore})`);
    } else if (typeof ippure?.riskScore === 'number' && ippure.riskScore >= 45) {
        cautionReasonsZh.push(`IPPure 风险值中等 (${ippure.riskScore})`);
        cautionReasonsEn.push(`Moderate IPPure risk (${ippure.riskScore})`);
    }
    if (ipqsRisk !== null && ipqsRisk >= 85) {
        rejectReasonsZh.push(`IPQS 欺诈分过高 (${ipqsRisk})`);
        rejectReasonsEn.push(`IPQS fraud score too high (${ipqsRisk})`);
    } else if (ipqsRisk !== null && ipqsRisk >= 65) {
        cautionReasonsZh.push(`IPQS 欺诈分偏高 (${ipqsRisk})`);
        cautionReasonsEn.push(`Elevated IPQS fraud score (${ipqsRisk})`);
    }
    if (ipqsRecentAbuse) {
        cautionReasonsZh.push('IPQS 标记近期滥用记录');
        cautionReasonsEn.push('IPQS flagged recent abuse');
    }
    if (ipqsBot) {
        cautionReasonsZh.push('IPQS 标记自动化/Bot 行为');
        cautionReasonsEn.push('IPQS flagged bot activity');
    }
    if (ping0Risk !== null && ping0Risk >= 85) {
        rejectReasonsZh.push(`Ping0 风控值极高 (${ping0Risk}%)`);
        rejectReasonsEn.push(`Ping0 risk score too high (${ping0Risk}%)`);
    } else if (ping0Risk !== null && ping0Risk >= 65) {
        cautionReasonsZh.push(`Ping0 风控值偏高 (${ping0Risk}%)`);
        cautionReasonsEn.push(`Elevated Ping0 risk score (${ping0Risk}%)`);
    }
    if (googleReachable === false) {
        rejectReasonsZh.push('Google 连通性失败');
        rejectReasonsEn.push('Google unreachable through proxy');
    }
    if (splitRoutingMismatch) {
        cautionReasonsZh.push('分流出口 IP 不一致');
        cautionReasonsEn.push('Split-routing exit IP mismatch');
    }
    if (anyVpn) {
        cautionReasonsZh.push('识别为商业 VPN');
        cautionReasonsEn.push('Flagged as VPN');
    }
    if (secondaryProxySignal && !openPublicProxy) {
        cautionReasonsZh.push('检测到代理特征');
        cautionReasonsEn.push('Proxy characteristics detected');
    }
    if (isDatacenter) {
        cautionReasonsZh.push('机房/非住宅 IP');
        cautionReasonsEn.push('Datacenter/non-residential IP');
    }
    if (isNative === false) {
        cautionReasonsZh.push('广播 IP（非原生）');
        cautionReasonsEn.push('Broadcast IP (non-native)');
    }
    if (tzMismatch) {
        cautionReasonsZh.push('环境时区与出口 IP 不一致');
        cautionReasonsEn.push('Profile timezone differs from exit IP');
    }
    if (overallScore !== null && !hasPrimaryFraudScore) {
        cautionReasonsZh.push('核心风控源（IPPure/Scamalytics/Ping0）均未返回有效评分');
        cautionReasonsEn.push('No primary fraud score available (IPPure/Scamalytics/Ping0)');
    }

    if (isResidential === true) { goodReasonsZh.push('住宅 IP'); goodReasonsEn.push('Residential IP'); }
    if (isNative === true) { goodReasonsZh.push('原生 IP'); goodReasonsEn.push('Native IP'); }
    if (spamhaus?.status === 'ok' && !spamhaus?.details?.listed) { goodReasonsZh.push('Spamhaus 干净'); goodReasonsEn.push('Spamhaus clean'); }
    if (googleReachable === true) { goodReasonsZh.push('Google 连通正常'); goodReasonsEn.push('Google reachable'); }

    let recommendation = 'caution';
    if (overallScore === null) {
        recommendation = 'caution';
    } else if (rejectReasonsZh.length > 0 || overallScore < 45) {
        recommendation = 'reject';
    } else if (
        overallScore >= 75 &&
        hasPrimaryFraudScore &&
        cautionReasonsZh.length === 0 &&
        !hasElevatedFraudRisk &&
        isNative !== false &&
        !isProxyOrVpn &&
        !splitRoutingMismatch &&
        !tzMismatch &&
        !isDatacenter
    ) {
        recommendation = 'adopt';
    } else {
        recommendation = 'caution';
    }

    if (recommendation === 'caution' && cautionReasonsZh.length === 0) {
        if (overallScore === null) {
            cautionReasonsZh.push('部分检测源未返回有效评分');
            cautionReasonsEn.push('No valid score returned by providers');
        } else {
            cautionReasonsZh.push(`综合纯净度评分偏低 (${overallScore}/100)`);
            cautionReasonsEn.push(`Moderate overall purity score (${overallScore}/100)`);
        }
    }

    if (overallScore !== null && recommendation === 'reject') {
        overallScore = Math.min(overallScore, 44);
    } else if (overallScore !== null && recommendation === 'caution') {
        overallScore = Math.min(overallScore, 89);
    }

    const rawGrade = overallScore === null
        ? '?'
        : overallScore >= 85 ? 'A' : overallScore >= 70 ? 'B' : overallScore >= 45 ? 'C' : 'D';
    const grade = (rawGrade === 'A' && recommendation !== 'adopt') ? 'B' : rawGrade;

    const labelMap = {
        adopt: { zh: '建议采用', en: 'Adopt IP' },
        caution: { zh: '谨慎使用', en: 'Use Caution' },
        reject: { zh: '不建议采用', en: 'Do Not Adopt' }
    };

    const shortTagsZh = [];
    const shortTagsEn = [];
    if (recommendation === 'reject') {
        if (isBlacklisted) { shortTagsZh.push('黑名单'); shortTagsEn.push('Blacklisted'); }
        if (anyTor) { shortTagsZh.push('Tor'); shortTagsEn.push('Tor'); }
        if (openPublicProxy) { shortTagsZh.push('公共代理'); shortTagsEn.push('Open proxy'); }
        if (googleReachable === false) { shortTagsZh.push('Google不通'); shortTagsEn.push('No Google'); }
        if (typeof scamalytics?.riskScore === 'number' && scamalytics.riskScore >= 75) { shortTagsZh.push(`欺诈${scamalytics.riskScore}`); shortTagsEn.push(`Fraud ${scamalytics.riskScore}`); }
        if (typeof ippure?.riskScore === 'number' && ippure.riskScore >= 75) { shortTagsZh.push(`风险${ippure.riskScore}`); shortTagsEn.push(`Risk ${ippure.riskScore}`); }
        if (ipqsRisk !== null && ipqsRisk >= 85) { shortTagsZh.push(`IPQS欺诈${ipqsRisk}`); shortTagsEn.push(`IPQS ${ipqsRisk}`); }
        if (ping0Risk !== null && ping0Risk >= 85) { shortTagsZh.push(`Ping0风控${ping0Risk}%`); shortTagsEn.push(`Ping0 ${ping0Risk}%`); }
    } else if (recommendation === 'caution') {
        if (isDatacenter) { shortTagsZh.push('机房IP'); shortTagsEn.push('Datacenter'); }
        if (isNative === false) { shortTagsZh.push('广播IP'); shortTagsEn.push('Broadcast'); }
        if (anyVpn) { shortTagsZh.push('VPN'); shortTagsEn.push('VPN'); }
        if (secondaryProxySignal && !openPublicProxy) { shortTagsZh.push('代理特征'); shortTagsEn.push('Proxy'); }
        if (ipqsRecentAbuse) { shortTagsZh.push('近期滥用'); shortTagsEn.push('Recent abuse'); }
        if (ipqsBot) { shortTagsZh.push('Bot行为'); shortTagsEn.push('Bot'); }
        if (splitRoutingMismatch) { shortTagsZh.push('分流不一致'); shortTagsEn.push('Split IP'); }
        if (tzMismatch) { shortTagsZh.push('时区偏差'); shortTagsEn.push('TZ mismatch'); }
        if (typeof ippure?.riskScore === 'number' && ippure.riskScore >= 45) { shortTagsZh.push(`IPPure风险${ippure.riskScore}`); shortTagsEn.push(`IPPure ${ippure.riskScore}`); }
        if (typeof scamalytics?.riskScore === 'number' && scamalytics.riskScore >= 40) { shortTagsZh.push(`欺诈${scamalytics.riskScore}`); shortTagsEn.push(`Fraud ${scamalytics.riskScore}`); }
        if (ipqsRisk !== null && ipqsRisk >= 65) { shortTagsZh.push(`IPQS欺诈${ipqsRisk}`); shortTagsEn.push(`IPQS ${ipqsRisk}`); }
        if (ping0Risk !== null && ping0Risk >= 65) { shortTagsZh.push(`Ping0风控${ping0Risk}%`); shortTagsEn.push(`Ping0 ${ping0Risk}%`); }
        if (!hasPrimaryFraudScore) { shortTagsZh.push('风控源受限'); shortTagsEn.push('Limited sources'); }
    } else {
        if (isResidential === true && isNative === true) { shortTagsZh.push('原生住宅'); shortTagsEn.push('Native Resi'); }
        else if (isResidential === true) { shortTagsZh.push('住宅IP'); shortTagsEn.push('Residential'); }
        else if (isNative === true) { shortTagsZh.push('原生IP'); shortTagsEn.push('Native'); }
        if (spamhaus?.status === 'ok' && !spamhaus?.details?.listed) { shortTagsZh.push('干净'); shortTagsEn.push('Clean'); }
        else if (googleReachable === true) { shortTagsZh.push('连通正常'); shortTagsEn.push('Reachable'); }
    }

    const shortReasonZh = shortTagsZh.length > 0
        ? shortTagsZh.slice(0, 2).join(' · ')
        : (recommendation === 'adopt' ? '纯净度良好' : recommendation === 'reject' ? '风险过高' : (overallScore === null ? '部分源未返回' : '存在风控提示'));
    const shortReasonEn = shortTagsEn.length > 0
        ? shortTagsEn.slice(0, 2).join(' · ')
        : (recommendation === 'adopt' ? 'Clean IP' : recommendation === 'reject' ? 'High risk' : (overallScore === null ? 'Partial data' : 'Caution'));

    const verdictReasonZh = recommendation === 'reject'
        ? (rejectReasonsZh.length ? rejectReasonsZh.join('；') : `综合评分过低 (${overallScore}/100)`) + '，建议更换代理 IP'
        : recommendation === 'caution'
            ? (cautionReasonsZh.length ? cautionReasonsZh.join('；') : (overallScore === null ? '部分检测源未返回评分' : `综合评分 ${overallScore}/100`))
            : (goodReasonsZh.length ? `${goodReasonsZh.join(' · ')}，纯净度良好，适合采用` : '多源检测风险低，建议采用');

    const verdictReasonEn = recommendation === 'reject'
        ? (rejectReasonsEn.length ? rejectReasonsEn.join('; ') : `Low overall score (${overallScore}/100)`) + ' — rotate or replace IP'
        : recommendation === 'caution'
            ? (cautionReasonsEn.length ? cautionReasonsEn.join('; ') : (overallScore === null ? 'Partial provider coverage' : `Score ${overallScore}/100`))
            : (goodReasonsEn.length ? `${goodReasonsEn.join(' · ')} — clean & ready to adopt` : 'Low risk across providers — safe to adopt');

    return {
        schemaVersion: IP_REPUTATION_SCHEMA_VERSION,
        ip: ip || ippure?.details?.ip || ping0?.details?.ip || skk?.details?.skkIp || null,
        overallScore,
        riskScore: overallScore !== null ? 100 - overallScore : null,
        grade,
        recommendation,
        verdictLabelZh: labelMap[recommendation].zh,
        verdictLabelEn: labelMap[recommendation].en,
        shortReasonZh,
        shortReasonEn,
        verdictReasonZh,
        verdictReasonEn,
        reasonsZh: recommendation === 'reject' ? rejectReasonsZh : recommendation === 'caution' ? cautionReasonsZh : goodReasonsZh,
        reasonsEn: recommendation === 'reject' ? rejectReasonsEn : recommendation === 'caution' ? cautionReasonsEn : goodReasonsEn,
        sourcesAvailable,
        sourcesTotal: 9,
        checkedAt: new Date().toISOString(),
        flags: {
            isResidential,
            isNative,
            isDatacenter,
            isProxyOrVpn,
            isBlacklisted,
            splitRoutingMismatch,
            googleReachable,
            tzMismatch
        },
        providers: {
            ippure,
            ping0,
            scamalytics,
            ipqs,
            trustip,
            browserleaks,
            spamhaus,
            whoer,
            skk
        }
    };
}

// ---------------------------------------------------------------------------
// Orchestrator with TTL Cache & Parallel Bounded Execution
// ---------------------------------------------------------------------------

function buildCacheKey(ip, proxy, { exitTimezone = null, expectedTimezone = null, dohEnabled = null } = {}) {
    const normIp = ip ? normalizeIpForCompare(ip) : 'unknown';
    const proxyKey = proxy?.host
        ? `${String(proxy.kind || 'socks5').trim().toLowerCase()}://${String(proxy.host).trim().toLowerCase()}:${proxy.port}:${proxy.username || ''}:${proxy.password || ''}`
        : 'direct';
    const exitTzKey = String(exitTimezone || '').trim();
    const expTzKey = String(expectedTimezone || '').trim();
    const dohKey = dohEnabled === true ? '1' : dohEnabled === false ? '0' : '';
    return `${normIp}|${proxyKey}|${exitTzKey}|${expTzKey}|${dohKey}`;
}

export function clearIpReputationCache() {
    reputationCache.clear();
}

export async function checkIpReputation({
    ip = null,
    proxy = null,
    exitTimezone = null,
    expectedTimezone = null,
    dohEnabled = null,
    force = false,
    cacheTtlMs = DEFAULT_CACHE_TTL_MS,
    timeoutSec = 7,
    fetchFn = curlFetchText,
    resolve4Fn = null
} = {}) {
    const cleanIp = ip && net.isIP(String(ip).trim()) ? String(ip).trim() : null;
    const cacheContext = { exitTimezone, expectedTimezone, dohEnabled };
    const cacheKey = cleanIp ? buildCacheKey(cleanIp, proxy, cacheContext) : null;
    if (!force && cacheKey) {
        const hit = reputationCache.get(cacheKey);
        if (hit) {
            const elapsed = Date.now() - hit.ts;
            if (elapsed >= 0 && elapsed < cacheTtlMs) {
                return hit.report;
            }
            reputationCache.delete(cacheKey);
        }
    }

    // If exit IP was not known yet, fetch IPPure first to discover exit IP; otherwise run all 6 in parallel
    let resolvedIp = cleanIp;
    let ippurePromise;
    if (!resolvedIp) {
        const firstIppure = await probeIpPure({ proxy, fetchFn, timeoutSec });
        if (firstIppure?.details?.ip && net.isIP(firstIppure.details.ip)) {
            resolvedIp = firstIppure.details.ip;
        }
        ippurePromise = Promise.resolve(firstIppure);
    } else {
        ippurePromise = probeIpPure({ proxy, fetchFn, timeoutSec });
    }

    const [rawIppure, ping0, scamalytics, ipqs, trustip, browserleaks, spamhaus, whoer, skk] = await Promise.all([
        ippurePromise,
        probePing0({ ip: resolvedIp, proxy, fetchFn, timeoutSec }),
        probeScamalytics({ ip: resolvedIp, proxy, fetchFn, timeoutSec }),
        probeIpqs({ ip: resolvedIp, proxy, fetchFn, timeoutSec: Math.min(6, timeoutSec) }),
        probeTrustIp({ ip: resolvedIp, proxy, fetchFn, timeoutSec: Math.min(6, timeoutSec) }),
        probeBrowserLeaks({ ip: resolvedIp, proxy, fetchFn, timeoutSec: Math.min(6, timeoutSec) }),
        querySpamhausZen(resolvedIp, { resolve4Fn, fetchFn, timeoutMs: Math.min(5500, timeoutSec * 1000) }),
        probeWhoer({
            ip: resolvedIp,
            proxy,
            exitTimezone,
            expectedTimezone,
            dohEnabled,
            fetchFn,
            timeoutSec: Math.min(6, timeoutSec)
        }),
        probeSkkConnectivity({ ip: resolvedIp, proxy, fetchFn, timeoutSec })
    ]);

    // Guard against cross-IP score/flag stitching when probeIpPure's live egress IP
    // differs from an explicitly requested target IP (e.g. rotated proxy or direct lookup).
    let ippure = rawIppure;
    if (
        resolvedIp &&
        rawIppure?.details?.ip &&
        net.isIP(String(rawIppure.details.ip).trim()) &&
        normalizeIpForCompare(rawIppure.details.ip) !== normalizeIpForCompare(resolvedIp)
    ) {
        const observedExitIp = String(rawIppure.details.ip).trim();
        ippure = {
            ...rawIppure,
            status: 'partial',
            score: null,
            riskScore: null,
            summaryZh: `IPPure 仅返回实时出口 (${observedExitIp} ≠ 目标 ${resolvedIp})，未混入目标评分`,
            summaryEn: `IPPure returned live exit (${observedExitIp} != target ${resolvedIp}); excluded from target score`,
            details: {
                ip: resolvedIp,
                observedExitIp,
                ipMismatch: true
            }
        };
    }

    const finalIp = resolvedIp || ippure?.details?.ip || ping0?.details?.ip || skk?.details?.skkIp || null;
    const report = evaluateIpAdoption({
        ip: finalIp,
        providers: { ippure, ping0, scamalytics, ipqs, trustip, browserleaks, spamhaus, whoer, skk }
    });

    if (finalIp) {
        reputationCache.set(buildCacheKey(finalIp, proxy, cacheContext), { ts: Date.now(), report });
        if (reputationCache.size > 500) {
            const oldestKey = reputationCache.keys().next().value;
            if (oldestKey) reputationCache.delete(oldestKey);
        }
    }
    return report;
}
