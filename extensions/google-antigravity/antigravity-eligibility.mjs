// SPDX-License-Identifier: AGPL-3.0-or-later
// Shared Antigravity OAuth token refresh, live eligibility verification, managed project onboarding,
// and fail-closed proxy transport (zero physical egress / zero host DNS leak).

import { spawn } from 'node:child_process';
import fs from 'node:fs';

export const ANTIGRAVITY_CLIENT_ID = '1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com';
export const GOOGLE_OAUTH_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const GOOGLE_USERINFO_URL = 'https://www.googleapis.com/oauth2/v2/userinfo?alt=json';
export const ANTIGRAVITY_CLOUDCODE_BASE_URL = 'https://daily-cloudcode-pa.googleapis.com';

export const ANTIGRAVITY_HUB_PROFILE = Object.freeze({
    fallbackVersion: '1.5.31',
    clientChannel: 'cli',
    osType: 'darwin',
    arch: 'arm64',
    authMethod: 'consumer',
    changelists: Object.freeze({
        '1.5.13': '1025641825',
        '1.5.19': '1031513713'
    })
});

const PROXY_ENV_KEYS = [
    'HTTP_PROXY', 'http_proxy',
    'HTTPS_PROXY', 'https_proxy',
    'ALL_PROXY', 'all_proxy',
    'NO_PROXY', 'no_proxy'
];

const TRANSIENT_CURL_PROXY_EXIT_CODES = new Set([7, 28, 35, 52, 56, 97]);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export class AntigravityEligibilityError extends Error {
    constructor(stage, message, extra = {}) {
        super(message);
        this.name = 'AntigravityEligibilityError';
        this.stage = stage;
        Object.assign(this, extra);
    }
}

export function redactAntigravitySecrets(input) {
    return String(input || '')
        .replace(/((?:socks5h?|socks4a?|https?):\/\/)([^/\s@"'<>]+)@/gi, '$1[REDACTED]@')
        .replace(/1\/\/[A-Za-z0-9_\-]+/g, '1//<rt>')
        .replace(/ya29\.[A-Za-z0-9_\-.]+/g, 'ya29.<at>')
        .replace(/GOCSPX-[A-Za-z0-9_\-]+/g, 'GOCSPX-<secret>')
        .replace(/[A-Z2-7]{32,}/g, '<b32>');
}

export function resolveAntigravityClientSecret({ env = process.env } = {}) {
    const fromEnv = String(env?.ANTIGRAVITY_OAUTH_CLIENT_SECRET || '').trim();
    if (fromEnv) return fromEnv;

    const explicitDir = typeof env?.COCKPIT_TOOLS_DIR === 'string' && env.COCKPIT_TOOLS_DIR.trim()
        ? env.COCKPIT_TOOLS_DIR.trim()
        : null;
    const candidateBases = explicitDir
        ? [explicitDir]
        : [
            '/Volumes/hello/wj/cockpit-tools',
            '/Volumes/hello/wj/super-ai-tools',
            '/Users/rich/Desktop/develop/work/cockpit-tools/cockpit-tools'
        ];

    const relMatchers = [
        ['/src-tauri/src/modules/oauth.rs', /^const CLIENT_SECRET:\s*&str\s*=\s*"([^"]+)"/m],
        ['/sidecars/super-ai-tools-gateway/third_party/CLIProxyAPI/internal/auth/antigravity/constants.go', /ClientSecret\s*=\s*"([^"]+)"/],
        ['/scripts/antigravity-verify-cli.mjs', /OAUTH_CLIENT_SECRET\s*=\s*'([^']+)'/]
    ];

    for (const base of candidateBases) {
        for (const [rel, re] of relMatchers) {
            try {
                const m = fs.readFileSync(base + rel, 'utf8').match(re);
                if (m && m[1]) return m[1];
            } catch {
                // try next candidate
            }
        }
    }

    throw new AntigravityEligibilityError(
        'config',
        '缺少反重力 OAuth 客户端密钥：请配置环境变量 ANTIGRAVITY_OAUTH_CLIENT_SECRET（或 COCKPIT_TOOLS_DIR）',
        { httpStatus: 503, code: 'antigravity_client_secret_missing' }
    );
}

function isLoopbackTargetUrl(rawUrl) {
    try {
        const u = new URL(String(rawUrl || ''));
        return u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]' || u.hostname === '::1';
    } catch {
        return false;
    }
}

/**
 * Validates and normalizes an outbound proxy URL for curl.
 * - Upgrades `socks5://` -> `socks5h://` and `socks4://` -> `socks4a://` so DNS ALWAYS resolves remotely
 *   through the proxy with zero physical host DNS leak.
 * - Rejects empty/missing proxy fail-closed whenever `requireProxy` or `CAMOUFOX_DISABLE_DIRECT_EGRESS=1` is active.
 */
export function normalizeProxyForCurl(rawProxy, {
    requireProxy = false,
    targetUrl = '',
    env = process.env
} = {}) {
    const enforceProxy = Boolean(
        requireProxy
        || env?.CAMOUFOX_DISABLE_DIRECT_EGRESS === '1'
        || env?.CAMOUFOX_REQUIRE_PROXY === '1'
    );

    if (rawProxy && typeof rawProxy === 'object' && !Array.isArray(rawProxy)) {
        const rawType = String(rawProxy.type || rawProxy.kind || '').trim().toLowerCase();
        if (rawType === 'wireguard') {
            throw new AntigravityEligibilityError(
                'proxy_unsupported',
                '当前节点不支持 WireGuard 代理配置，已阻断物理出口直连',
                { httpStatus: 422, code: 'vault_wireguard_unsupported' }
            );
        }
        if (typeof rawProxy.server === 'string' && rawProxy.server.trim()) {
            return normalizeProxyForCurl(rawProxy.server.trim(), { requireProxy, targetUrl, env });
        }
        const host = typeof rawProxy.host === 'string' ? rawProxy.host.trim().replace(/^\[|\]$/g, '') : '';
        const port = Number(rawProxy.port);
        if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
            throw new AntigravityEligibilityError(
                'proxy_invalid',
                '账号代理主机或端口格式无效，已阻断物理出口直连',
                { httpStatus: 400, code: 'vault_proxy_invalid' }
            );
        }
        const scheme = (rawType === 'socks5' || rawType === 'socks5h' || !rawType)
            ? 'socks5h'
            : (rawType === 'socks4' || rawType === 'socks4a' ? 'socks4a' : rawType);
        if (!['socks5h', 'socks4a', 'http', 'https'].includes(scheme)) {
            throw new AntigravityEligibilityError(
                'proxy_invalid',
                `不支持的代理协议 (${redactAntigravitySecrets(rawType)})，已阻断物理出口直连`,
                { httpStatus: 400, code: 'vault_proxy_invalid' }
            );
        }
        const bracketed = host.includes(':') ? `[${host}]` : host;
        const hasUser = rawProxy.username !== undefined && rawProxy.username !== null && String(rawProxy.username) !== '';
        const hasPass = rawProxy.password !== undefined && rawProxy.password !== null && String(rawProxy.password) !== '';
        const authPart = (hasUser || hasPass)
            ? `${encodeURIComponent(String(rawProxy.username ?? ''))}:${encodeURIComponent(String(rawProxy.password ?? ''))}@`
            : '';
        return `${scheme}://${authPart}${bracketed}:${port}`;
    }

    const trimmed = typeof rawProxy === 'string' ? rawProxy.trim() : '';
    if (!trimmed) {
        if (enforceProxy && !isLoopbackTargetUrl(targetUrl)) {
            throw new AntigravityEligibilityError(
                'proxy_required',
                '禁止无代理直连物理出口：该账号未绑定可用代理或代理未就绪',
                { httpStatus: 409, code: 'vault_proxy_required' }
            );
        }
        return '';
    }

    if (/[\r\n\0]/.test(trimmed)) {
        throw new AntigravityEligibilityError(
            'proxy_invalid',
            '代理配置包含非法控制字符，已阻断请求',
            { httpStatus: 400, code: 'vault_proxy_invalid' }
        );
    }
    if (/^wireguard:\/\//i.test(trimmed)) {
        throw new AntigravityEligibilityError(
            'proxy_unsupported',
            '当前节点不支持 WireGuard 代理配置，已阻断物理出口直连',
            { httpStatus: 422, code: 'vault_wireguard_unsupported' }
        );
    }

    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new AntigravityEligibilityError(
            'proxy_invalid',
            '代理地址无法解析，已阻断物理出口直连',
            { httpStatus: 400, code: 'vault_proxy_invalid' }
        );
    }

    const proto = parsed.protocol.toLowerCase();
    if (!['http:', 'https:', 'socks5:', 'socks5h:', 'socks4:', 'socks4a:'].includes(proto)) {
        throw new AntigravityEligibilityError(
            'proxy_invalid',
            `不支持的代理协议 (${proto})，已阻断物理出口直连`,
            { httpStatus: 400, code: 'vault_proxy_invalid' }
        );
    }
    const portNum = Number(parsed.port);
    if (!parsed.hostname || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        throw new AntigravityEligibilityError(
            'proxy_invalid',
            '代理地址缺少有效主机或端口，已阻断物理出口直连',
            { httpStatus: 400, code: 'vault_proxy_invalid' }
        );
    }

    if (proto === 'socks5:') {
        return trimmed.replace(/^socks5:\/\//i, 'socks5h://');
    }
    if (proto === 'socks4:') {
        return trimmed.replace(/^socks4:\/\//i, 'socks4a://');
    }
    return trimmed;
}

const cfgStr = (v) => '"' + String(v)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '') + '"';

function buildScrubbedCurlEnv(baseEnv = process.env) {
    const clean = { ...baseEnv };
    for (const k of PROXY_ENV_KEYS) {
        delete clean[k];
    }
    return clean;
}

function runCurlStdinOnce(configText, cleanEnv) {
    return new Promise((resolve) => {
        const c = spawn('curl', ['-q', '-sS', '-K', '-'], {
            stdio: ['pipe', 'pipe', 'pipe'],
            env: cleanEnv
        });
        let out = '';
        let err = '';
        c.stdout.on('data', (d) => { out += d; });
        c.stderr.on('data', (d) => { err += d; });
        c.on('error', (e) => resolve({
            ok: false,
            code: -1,
            status: 0,
            body: '',
            error: redactAntigravitySecrets(String((e && e.message) || e))
        }));
        c.on('close', (code) => {
            const i = out.lastIndexOf('\n');
            const status = Number((i >= 0 ? out.slice(i + 1) : '').trim()) || 0;
            const body = i >= 0 ? out.slice(0, i) : out;
            const rawErr = code === 0 ? '' : (err.trim().slice(0, 200) || ('curl exit ' + code));
            resolve({
                ok: code === 0 && status >= 200 && status < 300,
                code: code ?? -1,
                status,
                body,
                error: redactAntigravitySecrets(rawErr)
            });
        });
        c.stdin.end(configText);
    });
}

/**
 * Fail-closed curl request helper:
 * - Credentials, headers, body, and proxy are passed ONLY via stdin (`-K -`).
 * - When `proxy` is configured, sets `noproxy = ""` and scrubs OS proxy env vars so NO_PROXY / ~/.curlrc
 *   can never bypass the proxy to physical host egress.
 * - Retries transient proxy drops strictly over the exact same `proxy` (never direct fallback).
 */
export async function proxiedCurlRequest({
    method = 'GET',
    url,
    form = null,
    json = null,
    headers = {},
    proxy = '',
    requireProxy = false,
    timeoutMs = 25,
    retries = 1,
    env = process.env
}) {
    const normalizedProxy = normalizeProxyForCurl(proxy, { requireProxy, targetUrl: url, env });
    const lines = [
        'url = ' + cfgStr(url),
        'request = ' + cfgStr(method),
        'max-time = ' + Math.max(1, Number(timeoutMs) || 25),
        'silent',
        'show-error',
        'write-out = "\\n%{http_code}"'
    ];
    for (const [k, v] of Object.entries(headers || {})) {
        lines.push('header = ' + cfgStr(k + ': ' + v));
    }
    if (form) {
        lines.push('header = "Content-Type: application/x-www-form-urlencoded"');
        lines.push('data = ' + cfgStr(new URLSearchParams(form).toString()));
    } else if (json !== null && json !== undefined) {
        lines.push('header = "Content-Type: application/json"');
        lines.push('data = ' + cfgStr(JSON.stringify(json)));
    }
    if (normalizedProxy) {
        lines.push('proxy = ' + cfgStr(normalizedProxy));
        lines.push('noproxy = ""');
    }

    const configText = lines.join('\n') + '\n';
    const cleanEnv = buildScrubbedCurlEnv(env);
    const maxRetries = normalizedProxy ? Math.max(0, Math.min(3, Number(retries) || 0)) : 0;

    let lastRes = null;
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        if (attempt > 0) {
            await sleep(attempt === 1 ? 300 : 700);
        }
        lastRes = await runCurlStdinOnce(configText, cleanEnv);
        if (lastRes.status > 0 || lastRes.code === 0) {
            return {
                ok: lastRes.ok,
                status: lastRes.status,
                body: lastRes.body,
                error: lastRes.error,
                proxyDisconnected: false
            };
        }
        if (!TRANSIENT_CURL_PROXY_EXIT_CODES.has(lastRes.code)) {
            break;
        }
    }

    const proxyDisconnected = Boolean(normalizedProxy && lastRes && lastRes.status === 0);
    return {
        ok: false,
        status: lastRes ? lastRes.status : 0,
        body: lastRes ? lastRes.body : '',
        error: lastRes ? lastRes.error : 'curl failed',
        proxyDisconnected
    };
}

const cmpSemver = (a, b) => {
    const pa = String(a).split('.').map(Number);
    const pb = String(b).split('.').map(Number);
    for (let i = 0; i < 3; i += 1) {
        const d = (pa[i] || 0) - (pb[i] || 0);
        if (d) return d;
    }
    return 0;
};

export function buildAntigravityUserAgent(version, hub = ANTIGRAVITY_HUB_PROFILE) {
    const v = String(version || '').trim() || hub.fallbackVersion;
    const keys = Object.keys(hub.changelists).sort(cmpSemver);
    let cl = hub.changelists[v];
    if (!cl) {
        let best = null;
        for (const k of keys) {
            if (cmpSemver(k, v) <= 0) best = k;
        }
        cl = best ? hub.changelists[best] : '';
    }
    const meta = [
        'aidev_client',
        'os_type=' + hub.osType,
        'arch=' + hub.arch,
        cl ? 'cl=' + cl : '',
        'auth_method=' + hub.authMethod
    ].filter(Boolean).join('; ');
    return 'antigravity/' + hub.clientChannel + '/' + v + ' (' + meta + ')';
}

export const sanitizeAntigravityValidationUrl = (link) => {
    try {
        const raw = String(link || '');
        if (raw.length > 8192 || /[\u0000-\u001f\u007f]/.test(raw)) return '';
        const u = new URL(raw);
        if (
            u.protocol !== 'https:'
            || !['accounts.google.com', 'myaccount.google.com'].includes(u.hostname)
            || u.username
            || u.password
            || (u.port && u.port !== '443')
        ) {
            return '';
        }
        return raw;
    } catch {
        return '';
    }
};

export function formatValidationUrlForAccount(rawUrl, email) {
    const cleanUrl = sanitizeAntigravityValidationUrl(rawUrl);
    const mail = String(email || '').trim().toLowerCase();
    if (!cleanUrl || !mail) return cleanUrl || String(rawUrl || '');
    try {
        const url = new URL(cleanUrl);
        for (const key of ['authuser', 'login_hint', 'Email']) {
            const current = url.searchParams.get(key);
            const hasExplicit = Boolean(current && current.trim() && (key !== 'authuser' || !/^\d+$/.test(current.trim())));
            if (!hasExplicit) {
                url.searchParams.delete(key);
                url.searchParams.append(key, mail);
            }
        }
        return url.toString();
    } catch {
        return cleanUrl;
    }
}

function parseJsonSafe(body) {
    try {
        return JSON.parse(body);
    } catch {
        return null;
    }
}

const pick = (obj, camel, snake) => (
    obj && obj[camel] !== undefined
        ? obj[camel]
        : (obj && obj[snake] !== undefined ? obj[snake] : undefined)
);

export const tiersOf = (assist, name) => {
    const v = pick(assist, name, name.replace(/[A-Z]/g, (c) => '_' + c.toLowerCase()));
    return Array.isArray(v) ? v : [];
};

export const isDefaultTier = (t) => pick(t, 'isDefault', 'is_default') === true;

export const requiresUserDefinedProject = (t) => (
    pick(t, 'userDefinedCloudaicompanionProject', 'user_defined_cloudaicompanion_project') === true
);

/**
 * Supports all Google Cloud Code tier schemas:
 * - `{ id: "standard-tier" }` (current `allowedTiers` / `currentTier`)
 * - `{ tierId: "free-tier" }` / `{ tier_id: "free-tier" }` (current `ineligibleTiers`)
 * - `{ tier: "free-tier" }` / `{ tier: { id: "free-tier" } }` (legacy)
 */
export const extractTierId = (t) => {
    if (!t || typeof t !== 'object') return '';
    for (const candidate of [
        t.id,
        pick(t, 'tierId', 'tier_id'),
        typeof t.tier === 'string' ? t.tier : (t.tier && typeof t.tier.id === 'string' ? t.tier.id : '')
    ]) {
        if (typeof candidate === 'string' && candidate.trim()) {
            return candidate.trim();
        }
    }
    return '';
};

export const extractReasonCode = (t) => {
    const r = pick(t, 'reasonCode', 'reason_code');
    return (typeof r === 'string' && /^[A-Z0-9_]{1,80}$/.test(r)) ? r : '';
};

export const extractProjectId = (v) => {
    if (!v || typeof v !== 'object') return '';
    for (const k of ['cloudaicompanionProject', 'projectId', 'project']) {
        const x = v[k];
        if (typeof x === 'string' && x.trim()) return x.trim();
        if (x && typeof x === 'object' && typeof x.id === 'string' && x.id.trim()) return x.id.trim();
    }
    return '';
};

/**
 * Selects the managed tier to auto-onboard (`free-tier` / consumer managed project).
 * Excludes BYO-GCP tiers (`userDefinedCloudaicompanionProject: true`, e.g. `standard-tier` without a GCP project)
 * unless already active in `currentTier`.
 */
export const selectManagedOnboardTier = (assist) => {
    const allowed = tiersOf(assist, 'allowedTiers');
    const managedDefault = allowed.find((t) => !requiresUserDefinedProject(t) && isDefaultTier(t) && extractTierId(t));
    if (managedDefault) return extractTierId(managedDefault);
    const managedAny = allowed.find((t) => !requiresUserDefinedProject(t) && extractTierId(t));
    if (managedAny) return extractTierId(managedAny);
    const cur = pick(assist, 'currentTier', 'current_tier');
    if (cur && !requiresUserDefinedProject(cur) && extractTierId(cur)) return extractTierId(cur);
    return 'free-tier';
};

export const extractUsesGcpTos = (assist) => {
    const cur = pick(assist, 'currentTier', 'current_tier');
    const a = cur ? pick(cur, 'usesGcpTos', 'uses_gcp_tos') : undefined;
    if (typeof a === 'boolean') return a;
    const allowed = tiersOf(assist, 'allowedTiers');
    const d = allowed.find((t) => !requiresUserDefinedProject(t) && isDefaultTier(t))
        || allowed.find((t) => isDefaultTier(t));
    const b = d ? pick(d, 'usesGcpTos', 'uses_gcp_tos') : undefined;
    return b === true;
};

export const extractValidationChallenge = (assist) => {
    const want = selectManagedOnboardTier(assist);
    const ineligible = tiersOf(assist, 'ineligibleTiers');
    const hit = ineligible.find((t) => {
        if (extractReasonCode(t) !== 'VALIDATION_REQUIRED') return false;
        const id = extractTierId(t);
        return !id || id === want || id === 'free-tier';
    }) || ineligible.find((t) => extractReasonCode(t) === 'VALIDATION_REQUIRED');
    if (!hit) return '';
    return sanitizeAntigravityValidationUrl(pick(hit, 'validationUrl', 'validation_url')) || 'required';
};

export async function refreshAntigravityAccessToken({
    refreshToken,
    proxy = '',
    requireProxy = true,
    clientSecret = '',
    env = process.env
}) {
    if (!refreshToken || !String(refreshToken).trim()) {
        throw new AntigravityEligibilityError(
            'token_missing',
            '该账号未保存有效的反重力 refresh_token',
            { httpStatus: 404, code: 'oauth_token_not_found' }
        );
    }
    const resolvedSecret = clientSecret || resolveAntigravityClientSecret({ env });
    const r = await proxiedCurlRequest({
        method: 'POST',
        url: GOOGLE_OAUTH_TOKEN_URL,
        form: {
            client_id: ANTIGRAVITY_CLIENT_ID,
            client_secret: resolvedSecret,
            refresh_token: String(refreshToken).trim(),
            grant_type: 'refresh_token'
        },
        headers: { 'User-Agent': 'Go-http-client/2.0' },
        proxy,
        requireProxy,
        timeoutMs: 25,
        retries: 1,
        env
    });
    if (r.proxyDisconnected) {
        throw new AntigravityEligibilityError(
            'proxy_disconnected',
            '账号代理连接中断或被上游拒绝，已触发断流保护（阻断物理出口直连）',
            { httpStatus: 422, code: 'vault_proxy_unreachable', proxyDisconnected: true }
        );
    }
    const j = parseJsonSafe(r.body);
    if (!r.ok || !j || j.error || !j.access_token) {
        const desc = String((j && (j.error_description || j.error)) || r.error || ('HTTP ' + r.status)).slice(0, 140);
        const oauthError = j && j.error ? String(j.error) : '';
        throw new AntigravityEligibilityError(
            'refresh',
            'Google 刷新令牌失败: ' + redactAntigravitySecrets(desc),
            {
                httpStatus: oauthError === 'invalid_grant' ? 422 : (r.status || 502),
                oauthError,
                code: oauthError === 'invalid_grant' ? 'oauth_invalid_grant' : 'oauth_refresh_failed'
            }
        );
    }
    return {
        access_token: String(j.access_token || ''),
        refresh_token: j.refresh_token ? String(j.refresh_token) : '',
        expires_in: Number(j.expires_in) || 3600,
        token_type: String(j.token_type || 'Bearer'),
        id_token: j.id_token ? String(j.id_token) : '',
        scope: j.scope ? String(j.scope) : ''
    };
}

export async function callAntigravityRpc({
    accessToken,
    version = '1.5.31',
    path,
    body,
    proxy = '',
    requireProxy = true,
    baseUrl = ANTIGRAVITY_CLOUDCODE_BASE_URL,
    env = process.env
}) {
    const r = await proxiedCurlRequest({
        method: 'POST',
        url: String(baseUrl || ANTIGRAVITY_CLOUDCODE_BASE_URL).replace(/\/+$/, '') + '/' + path,
        json: body,
        headers: {
            Authorization: 'Bearer ' + accessToken,
            'User-Agent': buildAntigravityUserAgent(version)
        },
        proxy,
        requireProxy,
        timeoutMs: 30,
        retries: 1,
        env
    });
    if (r.proxyDisconnected) {
        return {
            error: new AntigravityEligibilityError(
                'proxy_disconnected',
                '账号代理在访问反重力接口时中断或被拒绝，已触发断流保护（阻断物理出口直连）',
                { httpStatus: 422, code: 'vault_proxy_unreachable', proxyDisconnected: true }
            )
        };
    }
    const value = parseJsonSafe(r.body);
    const err = value && value.error && typeof value.error === 'object' ? value.error : null;
    if (r.status === 403 || (r.ok && err)) {
        const details = Array.isArray(err && err.details) ? err.details : [];
        const challenge = details.find((d) => d && d.reason === 'VALIDATION_REQUIRED');
        if (challenge) {
            const md = (challenge && challenge.metadata) || {};
            const link = sanitizeAntigravityValidationUrl(md.validation_url || md.validationUrl)
                || (details
                    .filter((d) => d && d['@type'] === 'type.googleapis.com/google.rpc.Help')
                    .flatMap((d) => Array.isArray(d.links) ? d.links : [])
                    .map((l) => sanitizeAntigravityValidationUrl(l && l.url))
                    .find(Boolean) || '');
            return { challenge: link || 'required' };
        }
        return {
            error: new AntigravityEligibilityError(
                'antigravity',
                '反重力接口 ' + path + ' 返回 ' + r.status + ': ' + redactAntigravitySecrets(String((err && err.message) || r.error || '').slice(0, 120)),
                { httpStatus: r.status || 502 }
            )
        };
    }
    if (!r.ok) {
        return {
            error: new AntigravityEligibilityError(
                'antigravity',
                '反重力接口 ' + path + ' 连接失败: ' + redactAntigravitySecrets(r.error || ('HTTP ' + r.status)).slice(0, 120),
                { httpStatus: r.status || 502 }
            )
        };
    }
    return { value: value === null ? {} : value };
}

export async function ensureAntigravityProject({
    accessToken,
    version = '1.5.31',
    proxy = '',
    requireProxy = true,
    onboardIfEligible = true,
    baseUrl = ANTIGRAVITY_CLOUDCODE_BASE_URL,
    log = () => {},
    env = process.env
}) {
    const load = async () => {
        const r = await callAntigravityRpc({
            accessToken,
            version,
            proxy,
            requireProxy,
            baseUrl,
            env,
            path: 'v1internal:loadCodeAssist',
            body: { metadata: { ideType: 'ANTIGRAVITY' } }
        });
        if (r.challenge) return { challenge: r.challenge };
        if (r.error) throw r.error;
        return { assist: r.value };
    };

    const first = await load();
    if (first.challenge) {
        return { eligibility: 'verification', validationUrl: first.challenge, projectId: '', reasons: ['VALIDATION_REQUIRED'] };
    }
    const assist = first.assist;
    const tos = extractUsesGcpTos(assist);
    let project = extractProjectId(assist);
    const curTier = pick(assist, 'currentTier', 'current_tier');
    const curTierId = curTier ? extractTierId(curTier) : '';
    if (project) {
        log('反重力项目已存在: ' + project);
        return { eligibility: 'ready', projectId: project, isGcpTos: tos, tierId: curTierId || 'free-tier', reasons: [] };
    }

    const tierId = selectManagedOnboardTier(assist);
    const ineligible = tiersOf(assist, 'ineligibleTiers');
    const challenge = extractValidationChallenge(assist);
    if (challenge) {
        log('反重力要求先做人工验证（VALIDATION_REQUIRED）');
        return { eligibility: 'verification', validationUrl: challenge, projectId: '', tierId, reasons: ['VALIDATION_REQUIRED'] };
    }

    const allowed = tiersOf(assist, 'allowedTiers');
    const hasManagedAllowed = allowed.some((t) => !requiresUserDefinedProject(t) && extractTierId(t));
    if (!curTier && !hasManagedAllowed) {
        const reason = ineligible.filter((t) => {
            const id = extractTierId(t);
            return !id || id === tierId || id === 'free-tier';
        }).map(extractReasonCode).find(Boolean)
            || ineligible.map(extractReasonCode).find(Boolean);
        if (reason) return { eligibility: 'ineligible', projectId: '', reasons: [reason], tierId };
    }

    if (!onboardIfEligible) {
        return { eligibility: 'unknown', projectId: '', reasons: ['pending_onboard'], tierId };
    }

    const body = {
        tier_id: tierId,
        metadata: { ide_type: 'ANTIGRAVITY', ide_version: version, ide_name: 'antigravity' }
    };
    for (let attempt = 0; attempt < 5; attempt += 1) {
        const op = await callAntigravityRpc({
            accessToken,
            version,
            proxy,
            requireProxy,
            baseUrl,
            env,
            path: 'v1internal:onboardUser',
            body
        });
        if (op.challenge) {
            return { eligibility: 'verification', validationUrl: op.challenge, projectId: '', tierId, reasons: ['VALIDATION_REQUIRED'] };
        }
        if (op.error) throw op.error;
        if (op.value && op.value.done === true) {
            project = extractProjectId(op.value.response || {});
            if (project) {
                log('反重力项目已开通: ' + project + '（档位 ' + tierId + '）');
                return { eligibility: 'ready', projectId: project, isGcpTos: tos, tierId, reasons: [] };
            }
            const again = await load();
            if (again.challenge) {
                return { eligibility: 'verification', validationUrl: again.challenge, projectId: '', tierId, reasons: ['VALIDATION_REQUIRED'] };
            }
            project = extractProjectId(again.assist);
            if (project) {
                return { eligibility: 'ready', projectId: project, isGcpTos: extractUsesGcpTos(again.assist), tierId, reasons: [] };
            }
            const ch2 = extractValidationChallenge(again.assist);
            if (ch2) {
                return { eligibility: 'verification', validationUrl: ch2, projectId: '', tierId, reasons: ['VALIDATION_REQUIRED'] };
            }
            const reasons = [...new Set([...tiersOf(again.assist, 'ineligibleTiers'), ...ineligible].map(extractReasonCode).filter(Boolean))];
            return reasons.length
                ? { eligibility: 'ineligible', projectId: '', reasons, tierId }
                : { eligibility: 'unknown', projectId: '', reasons: ['开通完成后仍未返回项目 ID'], tierId };
        }
        if (attempt < 4) await sleep(2000);
    }
    return { eligibility: 'unknown', projectId: '', reasons: ['onboardUser 5 次仍未完成'], tierId };
}

export async function fetchAntigravityAvailableModels({
    accessToken,
    version = '1.5.31',
    projectId,
    proxy = '',
    requireProxy = true,
    baseUrl = ANTIGRAVITY_CLOUDCODE_BASE_URL,
    env = process.env
}) {
    const r = await callAntigravityRpc({
        accessToken,
        version,
        proxy,
        requireProxy,
        baseUrl,
        env,
        path: 'v1internal:fetchAvailableModels',
        body: { project: projectId }
    });
    if (r.error) throw r.error;
    const v = r.value || {};
    const models = v.models && typeof v.models === 'object'
        ? Object.keys(v.models).map((k) => k.trim().toLowerCase()).filter(Boolean)
        : [];
    return {
        models,
        webSearchModelIds: Array.isArray(v.webSearchModelIds) ? v.webSearchModelIds.map(String) : []
    };
}

/**
 * End-to-end live probe + optional project onboarding + model catalog count over a mandatory account proxy.
 * Never touches physical host egress.
 */
export async function probeAndEnsureAntigravityEligibility({
    refreshToken = '',
    accessToken = '',
    email = '',
    version = '1.5.31',
    proxy,
    requireProxy = true,
    onboardIfEligible = true,
    clientSecret = '',
    baseUrl = ANTIGRAVITY_CLOUDCODE_BASE_URL,
    log = () => {},
    env = process.env
}) {
    const safeProxy = normalizeProxyForCurl(proxy, { requireProxy, targetUrl: GOOGLE_OAUTH_TOKEN_URL, env });
    let effectiveAccessToken = String(accessToken || '').trim();
    let refreshedTokens = null;

    if (refreshToken && String(refreshToken).trim()) {
        refreshedTokens = await refreshAntigravityAccessToken({
            refreshToken: String(refreshToken).trim(),
            proxy: safeProxy,
            requireProxy,
            clientSecret,
            env
        });
        effectiveAccessToken = refreshedTokens.access_token;
    }
    if (!effectiveAccessToken) {
        throw new AntigravityEligibilityError(
            'token_missing',
            '缺少可用的反重力 OAuth 访问令牌',
            { httpStatus: 404, code: 'oauth_token_not_found' }
        );
    }

    const pr = await ensureAntigravityProject({
        accessToken: effectiveAccessToken,
        version,
        proxy: safeProxy,
        requireProxy,
        onboardIfEligible,
        baseUrl,
        log,
        env
    });

    const isReady = pr.eligibility === 'ready';
    let modelsCount = 0;
    let modelsError = null;
    if (isReady && pr.projectId) {
        try {
            const cat = await fetchAntigravityAvailableModels({
                accessToken: effectiveAccessToken,
                version,
                projectId: pr.projectId,
                proxy: safeProxy,
                requireProxy,
                baseUrl,
                env
            });
            modelsCount = Array.isArray(cat.models) ? cat.models.length : 0;
        } catch (err) {
            modelsError = redactAntigravitySecrets(String((err && err.message) || err).slice(0, 140));
            log('读取可用模型列表失败: ' + modelsError);
        }
    }

    const rawValidationUrl = pr.validationUrl && pr.validationUrl !== 'required'
        ? sanitizeAntigravityValidationUrl(pr.validationUrl)
        : '';
    const formattedValidationUrl = rawValidationUrl
        ? formatValidationUrlForAccount(rawValidationUrl, email)
        : null;
    const validationRequired = !isReady && Boolean(pr.validationUrl || pr.eligibility === 'verification');

    return {
        ok: isReady,
        eligibility: pr.eligibility || 'unknown',
        validationRequired,
        validationUrl: formattedValidationUrl,
        projectId: pr.projectId || '',
        tierId: pr.tierId || 'free-tier',
        isGcpTos: Boolean(pr.isGcpTos),
        modelsCount: isReady ? modelsCount : 0,
        modelsError,
        reasons: Array.isArray(pr.reasons) ? pr.reasons : [],
        checkedAt: new Date().toISOString(),
        refreshedTokens
    };
}
