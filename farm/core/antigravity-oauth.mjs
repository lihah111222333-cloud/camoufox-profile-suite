// antigravity-oauth.mjs —— 反重力（Antigravity）Google OAuth：取 refresh_token、核对身份、开通项目
//
// 参数与流程从 cockpit-tools 移植：
//   src-tauri/src/modules/oauth.rs（授权 URL / 换令牌 / 刷新 / userinfo）
//   src-tauri/src/modules/oauth_server.rs（回环回调 + state 校验）
//   src-tauri/src/modules/unified_account_antigravity_provider.rs（loadCodeAssist / onboardUser / fetchAvailableModels 与资格判断）
// 只依赖 Node 内置模块。HTTP 一律走 curl，密钥与令牌经标准输入传给 curl，不进进程参数、不进日志。
//
// 结果是三件事，分开记，互相不能顶替：
//   token       授权码换到令牌，并且拿到了 refresh_token
//   identity    userinfo 返回的邮箱就是目标账号
//   eligibility 反重力后端的资格：ready（已拿到项目）/ verification（要人工做验证）/ ineligible（选定档位不可用）/ unknown
// 规矩：
//   · state 每次随机、一次性、限时；回调时恒定时间比对；带 error 的回调按失败处理，不重试授权
//   · 令牌只写 farm/state/antigravity-tokens.jsonl（600，已 gitignore），里面不放密码和 2FA；账本只记事件与状态
//   · 日志里不出现完整回调地址、令牌、原始响应；风控页（人机验证等）立即停，交人工
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';

const ROOT = new URL('../../', import.meta.url).pathname.replace(/\/$/, '');
export const CLIENT_ID = '1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com';
const AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const USERINFO_URL = 'https://www.googleapis.com/oauth2/v2/userinfo?alt=json';
export const ANTIGRAVITY_BASE_URL = 'https://daily-cloudcode-pa.googleapis.com';
export const SCOPES = Object.freeze([
    'openid',
    'https://www.googleapis.com/auth/cloud-platform',
    'https://www.googleapis.com/auth/userinfo.email',
    'https://www.googleapis.com/auth/userinfo.profile',
    'https://www.googleapis.com/auth/cclog',
    'https://www.googleapis.com/auth/experimentsandconfigs',
    'https://www.googleapis.com/auth/aicode',
]);
export const TOKEN_FILE = ROOT + '/farm/state/antigravity-tokens.jsonl';
export const LEDGER = ROOT + '/farm/state/accounts-qr.jsonl';
const HUB_MANIFEST_URL = 'https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/darwin_arm64.json';
// 与 cockpit-tools 的 sidecars/super-ai-tools-gateway/shared_assets/antigravity_hub_profile.json 一致
export const HUB = Object.freeze({
    fallbackVersion: '1.5.19', clientChannel: 'cli', osType: 'darwin', arch: 'arm64', authMethod: 'consumer',
    changelists: Object.freeze({ '1.5.13': '1025641825', '1.5.19': '1031513713' }),
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class OAuthError extends Error {
    constructor(stage, message, extra = {}) {
        super(message);
        this.name = 'OAuthError';
        this.stage = stage;
        Object.assign(this, extra);
    }
}

const redact = (s) => String(s || '')
    .replace(/1\/\/[A-Za-z0-9_\-]+/g, '1//<rt>')
    .replace(/ya29\.[A-Za-z0-9_\-.]+/g, 'ya29.<at>')
    .replace(/GOCSPX-[A-Za-z0-9_\-]+/g, 'GOCSPX-<secret>')
    .replace(/[A-Z2-7]{32,}/g, '<b32>');

/** 客户端密钥：优先环境变量；否则从本机 cockpit-tools 源码里读（那份源码是领导的工程，密钥是反重力官方客户端的公开常量） */
export function clientSecret() {
    const fromEnv = String(process.env.ANTIGRAVITY_OAUTH_CLIENT_SECRET || '').trim();
    if (fromEnv) return fromEnv;
    const explicitDir = typeof process.env.COCKPIT_TOOLS_DIR === 'string' && process.env.COCKPIT_TOOLS_DIR.trim()
        ? process.env.COCKPIT_TOOLS_DIR.trim()
        : null;
    const candidateBases = explicitDir
        ? [explicitDir]
        : [
            '/Volumes/hello/wj/cockpit-tools',
            '/Volumes/hello/wj/super-ai-tools',
            '/Users/rich/Desktop/develop/work/cockpit-tools/cockpit-tools',
        ];
    const relSources = [
        ['/src-tauri/src/modules/oauth.rs', /^const CLIENT_SECRET: &str = "([^"]+)"/m],
        ['/sidecars/super-ai-tools-gateway/third_party/CLIProxyAPI/internal/auth/antigravity/constants.go', /ClientSecret\s*=\s*"([^"]+)"/],
        ['/scripts/antigravity-verify-cli.mjs', /OAUTH_CLIENT_SECRET\s*=\s*'([^']+)'/],
    ];
    for (const base of candidateBases) {
        for (const [rel, re] of relSources) {
            try { const m = fs.readFileSync(base + rel, 'utf8').match(re); if (m && m[1]) return m[1]; } catch { /* 下一个来源 */ }
        }
    }
    throw new OAuthError('config', '拿不到反重力 OAuth 客户端密钥：设 ANTIGRAVITY_OAUTH_CLIENT_SECRET，或保证 cockpit-tools 源码在原位（可用 COCKPIT_TOOLS_DIR 指定）');
}

// ---------------------------------------------------------------- HTTP（curl，配置走标准输入，严格代理防直连泄漏）

const PROXY_ENV_KEYS = [
    'HTTP_PROXY', 'http_proxy',
    'HTTPS_PROXY', 'https_proxy',
    'ALL_PROXY', 'all_proxy',
    'NO_PROXY', 'no_proxy',
];
const TRANSIENT_PROXY_EXIT_CODES = new Set([7, 28, 35, 52, 56, 97]);

function isLoopbackUrl(rawUrl) {
    try {
        const u = new URL(String(rawUrl || ''));
        return u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]' || u.hostname === '::1';
    } catch {
        return false;
    }
}

export function normalizeCurlProxy(rawProxy, { requireProxy = false, targetUrl = '' } = {}) {
    const enforce = Boolean(
        requireProxy
        || process.env.CAMOUFOX_DISABLE_DIRECT_EGRESS === '1'
        || process.env.CAMOUFOX_REQUIRE_PROXY === '1'
    );
    const trimmed = typeof rawProxy === 'string' ? rawProxy.trim() : '';
    if (!trimmed) {
        if (enforce && !isLoopbackUrl(targetUrl)) {
            throw new OAuthError('proxy_required', '禁止无代理直连物理出口：缺少有效的账号绑定代理', { httpStatus: 0 });
        }
        return '';
    }
    if (/[\r\n\0]/.test(trimmed) || /^wireguard:\/\//i.test(trimmed)) {
        throw new OAuthError('proxy_invalid', '账号代理格式不支持或包含非法字符，已阻断物理出口直连', { httpStatus: 0 });
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new OAuthError('proxy_invalid', '账号代理地址无法解析，已阻断物理出口直连', { httpStatus: 0 });
    }
    const proto = parsed.protocol.toLowerCase();
    const portNum = Number(parsed.port);
    if (!['http:', 'https:', 'socks5:', 'socks5h:', 'socks4:', 'socks4a:'].includes(proto) || !parsed.hostname || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        throw new OAuthError('proxy_invalid', '账号代理协议或端口无效，已阻断物理出口直连', { httpStatus: 0 });
    }
    if (proto === 'socks5:') return trimmed.replace(/^socks5:\/\//i, 'socks5h://');
    if (proto === 'socks4:') return trimmed.replace(/^socks4:\/\//i, 'socks4a://');
    return trimmed;
}

const cfgStr = (v) => '"' + String(v)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '') + '"';

function runCurlStdinOnce(configText, cleanEnv) {
    return new Promise((resolve) => {
        const c = spawn('curl', ['-q', '-sS', '-K', '-'], { stdio: ['pipe', 'pipe', 'pipe'], env: cleanEnv });
        let out = '', err = '';
        c.stdout.on('data', (d) => { out += d; });
        c.stderr.on('data', (d) => { err += d; });
        c.on('error', (e) => resolve({ ok: false, code: -1, status: 0, body: '', error: String(e && e.message || e) }));
        c.on('close', (code) => {
            const i = out.lastIndexOf('\n');
            const status = Number((i >= 0 ? out.slice(i + 1) : '').trim()) || 0;
            const body = i >= 0 ? out.slice(0, i) : out;
            resolve({
                ok: code === 0 && status >= 200 && status < 300,
                code: code ?? -1,
                status,
                body,
                error: code === 0 ? '' : (err.trim().slice(0, 160) || ('curl exit ' + code)),
            });
        });
        c.stdin.end(configText);
    });
}

/** 发一个请求：{ method, url, form | json, headers, proxy, requireProxy, ipv4Only, timeoutMs } → { ok, status, body }。密钥与令牌只经标准输入，代理断流绝不回退物理出口。 */
export async function curlRequest({ method = 'GET', url, form = null, json = null, headers = {}, proxy = '', requireProxy = false, ipv4Only = true, timeoutMs = 25, retries = 1 }) {
    const normalizedProxy = normalizeCurlProxy(proxy, { requireProxy, targetUrl: url });
    const lines = ['url = ' + cfgStr(url), 'request = ' + cfgStr(method), 'max-time = ' + Number(timeoutMs), 'silent', 'show-error', 'write-out = "\\n%{http_code}"'];
    const hasIpv6Literal = /:\/\/\[[0-9a-fA-F:]+\]/.test(String(url || '')) || /:\/\/(?:[^@]+@)?\[[0-9a-fA-F:]+\]/.test(String(normalizedProxy || ''));
    if (ipv4Only !== false && !hasIpv6Literal) {
        lines.push('ipv4');
    }
    for (const [k, v] of Object.entries(headers || {})) lines.push('header = ' + cfgStr(k + ': ' + v));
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
    const cleanEnv = { ...process.env };
    for (const k of PROXY_ENV_KEYS) delete cleanEnv[k];
    const configText = lines.join('\n') + '\n';
    const maxRetries = normalizedProxy ? Math.max(0, Math.min(2, Number(retries) || 0)) : 0;
    let last = null;
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        if (attempt > 0) await sleep(300);
        last = await runCurlStdinOnce(configText, cleanEnv);
        if (last.status > 0 || last.code === 0) {
            return { ok: last.ok, status: last.status, body: last.body, error: last.error };
        }
        if (!TRANSIENT_PROXY_EXIT_CODES.has(last.code)) break;
    }
    return {
        ok: false,
        status: last ? last.status : 0,
        body: last ? last.body : '',
        error: last ? last.error : 'curl failed',
        proxyDisconnected: Boolean(normalizedProxy && last && last.status === 0),
    };
}

function parseJson(body) { try { return JSON.parse(body); } catch { return null; } }

const cmpSemver = (a, b) => {
    const pa = String(a).split('.').map(Number), pb = String(b).split('.').map(Number);
    for (let i = 0; i < 3; i += 1) { const d = (pa[i] || 0) - (pb[i] || 0); if (d) return d; }
    return 0;
};

/** 起一个本地 HTTP 代理（ops/scripts/http2socks.mjs）把出站请求送到指定隧道出口，仅监听 127.0.0.1、封禁内网直连旁路且与浏览器统一 IPv4 出口 */
export async function startLocalProxy(socksEntry, { log = () => {}, ipv4Only = true } = {}) {
    if (!socksEntry) return null;
    const safeUpstream = normalizeCurlProxy(socksEntry, { requireProxy: true, targetUrl: 'https://api4.ipify.org' });
    const port = await new Promise((resolve) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); });
    const h2sArgs = [ROOT + '/ops/scripts/http2socks.mjs', '--upstream', safeUpstream, '--port', String(port), '--bind', '127.0.0.1', '--block-private'];
    if (ipv4Only !== false) h2sArgs.push('--ipv4-only');
    const child = spawn('node', h2sArgs, { stdio: 'ignore' });
    const url = 'http://127.0.0.1:' + port;
    for (let i = 0; i < 8; i += 1) {
        await sleep(1500);
        const probeUrl = ipv4Only !== false ? 'https://api4.ipify.org' : 'https://api.ipify.org';
        let r = await curlRequest({ url: probeUrl, proxy: url, ipv4Only, timeoutMs: 10, retries: 0 });
        if (!r.ok && probeUrl !== 'https://api.ipify.org') {
            r = await curlRequest({ url: 'https://api.ipify.org', proxy: url, ipv4Only: false, timeoutMs: 10, retries: 0 });
        }
        if (r.ok && r.body.trim()) {
            const exitIp = r.body.trim();
            log('API 出站走账号出口 ' + exitIp + '（本地代理 ' + url + '）');
            const stop = () => { try { child.kill('SIGTERM'); } catch { /* ignore */ } };
            return { url, exitIp, stop, close: stop };
        }
    }
    try { child.kill('SIGTERM'); } catch { /* ignore */ }
    throw new OAuthError('proxy', '本地代理没起来，无法让 API 走账号出口');
}

// ---------------------------------------------------------------- 版本号与 UA（照 antigravity_cli_user_agent）

export function antigravityUserAgent(version, hub = HUB) {
    const v = String(version || '').trim() || hub.fallbackVersion;
    const keys = Object.keys(hub.changelists).sort(cmpSemver);
    let cl = hub.changelists[v];
    if (!cl) { let best = null; for (const k of keys) { if (cmpSemver(k, v) <= 0) best = k; } cl = best ? hub.changelists[best] : ''; }
    const meta = ['aidev_client', 'os_type=' + hub.osType, 'arch=' + hub.arch, cl ? 'cl=' + cl : '', 'auth_method=' + hub.authMethod].filter(Boolean).join('; ');
    return 'antigravity/' + hub.clientChannel + '/' + v + ' (' + meta + ')';
}

export async function fetchHubVersion({ proxy = '', requireProxy = false, log = () => {} } = {}) {
    const r = await curlRequest({ url: HUB_MANIFEST_URL, headers: { 'Cache-Control': 'no-cache' }, proxy, requireProxy, timeoutMs: 10 });
    const j = parseJson(r.body);
    const v = j && typeof j.version === 'string' && /^\d+\.\d+\.\d+$/.test(j.version.trim()) ? j.version.trim() : '';
    if (v) return v;
    log('版本清单没取到（HTTP ' + r.status + '），用内置版本 ' + HUB.fallbackVersion);
    return HUB.fallbackVersion;
}

// ---------------------------------------------------------------- 授权链接与回调

export function newState() { return crypto.randomBytes(32).toString('hex'); }

/** 与 cockpit-tools get_auth_url 同参数；login_hint 可选，只是预选账号，身份以 userinfo 为准 */
export function buildAuthUrl({ redirectUri, state, loginHint = '' }) {
    const q = new URLSearchParams();
    q.set('client_id', CLIENT_ID);
    q.set('redirect_uri', redirectUri);
    q.set('response_type', 'code');
    q.set('scope', SCOPES.join(' '));
    q.set('access_type', 'offline');
    q.set('prompt', 'consent');
    q.set('state', state);
    if (loginHint) q.set('login_hint', loginHint);
    return AUTH_URL + '?' + q.toString();
}

const sameState = (got, want) => {
    const a = Buffer.from(String(got || '')), b = Buffer.from(String(want || ''));
    return a.length === b.length && crypto.timingSafeEqual(a, b);
};

const DONE_HTML = '<!doctype html><meta charset="utf-8"><title>授权完成</title><body style="font-family:sans-serif;padding:40px">授权已完成，可以关闭这个页面。</body>';
const FAIL_HTML = '<!doctype html><meta charset="utf-8"><title>授权未完成</title><body style="font-family:sans-serif;padding:40px">授权没有完成，回到发起授权的程序查看原因。</body>';

/**
 * 本机回环回调监听（127.0.0.1 随机端口，/oauth-callback）。
 * 返回 { port, redirectUri, waitForCode, acceptFromBrowser, close }。
 * acceptFromBrowser(url)：浏览器里截到跳转地址时的备用入口，校验规则与监听完全相同；两者谁先到算谁，另一次忽略。
 */
export async function startCallbackServer({ state, timeoutMs = 10 * 60 * 1000 }) {
    let finish = () => {};
    const result = new Promise((resolve) => { finish = resolve; });
    let settled = false;
    let settledResult = null;
    let server = null;
    let timer = null;
    const shutdown = () => {
        clearTimeout(timer);
        if (!server) return;
        try { server.closeAllConnections?.(); } catch { /* ignore */ }
        try { server.close(); } catch { /* ignore */ }
    };
    const judge = (rawUrl) => {
        let u; try { u = new URL(String(rawUrl), 'http://127.0.0.1'); } catch { return { ok: false, error: '回调地址无法解析' }; }
        if (u.pathname !== '/oauth-callback') return { ok: false, error: '回调路径不对' };
        const states = u.searchParams.getAll('state'), codes = u.searchParams.getAll('code'), errs = u.searchParams.getAll('error');
        if (states.length !== 1 || !sameState(states[0], state)) return { ok: false, error: '回调 state 不匹配或缺失' };
        if (errs.length) return { ok: false, final: true, error: 'Google 返回错误: ' + errs.join(',').slice(0, 60) };
        if (codes.length !== 1 || !codes[0]) return { ok: false, error: '回调缺授权码' };
        return { ok: true, code: codes[0] };
    };
    const settle = (r, { closeImmediately = true } = {}) => {
        if (settled) return settledResult;
        settled = true;
        settledResult = r;
        clearTimeout(timer);
        if (closeImmediately) shutdown();
        finish(r);
        return r;
    };
    server = http.createServer((req, res) => {
        if (!String(req.url || '').startsWith('/oauth-callback')) {
            res.writeHead(404, { 'connection': 'close' }).end();
            return;
        }
        if (settled) {
            res.writeHead(409, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'connection': 'close' });
            res.end(FAIL_HTML);
            return;
        }
        const r = judge(req.url);
        const final = r.ok || r.final;
        // state 不对或参数缺失：只拒掉这一次（403），继续等真正的回调，不把整次授权判死
        res.writeHead(final ? 200 : 403, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'connection': 'close' });
        res.end(r.ok ? DONE_HTML : FAIL_HTML, () => {
            if (final) shutdown();
        });
        if (final) {
            settle(r, { closeImmediately: false });
            try { server.close(); } catch { /* ignore */ }
        }
    });
    await new Promise((res, rej) => { server.once('error', rej); server.listen(0, '127.0.0.1', res); });
    const port = server.address().port;
    timer = setTimeout(() => settle({ ok: false, error: '等待回调超时' }), timeoutMs);
    return {
        port,
        redirectUri: 'http://localhost:' + port + '/oauth-callback',
        waitForCode: () => result,
        acceptFromBrowser: (url) => {
            if (settled) return settledResult;
            const r = judge(url);
            if (r.ok || r.final) return settle(r);
            return r;
        },
        close: () => shutdown(),
    };
}

// ---------------------------------------------------------------- Google 令牌

async function tokenRequest(stage, form, { proxy = '', requireProxy = false } = {}) {
    const r = await curlRequest({ method: 'POST', url: TOKEN_URL, form, headers: { 'User-Agent': 'Go-http-client/2.0' }, proxy, requireProxy, timeoutMs: 25 });
    if (r.proxyDisconnected) {
        throw new OAuthError('proxy_disconnected', 'Google ' + (stage === 'exchange' ? '换令牌' : '刷新令牌') + '时账号代理断流，已阻断物理出口直连', { httpStatus: 0, proxyDisconnected: true });
    }
    const j = parseJson(r.body);
    if (!r.ok || !j || j.error) {
        const desc = String((j && (j.error_description || j.error)) || r.error || ('HTTP ' + r.status)).slice(0, 120);
        throw new OAuthError(stage, 'Google ' + (stage === 'exchange' ? '换令牌' : '刷新令牌') + '失败: ' + redact(desc), { httpStatus: r.status, oauthError: j && j.error ? String(j.error) : '' });
    }
    return {
        access_token: String(j.access_token || ''),
        refresh_token: j.refresh_token ? String(j.refresh_token) : '',
        expires_in: Number(j.expires_in) || 0,
        token_type: String(j.token_type || 'Bearer'),
        id_token: j.id_token ? String(j.id_token) : '',
        scope: j.scope ? String(j.scope) : '',
    };
}

export async function exchangeCode({ code, redirectUri, proxy = '', requireProxy = false }) {
    return tokenRequest('exchange', { client_id: CLIENT_ID, client_secret: clientSecret(), code, redirect_uri: redirectUri, grant_type: 'authorization_code' }, { proxy, requireProxy });
}

export async function refreshAccessToken({ refreshToken, proxy = '', requireProxy = false }) {
    return tokenRequest('refresh', { client_id: CLIENT_ID, client_secret: clientSecret(), refresh_token: refreshToken, grant_type: 'refresh_token' }, { proxy, requireProxy });
}

export const scopeLacksAicode = (scope) => !String(scope || '').split(/\s+/).includes('https://www.googleapis.com/auth/aicode');

export async function getUserInfo({ accessToken, proxy = '', requireProxy = false }) {
    const r = await curlRequest({ url: USERINFO_URL, headers: { Authorization: 'Bearer ' + accessToken, 'User-Agent': 'Go-http-client/1.1' }, proxy, requireProxy, timeoutMs: 20 });
    if (r.proxyDisconnected) {
        throw new OAuthError('proxy_disconnected', 'Google 用户信息查询时账号代理断流，已阻断物理出口直连', { httpStatus: 0, proxyDisconnected: true });
    }
    const j = parseJson(r.body);
    if (!r.ok || !j || !j.email) throw new OAuthError('userinfo', 'Google 用户信息查询失败: ' + redact((j && (j.error && j.error.message)) || r.error || ('HTTP ' + r.status)).slice(0, 120), { httpStatus: r.status });
    return { id: j.id ? String(j.id) : '', email: String(j.email), name: j.name ? String(j.name) : '' };
}

// ---------------------------------------------------------------- 反重力后端：项目开通与模型

export const sanitizeValidationUrl = (link) => {
    try {
        const raw = String(link || '');
        if (raw.length > 8192 || /[\u0000-\u001f\u007f]/.test(raw)) return '';
        const u = new URL(raw);
        if (u.protocol !== 'https:' || !['accounts.google.com', 'myaccount.google.com'].includes(u.hostname) || u.username || u.password || (u.port && u.port !== '443')) return '';
        return raw;
    } catch { return ''; }
};

async function antigravityRpc({ accessToken, version, path, body, proxy = '', requireProxy = false }) {
    const r = await curlRequest({ method: 'POST', url: ANTIGRAVITY_BASE_URL + '/' + path, json: body, headers: { Authorization: 'Bearer ' + accessToken, 'User-Agent': antigravityUserAgent(version) }, proxy, requireProxy, timeoutMs: 30 });
    if (r.proxyDisconnected) {
        return { error: new OAuthError('proxy_disconnected', '反重力接口 ' + path + ' 访问时账号代理断流，已阻断物理出口直连', { httpStatus: 0, proxyDisconnected: true }) };
    }
    const value = parseJson(r.body);
    const err = value && value.error && typeof value.error === 'object' ? value.error : null;
    if (r.status === 403 || (r.ok && err)) {
        const details = Array.isArray(err && err.details) ? err.details : [];
        const challenge = details.find((d) => d && d.reason === 'VALIDATION_REQUIRED');
        if (challenge) {
            const md = (challenge && challenge.metadata) || {};
            const link = sanitizeValidationUrl(md.validation_url || md.validationUrl)
                || (details.filter((d) => d && d['@type'] === 'type.googleapis.com/google.rpc.Help').flatMap((d) => Array.isArray(d.links) ? d.links : []).map((l) => sanitizeValidationUrl(l && l.url)).find(Boolean) || '');
            return { challenge: link || 'required' };
        }
        return { error: new OAuthError('antigravity', '反重力接口 ' + path + ' 返回 ' + r.status + ': ' + redact(String((err && err.message) || r.error || '').slice(0, 120)), { httpStatus: r.status }) };
    }
    if (!r.ok) return { error: new OAuthError('antigravity', '反重力接口 ' + path + ' 连接失败: ' + redact(r.error || ('HTTP ' + r.status)).slice(0, 120), { httpStatus: r.status }) };
    return { value: value === null ? {} : value };
}

const pick = (obj, camel, snake) => (obj && obj[camel] !== undefined ? obj[camel] : (obj && obj[snake] !== undefined ? obj[snake] : undefined));
const tiersOf = (assist, name) => { const v = pick(assist, name, name.replace(/[A-Z]/g, (c) => '_' + c.toLowerCase())); return Array.isArray(v) ? v : []; };
const isDefaultTier = (t) => pick(t, 'isDefault', 'is_default') === true;
export const requiresUserDefinedProject = (t) => pick(t, 'userDefinedCloudaicompanionProject', 'user_defined_cloudaicompanion_project') === true;
export const tierIdOf = (t) => {
    if (!t || typeof t !== 'object') return '';
    for (const cand of [
        t.id,
        pick(t, 'tierId', 'tier_id'),
        typeof t.tier === 'string' ? t.tier : (t.tier && typeof t.tier.id === 'string' ? t.tier.id : ''),
    ]) {
        if (typeof cand === 'string' && cand.trim()) return cand.trim();
    }
    return '';
};
const reasonOf = (t) => { const r = pick(t, 'reasonCode', 'reason_code'); return (typeof r === 'string' && /^[A-Z0-9_]{1,80}$/.test(r)) ? r : ''; };
const projectIdOf = (v) => {
    if (!v || typeof v !== 'object') return '';
    for (const k of ['cloudaicompanionProject', 'projectId', 'project']) {
        const x = v[k];
        if (typeof x === 'string' && x.trim()) return x.trim();
        if (x && typeof x === 'object' && typeof x.id === 'string' && x.id.trim()) return x.id.trim();
    }
    return '';
};
export const onboardTier = (assist) => {
    const allowed = tiersOf(assist, 'allowedTiers');
    const managedDefault = allowed.find((t) => !requiresUserDefinedProject(t) && isDefaultTier(t) && tierIdOf(t));
    if (managedDefault) return tierIdOf(managedDefault);
    const managedAny = allowed.find((t) => !requiresUserDefinedProject(t) && tierIdOf(t));
    if (managedAny) return tierIdOf(managedAny);
    const cur = pick(assist, 'currentTier', 'current_tier');
    if (cur && !requiresUserDefinedProject(cur) && tierIdOf(cur)) return tierIdOf(cur);
    return 'free-tier';
};
const usesGcpTos = (assist) => {
    const cur = pick(assist, 'currentTier', 'current_tier');
    const a = cur ? pick(cur, 'usesGcpTos', 'uses_gcp_tos') : undefined;
    if (typeof a === 'boolean') return a;
    const allowed = tiersOf(assist, 'allowedTiers');
    const d = allowed.find((t) => !requiresUserDefinedProject(t) && isDefaultTier(t)) || allowed.find((t) => isDefaultTier(t));
    const b = d ? pick(d, 'usesGcpTos', 'uses_gcp_tos') : undefined;
    return b === true;
};
export const projectChallenge = (assist) => {
    const want = onboardTier(assist);
    const ineligible = tiersOf(assist, 'ineligibleTiers');
    const hit = ineligible.find((t) => {
        const id = tierIdOf(t);
        return reasonOf(t) === 'VALIDATION_REQUIRED' && (!id || id === want || id === 'free-tier');
    }) || ineligible.find((t) => reasonOf(t) === 'VALIDATION_REQUIRED');
    if (!hit) return '';
    const link = sanitizeValidationUrl(pick(hit, 'validationUrl', 'validation_url')) || 'required';
    return link;
};

/**
 * 照 fetch_antigravity_app_project：先 loadCodeAssist，没有项目就 onboardUser（默认档位），再查一次。
 * 返回 { eligibility: ready|verification|ineligible|unknown, projectId, isGcpTos, validationUrl, reasons, tierId }
 */
export async function ensureProject({ accessToken, version, proxy = '', requireProxy = false, log = () => {} }) {
    const load = async () => {
        const r = await antigravityRpc({ accessToken, version, proxy, requireProxy, path: 'v1internal:loadCodeAssist', body: { metadata: { ideType: 'ANTIGRAVITY' } } });
        if (r.challenge) return { challenge: r.challenge };
        if (r.error) throw r.error;
        return { assist: r.value };
    };
    const first = await load();
    if (first.challenge) return { eligibility: 'verification', validationUrl: first.challenge, projectId: '' };
    const assist = first.assist;
    const tos = usesGcpTos(assist);
    let project = projectIdOf(assist);
    if (project) { log('反重力项目已存在: ' + project); return { eligibility: 'ready', projectId: project, isGcpTos: tos }; }
    const tierId = onboardTier(assist);
    const ineligible = tiersOf(assist, 'ineligibleTiers');
    const challenge = projectChallenge(assist);
    if (challenge) { log('反重力要求先做人工验证（VALIDATION_REQUIRED）'); return { eligibility: 'verification', validationUrl: challenge, tierId }; }
    const hasManagedAllowed = tiersOf(assist, 'allowedTiers').some((t) => !requiresUserDefinedProject(t) && tierIdOf(t));
    if (!pick(assist, 'currentTier', 'current_tier') && !hasManagedAllowed) {
        const reason = ineligible.filter((t) => {
            const id = tierIdOf(t);
            return !id || id === tierId || id === 'free-tier';
        }).map(reasonOf).find(Boolean) || ineligible.map(reasonOf).find(Boolean);
        if (reason) return { eligibility: 'ineligible', reasons: [reason], tierId };
    }
    const body = { tier_id: tierId, metadata: { ide_type: 'ANTIGRAVITY', ide_version: version, ide_name: 'antigravity' } };
    for (let attempt = 0; attempt < 5; attempt += 1) {
        const op = await antigravityRpc({ accessToken, version, proxy, requireProxy, path: 'v1internal:onboardUser', body });
        if (op.challenge) return { eligibility: 'verification', validationUrl: op.challenge, tierId };
        if (op.error) throw op.error;
        if (op.value && op.value.done === true) {
            project = projectIdOf(op.value.response || {});
            if (project) { log('反重力项目已开通: ' + project + '（档位 ' + tierId + '）'); return { eligibility: 'ready', projectId: project, isGcpTos: tos, tierId }; }
            const again = await load();
            if (again.challenge) return { eligibility: 'verification', validationUrl: again.challenge, tierId };
            project = projectIdOf(again.assist);
            if (project) return { eligibility: 'ready', projectId: project, isGcpTos: usesGcpTos(again.assist), tierId };
            const ch2 = projectChallenge(again.assist);
            if (ch2) return { eligibility: 'verification', validationUrl: ch2, tierId };
            const reasons = [...new Set([...tiersOf(again.assist, 'ineligibleTiers'), ...ineligible].map(reasonOf).filter(Boolean))];
            return reasons.length ? { eligibility: 'ineligible', reasons, tierId } : { eligibility: 'unknown', reasons: ['开通完成后仍未返回项目 ID'], tierId };
        }
        if (attempt < 4) await sleep(2000);
    }
    return { eligibility: 'unknown', reasons: ['onboardUser 5 次仍未完成'], tierId };
}

/** 照 fetchAvailableModels：返回 { models: [id], webSearchModelIds } */
export async function fetchAvailableModels({ accessToken, version, projectId, proxy = '', requireProxy = false }) {
    const r = await antigravityRpc({ accessToken, version, proxy, requireProxy, path: 'v1internal:fetchAvailableModels', body: { project: projectId } });
    if (r.error) throw r.error;
    const v = r.value || {};
    const models = v.models && typeof v.models === 'object' ? Object.keys(v.models).map((k) => k.trim().toLowerCase()).filter(Boolean) : [];
    return { models, webSearchModelIds: Array.isArray(v.webSearchModelIds) ? v.webSearchModelIds.map(String) : [] };
}

// ---------------------------------------------------------------- 落盘：令牌单独一份，账本只记事件

const append600 = (file, row) => {
    try { fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 }); } catch { /* ignore */ }
    fs.appendFileSync(file, JSON.stringify(row) + '\n', { mode: 0o600 });
    try { fs.chmodSync(file, 0o600); } catch { /* ignore */ }
};

/** 令牌记录：不含密码、不含 2FA。 */
export function saveTokens(row) { append600(TOKEN_FILE, { ts: new Date().toISOString(), ...row }); }

/** 取某个账号最新一条令牌记录（后面的行覆盖前面的） */
export function latestTokens(email) {
    let out = null;
    try {
        const raw = fs.readFileSync(TOKEN_FILE, 'utf8').replace(/^\uFEFF/, '');
        for (const line of raw.split(/\r\n|\r|\n/)) {
            const trimmed = line.trim().replace(/^\uFEFF/, '');
            if (!trimmed) continue;
            try {
                const j = JSON.parse(trimmed);
                if (j && typeof j === 'object' && !Array.isArray(j) && String(j.email || '').toLowerCase().trim() === String(email || '').toLowerCase().trim()) {
                    out = { ...(out || {}), ...j };
                }
            } catch { /* 坏行跳过 */ }
        }
    } catch { /* 文件不存在 */ }
    return out;
}

/** 账本事件：不带令牌 */
export function recordLedgerEvent(row) { append600(LEDGER, { ts: new Date().toISOString(), event: 'antigravity-oauth', ...row }); }

/**
 * 验证完成后把实时资格统一回写到最新令牌记录。
 *
 * 背景：OAuth 阶段先落盘的是 verification 快照；后续人工验证走完、
 * ensureProject 已经变成 ready 时，如果只打印不复写，账号管理界面就会继续
 * 显示旧的 verification / 0 模型。这里把 ready、项目、模型数一起回写，
 * 所有验证入口共用这条收尾逻辑。
 */
export async function finalizeAccountEligibility({ email, version = '1.5.31', proxy = '', requireProxy = false, log = () => {}, tokenRecord = null } = {}) {
    const base = tokenRecord || latestTokens(email);
    if (!base || !base.email) throw new Error('没有可回写的 Antigravity 令牌记录: ' + String(email || ''));
    let accessToken = String(base.access_token || '');
    let refreshed = null;
    const now = Math.floor(Date.now() / 1000);
    if ((!accessToken || (Number(base.expires_at || 0) > 0 && Number(base.expires_at) <= now + 60)) && base.refresh_token) {
        refreshed = await refreshAccessToken({ refreshToken: base.refresh_token, proxy, requireProxy });
        accessToken = refreshed.access_token;
    }
    if (!accessToken) throw new Error('令牌没有可用的 access_token');
    const pr = await ensureProject({ accessToken, version, proxy, requireProxy, log });
    if (pr.eligibility !== 'ready') {
        return { ok: false, eligibility: pr.eligibility, projectId: pr.projectId || '', validationRequired: Boolean(pr.validationUrl), validationUrl: pr.validationUrl || '', reasons: pr.reasons || [] };
    }
    let models = null;
    try {
        const cat = await fetchAvailableModels({ accessToken, version, projectId: pr.projectId, proxy, requireProxy });
        models = cat.models || [];
    } catch (e) {
        log('模型列表读取失败，保留已有模型数: ' + String((e && e.message) || e).slice(0, 120));
    }
    const refreshedFields = refreshed ? {
        access_token: refreshed.access_token,
        refresh_token: refreshed.refresh_token || base.refresh_token,
        id_token: refreshed.id_token || base.id_token,
        token_type: refreshed.token_type || base.token_type,
        scope: refreshed.scope || base.scope,
        expires_at: now + Number(refreshed.expires_in || 3600),
    } : {};
    const row = {
        ...base,
        ...refreshedFields,
        ts: new Date().toISOString(),
        eligibility: 'ready',
        project_id: pr.projectId || '',
        validation_required: false,
        reasons: pr.reasons || [],
        tier_id: pr.tierId || base.tier_id || '',
        is_gcp_tos: pr.isGcpTos ?? base.is_gcp_tos,
        models_count: models ? models.length : (Number(base.models_count) || 0),
        hub_version: version || base.hub_version || '1.5.31',
        via: 'antigravity-validate-finalize',
    };
    saveTokens(row);
    try {
        recordLedgerEvent({ email: base.email, ok: true, stage: 'done', token: true, identity: true, eligibility: 'ready', projectId: pr.projectId || '', validationRequired: false, reasons: [], modelsCount: row.models_count });
    } catch { /* 事件写入失败不影响令牌状态 */ }
    return { ok: true, eligibility: 'ready', projectId: pr.projectId || '', modelsCount: row.models_count, validationRequired: false };
}

/** 给 CLIProxyAPI 网关用的凭据文件内容（文件名 antigravity-<邮箱>.json） */
export function gatewayAuthJson({ email, tokens, expiresAt, projectId }) {
    return {
        type: 'antigravity',
        email,
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        expires_in: tokens.expires_in,
        expired: new Date(expiresAt * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
        token_type: 'Bearer',
        project_id: projectId || '',
    };
}
export function writeGatewayAuthFile({ dir, email, auth }) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = path.join(dir, 'antigravity-' + email + '.json');
    fs.writeFileSync(file, JSON.stringify(auth, null, 2) + '\n', { mode: 0o600 });
    return file;
}
