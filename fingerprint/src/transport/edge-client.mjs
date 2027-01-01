// SPDX-License-Identifier: AGPL-3.0-or-later
// phone-edge（NexusEdge/netd）客户端桥：把 127.0.0.1:18080 透传出来的后台接口包成可复用的一组方法。
//
// 链路：Mac 工作站 127.0.0.1:18083 (com.pojia.edge-fwd) / tp5 sidecar :18081 / 原生 netd :18080
//       --(netd: knock + 客户端证书 + CONNECT 隧道)--> edge :8443 --> nginx :8088 --> phone-api
// 这个模块只做 HTTP，不参与敲门；敲门/证书由 phone-edge 服务（netd）负责。
//
// 认证：POST /api/v1/frontend/auth/login {username,password} → {token,expires_at,user}；
// token 固定 24h、不自动续期，401 必须重登。这里做文件级 token 缓存，避免脚本每次登录
// （连续登录失败会按账号锁 15 分钟）。

import fs from 'node:fs';
import path from 'node:path';

export const EDGE_LOOPBACK_CANDIDATES = Object.freeze([
    'http://127.0.0.1:18083',
    'http://127.0.0.1:18081',
    'http://127.0.0.1:18080'
]);
export const EDGE_DEFAULT_BASE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
export const EDGE_DEFAULT_TOKEN_FILE =
    process.env.PHONE_EDGE_TOKEN_FILE || path.join(process.env.TMPDIR || '/tmp', 'phone-edge.token');

export class EdgeApiError extends Error {
    constructor(message, {
        status = 0,
        code = 'edge_error',
        body = null,
        kind = null,
        hint = null,
        retryAfterSec = 0,
        httpStatus = null,
        bodySnippet = null,
        edgeError = null
    } = {}) {
        super(message);
        this.name = 'EdgeApiError';
        this.status = status;
        this.code = code;
        this.body = body;
        // phone-edge 1.3 统一错误口径：kind=login/upstream/timeout/edge/backend，
        // hint 是原因+处理办法，retryAfterSec>0 就按它等。
        this.kind = kind;
        this.hint = hint;
        this.retryAfterSec = Number(retryAfterSec) || 0;
        this.httpStatus = httpStatus;
        this.bodySnippet = bodySnippet;
        this.edgeError = edgeError;
    }
}

function trimBase(base) {
    return String(base || EDGE_DEFAULT_BASE).replace(/\/+$/, '');
}

async function readJson(response) {
    const text = await response.text().catch(() => '');
    if (!text) return null;
    try {
        return JSON.parse(text);
    } catch {
        return { raw: text.slice(0, 2000) };
    }
}

/**
 * 极简 phone-edge 客户端。
 * @param {{baseUrl?: string, username?: string, password?: string, shellKey?: string, tokenFile?: string, fetchImpl?: Function, timeoutMs?: number}} options
 */
export function createEdgeClient(options = {}) {
    const explicitOptionBase = options.baseUrl && String(options.baseUrl).trim()
        ? String(options.baseUrl).trim()
        : '';
    const explicitEnvBase = process.env.PHONE_EDGE_BASE && String(process.env.PHONE_EDGE_BASE).trim()
        ? String(process.env.PHONE_EDGE_BASE).trim()
        : '';
    const hasExplicitBase = Boolean(explicitOptionBase || explicitEnvBase);
    let resolvedBaseUrl = trimBase(explicitOptionBase || explicitEnvBase || EDGE_LOOPBACK_CANDIDATES[0]);
    const tokenFile = options.tokenFile || EDGE_DEFAULT_TOKEN_FILE;
    const fetchImpl = options.fetchImpl || globalThis.fetch;
    const timeoutMs = Number(options.timeoutMs) || 30000;
    const creds = {
        username: options.username || process.env.EDGE_USERNAME || '',
        password: options.password || process.env.EDGE_PASSWORD || '',
        shellKey: options.shellKey || process.env.PHONE_SHELL_KEY || ''
    };
    let token = '';

    function getCandidateBases() {
        if (hasExplicitBase) return [resolvedBaseUrl];
        return [
            resolvedBaseUrl,
            ...EDGE_LOOPBACK_CANDIDATES.filter((candidate) => candidate !== resolvedBaseUrl)
        ];
    }

    function loadCachedToken() {
        if (token) return token;
        try {
            token = fs.readFileSync(tokenFile, 'utf8').trim();
        } catch {
            token = '';
        }
        return token;
    }

    function storeToken(value) {
        token = String(value || '');
        try {
            fs.writeFileSync(tokenFile, token, { mode: 0o600 });
        } catch {
            // 缓存失败不影响调用，只是下次要重登
        }
    }

    async function rawRequest(pathname, { method = 'GET', body, headers = {}, auth = true, signalless = false } = {}) {
        const finalHeaders = { Accept: 'application/json', ...headers };
        if (body !== undefined && !finalHeaders['Content-Type']) {
            finalHeaders['Content-Type'] = 'application/json';
        }
        if (auth) {
            const current = loadCachedToken();
            if (current) finalHeaders.Authorization = `Bearer ${current}`;
        }
        const serializedBody = body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
        const basesToTry = getCandidateBases();
        let response = null;
        let lastErr = null;
        let lastUrl = `${resolvedBaseUrl}${pathname}`;

        for (const candidateBase of basesToTry) {
            const url = `${candidateBase}${pathname}`;
            lastUrl = url;
            const controller = signalless || typeof AbortSignal === 'undefined' ? null : AbortSignal.timeout(timeoutMs);
            try {
                response = await fetchImpl(url, {
                    method,
                    headers: finalHeaders,
                    body: serializedBody,
                    ...(controller ? { signal: controller } : {})
                });
                resolvedBaseUrl = candidateBase;
                break;
            } catch (err) {
                lastErr = err;
            }
        }

        if (!response) {
            const errDetail = String(lastErr?.message || lastErr || 'fetch failed').split('\n')[0];
            if (!hasExplicitBase && basesToTry.length > 1) {
                throw new EdgeApiError(
                    `phone-edge 不可达（127.0.0.1:18083 / 18081 / 18080 均连接失败，路径 ${pathname}）：${errDetail}`,
                    { code: 'edge_unreachable' }
                );
            }
            throw new EdgeApiError(`phone-edge 不可达（${lastUrl}）：${errDetail}`, {
                code: 'edge_unreachable'
            });
        }

        const payload = await readJson(response);
        const edgeError = String(
            (response.headers && response.headers.get && response.headers.get('X-Edge-Error')) ||
                (response.headers && response.headers['x-edge-error']) ||
                ''
        ).trim();
        if (!response.ok) {
            const p = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
            const detail = p.error || p.message || `${response.status} ${response.statusText}`;
            throw new EdgeApiError(String(detail), {
                status: response.status,
                code: response.status === 401 ? 'edge_unauthorized' : 'edge_http_error',
                body: payload,
                kind: p.kind || edgeError || null,
                hint: p.hint || null,
                retryAfterSec: p.retry_after_sec || 0,
                httpStatus: p.http_status ?? null,
                bodySnippet: p.body_snippet || null,
                edgeError: edgeError || null
            });
        }
        return payload;
    }

    async function health() {
        const basesToTry = getCandidateBases();
        let lastErr = null;
        for (const candidateBase of basesToTry) {
            const url = `${candidateBase}/healthz`;
            try {
                const response = await fetchImpl(url, {
                    method: 'GET',
                    ...(typeof AbortSignal === 'undefined' ? {} : { signal: AbortSignal.timeout(8000) })
                });
                resolvedBaseUrl = candidateBase;
                const text = (await response.text().catch(() => '')).trim();
                return { ok: response.ok && /ok/i.test(text), status: response.status, body: text.slice(0, 80) };
            } catch (err) {
                lastErr = err;
            }
        }
        const errDetail = String(lastErr?.message || lastErr || 'fetch failed').split('\n')[0];
        return {
            ok: false,
            status: 0,
            body: '',
            error: !hasExplicitBase && basesToTry.length > 1
                ? `127.0.0.1:18083 / 18081 / 18080 均不可达: ${errDetail}`
                : errDetail
        };
    }

    async function login(override = {}) {
        const username = override.username || creds.username;
        const password = override.password || creds.password;
        if (!username || !password) {
            throw new EdgeApiError('缺少 EDGE_USERNAME / EDGE_PASSWORD', { code: 'edge_no_credentials' });
        }
        const payload = await rawRequest('/api/v1/frontend/auth/login', {
            method: 'POST',
            auth: false,
            body: { username, password }
        });
        if (!payload || !payload.token) {
            throw new EdgeApiError('登录未返回 token', { code: 'edge_login_failed', body: payload });
        }
        storeToken(payload.token);
        return {
            token: payload.token,
            expiresAt: payload.expires_at || null,
            user: payload.user || null
        };
    }

    /** 带 401 重登的调用包装：token 过期是常态（固定 24h、不续期）。 */
    async function withAuth(pathname, options = {}) {
        try {
            return await rawRequest(pathname, options);
        } catch (err) {
            if (err instanceof EdgeApiError && err.status === 401) {
                await login();
                return await rawRequest(pathname, options);
            }
            throw err;
        }
    }

    async function me() {
        return withAuth('/api/v1/frontend/auth/me');
    }

    /** 把本机出口 IP 加进后台白名单（壳子同款，X-Shell-Key 鉴权）。 */
    async function registerIp() {
        if (!creds.shellKey) throw new EdgeApiError('缺少 PHONE_SHELL_KEY', { code: 'edge_no_shell_key' });
        return rawRequest('/api/v1/frontend/auth/register-ip', {
            method: 'POST',
            auth: false,
            headers: { 'X-Shell-Key': creds.shellKey }
        });
    }

    async function tunnels(query = {}) {
        const limit = Number(query.limit) || 20;
        const params = new URLSearchParams({ limit: String(limit) });
        if (query.offset) params.set('offset', String(query.offset));
        if (query.status) params.set('status', String(query.status));
        const payload = await withAuth(`/api/v1/frontend/tunnels?${params.toString()}`);
        const items = Array.isArray(payload?.items) ? payload.items : Array.isArray(payload) ? payload : [];
        return { total: payload?.total_count ?? payload?.total ?? items.length, items };
    }

    /** 单条隧道的状态/启停/出口（VPN）信息。 */
    async function tunnelAction(sn, action = 'status') {
        const safeSn = encodeURIComponent(String(sn || '').trim());
        if (!safeSn) throw new EdgeApiError('缺少隧道 sn', { code: 'edge_no_sn' });
        const suffix = action === 'status' ? 'status' : action;
        return withAuth(`/api/v1/frontend/tunnels/${safeSn}/${suffix}`, {
            method: action === 'status' ? 'GET' : 'POST'
        });
    }

    /** 单条隧道详情（含 scanner_entry / status / relay_ok / warnings）。 */
    async function tunnelDetail(sn) {
        const safeSn = encodeURIComponent(String(sn || '').trim());
        if (!safeSn) throw new EdgeApiError('缺少隧道 sn', { code: 'edge_no_sn' });
        return withAuth(`/api/v1/frontend/tunnels/${safeSn}`);
    }

    /** 可建隧道的在线候选设备：GET /tunnels/device-candidates。 */
    async function deviceCandidates(query = {}) {
        const params = new URLSearchParams();
        for (const key of ['limit', 'online', 'exclude_has_tunnel', 'exclude_precious', 'country']) {
            if (query[key] !== undefined && query[key] !== '') params.set(key, String(query[key]));
        }
        const qs = params.toString();
        const payload = await withAuth(`/api/v1/frontend/tunnels/device-candidates${qs ? `?${qs}` : ''}`);
        const items = Array.isArray(payload?.items) ? payload.items : Array.isArray(payload) ? payload : [];
        return { total: payload?.total_count ?? items.length, items };
    }

    /** 批量建隧道：POST /tunnels/batch。
     *  2026-12-05 实测：后端要求显式传中继地址 + 中继反向口 + 手机侧监听口，只传 sns 会 400「中继地址必填」。
     *  host=中继 IP（54.251.38.194；手机引擎拨不通域名），port=中继反向口 11446，remote_port=手机侧 socks5 监听口 18888。 */
    async function createTunnels(sns = [], relay = {}) {
        const list = Array.isArray(sns) ? sns : [sns];
        if (!list.length) throw new EdgeApiError('缺少 sns', { code: 'edge_no_sn' });
        const host = relay.host || process.env.PHONE_EDGE_RELAY_HOST || '54.251.38.194';
        if (!/^\d+\.\d+\.\d+\.\d+$/.test(String(host))) {
            throw new EdgeApiError(`host 必须是中继 IP，不能是域名（手机引擎拨不通域名）：${host}`, { code: 'edge_relay_host_not_ip' });
        }
        const body = {
            sns: list,
            // ⚠️ host 是手机引擎去拨的中继地址，iPhone 引擎按域名拨不通（2026-12-05 试点：start 回 ok 但 0 会话）。
            // 必须用中继 IP；relay.cnetios.cc 只是扫描器入口域名，只出现在返回的 scanner_entry 里。
            host,
            port: relay.port ?? (Number(process.env.PHONE_EDGE_RELAY_PORT) || 11446),
            remote_port: relay.remote_port ?? (Number(process.env.PHONE_EDGE_REMOTE_PORT) || 18888)
        };
        return withAuth('/api/v1/frontend/tunnels/batch', { method: 'POST', body });
    }

    /** 建隧道后轮询到 status=="running"（且 relay_ok!=false），返回 scanner_entry。 */
    async function waitTunnelRunning(sn, { timeoutMs = 120000, intervalMs = 5000 } = {}) {
        const safeSn = encodeURIComponent(String(sn || '').trim());
        if (!safeSn) throw new EdgeApiError('缺少隧道 sn', { code: 'edge_no_sn' });
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
            const detail = await withAuth(`/api/v1/frontend/tunnels/${safeSn}`);
            if (detail?.status === 'running' && detail?.relay_ok !== false && detail?.scanner_entry) {
                return detail.scanner_entry;
            }
            await new Promise((resolve) => setTimeout(resolve, intervalMs));
        }
        return null;
    }

    async function ipWhitelists(query = {}) {
        const limit = Number(query.limit) || 10;
        return withAuth(`/api/v1/frontend/ip-whitelists?limit=${limit}`);
    }

    /** 短信任务：用于取验证码（任务 = 号码 + 目标业务）。 */
    async function smsTasks(query = {}) {
        const params = new URLSearchParams();
        for (const key of ['limit', 'offset', 'status', 'phone', 'country']) {
            if (query[key] !== undefined && query[key] !== '') params.set(key, String(query[key]));
        }
        const qs = params.toString();
        const payload = await withAuth(`/api/v1/sms/tasks${qs ? `?${qs}` : ''}`);
        const items = Array.isArray(payload?.items) ? payload.items : Array.isArray(payload) ? payload : [];
        return { total: payload?.total_count ?? items.length, items };
    }

    async function smsMessages(query = {}) {
        const params = new URLSearchParams();
        for (const key of ['limit', 'offset', 'phone', 'task_id', 'since']) {
            if (query[key] !== undefined && query[key] !== '') params.set(key, String(query[key]));
        }
        const qs = params.toString();
        const payload = await withAuth(`/api/v1/sms/messages${qs ? `?${qs}` : ''}`);
        const items = Array.isArray(payload?.items) ? payload.items : Array.isArray(payload) ? payload : [];
        return { total: payload?.total_count ?? items.length, items };
    }

    async function createSmsTask(body = {}) {
        return withAuth('/api/v1/sms/tasks', { method: 'POST', body });
    }

    return {
        get baseUrl() {
            return resolvedBaseUrl;
        },
        tokenFile,
        health,
        login,
        me,
        registerIp,
        tunnels,
        tunnelAction,
        tunnelDetail,
        deviceCandidates,
        createTunnels,
        waitTunnelRunning,
        ipWhitelists,
        smsTasks,
        smsMessages,
        createSmsTask,
        request: withAuth
    };
}

/** 从短信消息里抽 6 位（或 G-xxxxxx）验证码，供登录流程直接用。 */
export function extractVerificationCode(message) {
    const text = String(message || '');
    const g = text.match(/\bG-(\d{6})\b/i);
    if (g) return g[1];
    const six = text.match(/(?:^|[^\d])(\d{6})(?![\d])/);
    if (six) return six[1];
    const four = text.match(/(?:^|[^\d])(\d{4,8})(?![\d])/);
    return four ? four[1] : null;
}

/** 隧道条目 → 可直接给代理用的 {kind,host,port,username,password}。
 *  代理串以后台拼好的 scanner_entry 为准（socks5h://scanner+<SN>:<口令>@relay.cnetios.cc:11001），
 *  不再按 host/port 自己拼；入口主机已是域名 relay.cnetios.cc。 */
export function normalizeTunnelEgress(item = {}) {
    const entry = item && typeof item === 'object'
        ? (item.scanner_entry ?? item.scannerEntry ?? item.entry ?? '')
        : '';
    if (!entry) return null;
    const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(?:([^:@/]+)(?::([^@/]*))?@)?(\[[^\]]+\]|[^:/]+)(?::(\d+))?/.exec(String(entry));
    if (!m) return null;
    const safeDecode = (value) => {
        try {
            return decodeURIComponent(value);
        } catch {
            return value;
        }
    };
    const kindRaw = (m[1] || 'socks5').toLowerCase();
    const username = m[2] ? safeDecode(m[2]) : undefined;
    return {
        kind: kindRaw.includes('http') ? 'http' : 'socks5',
        host: m[4] ? String(m[4]).replace(/^\[|\]$/g, '') : undefined,
        port: m[5] ? Number(m[5]) : undefined,
        username,
        password: m[3] !== undefined ? safeDecode(m[3]) : undefined,
        sn: item.sn || item.id || item.tunnel_sn || (username ? String(username).replace(/^scanner\+/, '') : null) || null,
        region: item.region || item.country || item.area || null,
        entry: String(entry)
    };
}
