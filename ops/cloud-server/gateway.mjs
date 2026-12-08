import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { pipeline } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import {
    ALL_PERMS,
    ROLE_TEMPLATES,
    createCloudDb,
    generateAdminUsername,
    generateStrongPassword
} from './auth-db.mjs';
import { createCloudStreamManager } from './stream-manager.mjs';
import {
    DEFAULT_MAX_ARCHIVE_BYTES,
    DEFAULT_MAX_CLIENT_ASSET_BYTES,
    createCloudUpdater
} from './updater.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const LISTEN_HOST = process.env.CLOUD_HOST || '0.0.0.0';
const LISTEN_PORT = Number(process.env.CLOUD_PORT || 8443);
const BACKEND_URL = process.env.STUDIO_BACKEND_URL || 'http://127.0.0.1:5274';
const DATA_DIR = process.env.CLOUD_DATA_DIR || path.join(__dirname, 'data');
const DB_PATH = process.env.CLOUD_DB_PATH || path.join(DATA_DIR, 'cloud-gateway.sqlite');
const CREDENTIALS_FILE = process.env.CLOUD_INIT_CREDS_FILE || path.join(DATA_DIR, 'initial-admin.json');
const TLS_CERT_PATH = process.env.CLOUD_TLS_CERT || '';
const TLS_KEY_PATH = process.env.CLOUD_TLS_KEY || '';
const NOVNC_DIR = process.env.CLOUD_NOVNC_DIR || '/usr/share/novnc';
const PUBLIC_DIR = path.join(__dirname, 'public');
const DISABLE_DIRECT_EGRESS = process.env.CAMOUFOX_DISABLE_DIRECT_EGRESS !== '0';
const TRUST_PROXY = process.env.CLOUD_TRUST_PROXY === '1';
const STUDIO_INTERNAL_TOKEN = String(process.env.STUDIO_INTERNAL_TOKEN || '').trim();
const ALLOWED_ORIGINS = new Set(
    String(process.env.CLOUD_ALLOWED_ORIGINS || '')
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
);
const HTML_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data: blob:; frame-ancestors 'none'";

const WS_HIGH_WATERMARK = 512 * 1024;
const WS_LOW_WATERMARK = 128 * 1024;
const WS_HEARTBEAT_INTERVAL_MS = 30_000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_MAP_KEYS = 5000;
const PROFILE_CACHE_TTL_MS = 10_000;
const HEALTH_CACHE_TTL_MS = 5_000;

const EDIT_PROFILE_FIELDS = ['name', 'notes', 'status', 'tags', 'account_email'];
const REVEAL_SECRET_FIELDS = ['account_password', 'account_totp'];
const EDIT_FINGERPRINT_FIELDS = ['persona_id', 'overrides', 'fp_seed', 'timezone', 'languages', 'start_urls', 'blocklists'];
const EDIT_PROXY_FIELDS = ['proxy_id'];

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.mjs': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon',
    '.woff': 'font/woff',
    '.woff2': 'font/woff2',
    '.ttf': 'font/ttf',
    '.mp3': 'audio/mpeg',
    '.ogg': 'audio/ogg'
};

function getClientIp(req, trustProxy = TRUST_PROXY) {
    if (trustProxy) {
        const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
        if (xff) return xff;
    }
    return req.socket?.remoteAddress || 'unknown';
}

function normalizeOrigin(rawOrigin) {
    if (!rawOrigin || typeof rawOrigin !== 'string') return null;
    const trimmed = rawOrigin.trim();
    if (!trimmed || trimmed.toLowerCase() === 'null') return null;
    try {
        const u = new URL(trimmed);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
        return u.origin.toLowerCase();
    } catch {
        return null;
    }
}

function isOriginAllowed(req, { requireOrigin = false, allowedOrigins = ALLOWED_ORIGINS } = {}) {
    const fetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
    if (fetchSite === 'cross-site') {
        return false;
    }
    const rawOrigin = req.headers.origin;
    if (rawOrigin === undefined || rawOrigin === '') {
        if (!requireOrigin) return true;
        // For WebSocket upgrades, browsers always send Origin; non-browser clients might omit it unless Sec-Fetch-Site says cross-site.
        // If Sec-Fetch-Mode/Sec-Fetch-Site indicates browser context without Origin, reject.
        if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return false;
        return false;
    }
    const normalized = normalizeOrigin(rawOrigin);
    if (!normalized) return false;
    if (allowedOrigins && allowedOrigins.has(normalized)) return true;
    const hostHeader = String(req.headers.host || '').trim().toLowerCase();
    if (!hostHeader) return false;
    try {
        const parsedOrigin = new URL(normalized);
        return parsedOrigin.host.toLowerCase() === hostHeader;
    } catch {
        return false;
    }
}

function hasJsonContentType(req) {
    const ct = String(req.headers['content-type'] || '').trim().toLowerCase();
    return ct === 'application/json' || ct.startsWith('application/json;');
}

function hasBinaryUploadContentType(req) {
    const ct = String(req.headers['content-type'] || '').trim().toLowerCase();
    return ct === 'application/gzip'
        || ct.startsWith('application/gzip;')
        || ct === 'application/x-gzip'
        || ct.startsWith('application/x-gzip;')
        || ct === 'application/octet-stream'
        || ct.startsWith('application/octet-stream;')
        || hasJsonContentType(req);
}

function readRawBody(req, maxBytes = DEFAULT_MAX_ARCHIVE_BYTES) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        let settled = false;
        req.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (total > maxBytes) {
                settled = true;
                reject(Object.assign(new Error(`上传内容超过最大限制 (${Math.round(maxBytes / (1024 * 1024))} MB)`), { status: 413 }));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (settled) return;
            settled = true;
            resolve(Buffer.concat(chunks));
        });
        req.on('error', (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        });
    });
}

function parseBoolFlag(raw, defaultValue = false) {
    if (raw === undefined || raw === null || raw === '') return defaultValue;
    const s = String(raw).trim().toLowerCase();
    if (s === '1' || s === 'true' || s === 'yes') return true;
    if (s === '0' || s === 'false' || s === 'no') return false;
    return defaultValue;
}

function parseCookies(req) {
    const out = {};
    const header = String(req.headers.cookie || '');
    for (const part of header.split(';')) {
        const idx = part.indexOf('=');
        if (idx <= 0) continue;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        try {
            out[k] = decodeURIComponent(v);
        } catch {
            out[k] = v;
        }
    }
    return out;
}

function extractSessionToken(req) {
    const auth = String(req.headers.authorization || '').trim();
    const bearer = /^Bearer\s+(.+)$/i.exec(auth)?.[1]?.trim();
    if (bearer) return bearer;
    const cookies = parseCookies(req);
    return cookies.cfx_cloud_token || '';
}

function readJsonBody(req, maxBytes = 2 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        req.on('data', (chunk) => {
            total += chunk.length;
            if (total > maxBytes) {
                reject(Object.assign(new Error('请求体过大'), { status: 413 }));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            try {
                const raw = Buffer.concat(chunks).toString('utf8');
                resolve(raw ? JSON.parse(raw) : {});
            } catch {
                reject(Object.assign(new Error('无效的 JSON 请求体'), { status: 400 }));
            }
        });
        req.on('error', reject);
    });
}

function sendJson(res, status, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(Buffer.byteLength(body)),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'SAMEORIGIN',
        'Referrer-Policy': 'no-referrer',
        ...extraHeaders
    });
    res.end(body);
}

function serveStaticFile(req, res, baseDir, relPath) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
        sendJson(res, 405, { error: 'Method Not Allowed' });
        return;
    }
    const safeRel = String(relPath || '').replace(/^\/+/, '');
    const resolved = path.resolve(baseDir, safeRel);
    const rootResolved = path.resolve(baseDir);
    if (!resolved.startsWith(rootResolved + path.sep) && resolved !== rootResolved) {
        sendJson(res, 403, { error: 'Forbidden' });
        return;
    }
    let stat;
    try {
        stat = fs.statSync(resolved);
    } catch {
        sendJson(res, 404, { error: 'Not found' });
        return;
    }
    if (stat.isDirectory()) {
        sendJson(res, 404, { error: 'Not found' });
        return;
    }
    const ext = path.extname(resolved).toLowerCase();
    const headers = {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Content-Length': String(stat.size),
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'SAMEORIGIN',
        'Referrer-Policy': 'no-referrer'
    };
    if (ext === '.html') {
        headers['Content-Security-Policy'] = HTML_CSP;
    }
    res.writeHead(200, headers);
    if (req.method === 'HEAD') {
        res.end();
        return;
    }
    const stream = fs.createReadStream(resolved);
    pipeline(stream, res, (err) => {
        if (err && !res.destroyed) {
            try { res.destroy(); } catch {}
        }
    });
}

// In-memory login brute-force limiter (per IP + username AND per username) with bounded size & TTL sweep
const loginAttempts = new Map();
function pruneLoginAttempts(now = Date.now()) {
    for (const [k, rec] of loginAttempts.entries()) {
        const expiredLock = !rec.lockedUntil || now >= rec.lockedUntil;
        if (expiredLock && now - rec.windowStart > LOGIN_WINDOW_MS) {
            loginAttempts.delete(k);
        }
    }
    if (loginAttempts.size > LOGIN_MAX_MAP_KEYS) {
        const overflow = loginAttempts.size - LOGIN_MAX_MAP_KEYS;
        let removed = 0;
        for (const k of loginAttempts.keys()) {
            loginAttempts.delete(k);
            removed += 1;
            if (removed >= overflow) break;
        }
    }
}
function checkLoginRateLimit(key) {
    const now = Date.now();
    const rec = loginAttempts.get(key);
    if (!rec) return { ok: true };
    if (rec.lockedUntil && now < rec.lockedUntil) {
        return { ok: false, retryAfterSec: Math.ceil((rec.lockedUntil - now) / 1000) };
    }
    if (now - rec.windowStart > LOGIN_WINDOW_MS) {
        loginAttempts.delete(key);
    }
    return { ok: true };
}
function recordLoginFailure(key, maxFailures = 8) {
    const now = Date.now();
    if (loginAttempts.size >= LOGIN_MAX_MAP_KEYS) {
        pruneLoginAttempts(now);
    }
    const rec = loginAttempts.get(key) || { count: 0, windowStart: now, lockedUntil: 0 };
    if (now - rec.windowStart > LOGIN_WINDOW_MS) {
        rec.count = 0;
        rec.windowStart = now;
    }
    rec.count += 1;
    if (rec.count >= maxFailures) {
        rec.lockedUntil = now + LOGIN_WINDOW_MS;
    }
    loginAttempts.set(key, rec);
}
function clearLoginFailure(key) {
    loginAttempts.delete(key);
}

function redactProfileForUser(profile, perms, activeSession) {
    const canReveal = perms.includes('reveal_secrets');
    const copy = {
        ...profile,
        permissions: perms,
        allow_no_proxy: false,
        cloud_session: activeSession
            ? {
                active: true,
                user_id: activeSession.userId,
                username: activeSession.username,
                started_at: activeSession.startedAt,
                viewers: activeSession.wsClients.size
            }
            : null
    };
    if (!canReveal) {
        copy.account_password = copy.account_password ? '••••••••' : '';
        copy.account_totp = copy.account_totp ? '••••••••' : '';
        if (copy.proxy && typeof copy.proxy === 'object') {
            copy.proxy = {
                ...copy.proxy,
                display: copy.proxy.host && copy.proxy.port
                    ? `${copy.proxy.kind || 'socks5'}://${copy.proxy.host}:${copy.proxy.port}`
                    : (copy.proxy.display || '')
            };
        }
    }
    return copy;
}

function redactProxyForUser(proxy, isAdminUser) {
    if (isAdminUser) return proxy;
    return {
        id: proxy.id,
        name: proxy.name,
        kind: proxy.kind,
        host: proxy.host,
        port: proxy.port,
        display: `${proxy.kind || 'socks5'}://${proxy.host}:${proxy.port}`,
        country: proxy.country || null,
        last_ip: proxy.last_ip || null,
        last_timezone: proxy.last_timezone || null,
        has_auth: Boolean(proxy.username || proxy.password)
    };
}

export function createCloudGateway({
    dbPath = DB_PATH,
    credentialsFile = CREDENTIALS_FILE,
    backendUrl = BACKEND_URL,
    backendRpc = null,
    streamManager = null,
    updater: injectedUpdater = null,
    appRoot = path.resolve(__dirname, '..'),
    dataDir = null,
    useTls = Boolean(TLS_CERT_PATH && TLS_KEY_PATH && fs.existsSync(TLS_CERT_PATH) && fs.existsSync(TLS_KEY_PATH)),
    tlsCertPath = TLS_CERT_PATH,
    tlsKeyPath = TLS_KEY_PATH,
    novncDir = NOVNC_DIR,
    disableDirectEgress = DISABLE_DIRECT_EGRESS,
    trustProxy = TRUST_PROXY,
    internalToken = STUDIO_INTERNAL_TOKEN,
    allowedOrigins = ALLOWED_ORIGINS
} = {}) {
    const effectiveDataDir = dataDir ? path.resolve(dataDir) : path.dirname(path.resolve(dbPath));
    const cloudDb = createCloudDb(dbPath);
    const boot = cloudDb.bootstrapAdmin({ credentialsFile });
    const normalizedAllowedOrigins = allowedOrigins instanceof Set
        ? allowedOrigins
        : new Set(
            (Array.isArray(allowedOrigins) ? allowedOrigins : String(allowedOrigins || '').split(','))
                .map((s) => String(s || '').trim().toLowerCase())
                .filter(Boolean)
        );
    const effectiveInternalToken = String(internalToken || '').trim();

    function buildBackendHeaders(extra = {}) {
        const headers = { ...extra };
        if (effectiveInternalToken) {
            headers['X-Camoufox-Internal-Token'] = effectiveInternalToken;
        }
        return headers;
    }

    // Short-TTL cache for profileId -> { id, project_id, proxy_id } to avoid hammering backend RPC every 5s per viewer
    let profileMetaCache = { at: 0, map: new Map() };
    function invalidateProfileCache() {
        profileMetaCache = { at: 0, map: new Map() };
    }
    function updateProfileCacheFromList(list) {
        const next = new Map();
        for (const p of Array.isArray(list) ? list : []) {
            if (p && p.id) {
                next.set(p.id, {
                    id: p.id,
                    project_id: p.project_id ?? null,
                    proxy_id: p.proxy_id ?? null
                });
            }
        }
        profileMetaCache = { at: Date.now(), map: next };
        return next;
    }
    async function getProfileMeta(profileId, { forceRefresh = false } = {}) {
        const now = Date.now();
        if (!forceRefresh && profileMetaCache.at > 0 && (now - profileMetaCache.at) < PROFILE_CACHE_TTL_MS) {
            return profileMetaCache.map.get(profileId) || null;
        }
        const allProfiles = await callStudioRpc('profiles', {});
        const map = updateProfileCacheFromList(allProfiles);
        return map.get(profileId) || null;
    }

    // Short-TTL cache for backend /api/health strictNoDirectEgress handshake
    let healthCache = { at: 0, value: null };
    async function fetchBackendHealth({ force = false } = {}) {
        if (typeof backendRpc === 'function') {
            return {
                backendOk: true,
                strictNoDirectEgress: disableDirectEgress,
                strictEgressVerified: true
            };
        }
        const now = Date.now();
        if (!force && healthCache.value && (now - healthCache.at) < HEALTH_CACHE_TTL_MS) {
            return healthCache.value;
        }
        let result = {
            backendOk: false,
            strictNoDirectEgress: false,
            strictEgressVerified: !disableDirectEgress
        };
        try {
            const h = await fetch(`${backendUrl}/api/health`, {
                headers: buildBackendHeaders(),
                signal: AbortSignal.timeout(2500)
            });
            const body = await h.json().catch(() => ({}));
            const strictReported = body?.strictNoDirectEgress === true;
            result = {
                backendOk: h.ok,
                strictNoDirectEgress: strictReported,
                strictEgressVerified: h.ok && (!disableDirectEgress || strictReported)
            };
        } catch {
            result = {
                backendOk: false,
                strictNoDirectEgress: false,
                strictEgressVerified: !disableDirectEgress
            };
        }
        healthCache = { at: now, value: result };
        return result;
    }

    async function callStudioRpc(method, params = {}) {
        if (typeof backendRpc === 'function') {
            return backendRpc(method, params);
        }
        const timeoutMs = method === 'launch' ? 60_000 : 15_000;
        const res = await fetch(`${backendUrl}/rpc`, {
            method: 'POST',
            headers: buildBackendHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ method, params }),
            signal: AbortSignal.timeout(timeoutMs)
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            const err = new Error(data?.message || data?.error || `Studio RPC "${method}" failed (${res.status})`);
            err.status = res.status;
            err.code = data?.code || null;
            throw err;
        }
        return data?.result;
    }

    let updater = null;
    const streams = streamManager || createCloudStreamManager({
        backendBaseUrl: backendUrl,
        backendRpc: backendRpc || callStudioRpc,
        internalToken: effectiveInternalToken,
        onAudit: (ev) => cloudDb.appendAudit(ev),
        onSessionCountChange: (count) => {
            try { updater?.notifyStreamCountChanged?.(count); } catch {}
        }
    });

    updater = injectedUpdater || createCloudUpdater({
        appRoot,
        dataDir: effectiveDataDir,
        getActiveStreamCount: () => streams.listSessions().length,
        onAudit: (action, detail) => {
            if (action && typeof action === 'object') {
                cloudDb.appendAudit(action);
            } else {
                cloudDb.appendAudit({
                    action: String(action || 'updater.event'),
                    target: detail?.releaseId || detail?.filename || null,
                    detail: detail || null
                });
            }
        }
    });

    function userHasActiveStreamOrViewer(userId) {
        if (typeof streams.hasPendingStarts === 'function') {
            if (streams.hasPendingStarts(userId)) return true;
        }
        const list = streams.listSessions();
        for (const sess of list) {
            if (sess.userId === userId) return true;
            const full = streams.getSession(sess.profileId);
            if (!full || !full.wsClients) continue;
            for (const entry of full.wsClients) {
                if (entry && typeof entry === 'object' && 'userId' in entry && entry.userId === userId) {
                    return true;
                }
            }
        }
        return false;
    }

    async function getAllowedProfileIdsForUser(user) {
        const allProfiles = await callStudioRpc('profiles', {});
        updateProfileCacheFromList(allProfiles);
        const allowed = new Set();
        for (const p of Array.isArray(allProfiles) ? allProfiles : []) {
            if (cloudDb.hasProfilePerm(user, p, 'launch')) {
                allowed.add(p.id);
            }
        }
        return allowed;
    }

    async function enforceRevocationForUser(userId, actor, reason) {
        const target = cloudDb.getUserById(userId);
        if (!target || target.disabled) {
            streams.disconnectUserSockets(userId, null, reason);
            return streams.terminateUserSessions(userId, { reason, actor });
        }
        if (!userHasActiveStreamOrViewer(userId)) {
            return [];
        }
        const allowedIds = await getAllowedProfileIdsForUser(target);
        // Disconnect any WS viewing a disallowed profile and stop browser sessions started by this user
        for (const sess of streams.listSessions()) {
            if (!allowedIds.has(sess.profileId)) {
                streams.disconnectUserSockets(userId, sess.profileId, reason);
            }
        }
        return streams.terminateUserSessions(userId, {
            reason,
            actor,
            allowedProfileIds: allowedIds
        });
    }

    // Periodic cleanup of expired SQLite sessions, old audit logs, and login rate-limit map
    const maintenanceTimer = setInterval(() => {
        try { pruneLoginAttempts(); } catch {}
        try { cloudDb.cleanupExpired(); } catch {}
    }, 15 * 60 * 1000);
    maintenanceTimer.unref?.();

    async function handleApi(req, res, reqUrl) {
        const pathname = reqUrl.pathname;
        const ip = getClientIp(req, trustProxy);
        const isMutating = req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH' || req.method === 'DELETE';

        if (isMutating) {
            if (!isOriginAllowed(req, { requireOrigin: false, allowedOrigins: normalizedAllowedOrigins })) {
                sendJson(res, 403, { error: '跨站请求被拒绝（Origin / Sec-Fetch-Site 校验失败）' });
                return;
            }
            if (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') {
                const contentLength = Number(req.headers['content-length'] || 0);
                const hasTransferEncoding = Boolean(req.headers['transfer-encoding']);
                const hasBody = contentLength > 0 || hasTransferEncoding;
                const isBinaryUploadPath = pathname === '/api/admin/update/upload' || pathname === '/api/admin/releases/publish';
                if (hasBody) {
                    const ctOk = isBinaryUploadPath ? hasBinaryUploadContentType(req) : hasJsonContentType(req);
                    if (!ctOk) {
                        sendJson(res, 415, {
                            error: isBinaryUploadPath
                                ? '上传接口必须使用 application/gzip、application/octet-stream 或 application/json'
                                : '请求必须使用 Content-Type: application/json'
                        });
                        return;
                    }
                }
            }
        }

        if (pathname === '/api/health' && req.method === 'GET') {
            const health = await fetchBackendHealth({ force: true });
            const upd = updater.getStatus();
            sendJson(res, 200, {
                ok: health.strictEgressVerified,
                service: 'camoufox-cloud-gateway',
                mode: 'cloud-stream-zero-local-data',
                version: upd.version,
                pendingRestart: upd.pendingRestart ? {
                    releaseId: upd.pendingRestart.releaseId,
                    version: upd.pendingRestart.version,
                    requestedAt: upd.pendingRestart.requestedAt
                } : null,
                directEgressDisabled: disableDirectEgress,
                backendOk: health.backendOk,
                strictNoDirectEgress: health.strictNoDirectEgress,
                strictEgressVerified: health.strictEgressVerified,
                activeStreams: streams.listSessions().length
            });
            return;
        }

        // ---- Auth endpoints (unauthenticated) ----
        if (pathname === '/api/auth/login' && req.method === 'POST') {
            const body = await readJsonBody(req);
            const username = String(body.username || '').trim();
            const password = String(body.password || '');
            const rateKeyIpUser = `${ip}:${username.toLowerCase()}`;
            const rateKeyUser = `user:${username.toLowerCase()}`;
            const rlIp = checkLoginRateLimit(rateKeyIpUser);
            if (!rlIp.ok) {
                sendJson(res, 429, { error: `尝试过于频繁，请 ${rlIp.retryAfterSec} 秒后重试` });
                return;
            }
            const rlUser = username ? checkLoginRateLimit(rateKeyUser) : { ok: true };
            if (!rlUser.ok) {
                sendJson(res, 429, { error: `账号尝试过于频繁，请 ${rlUser.retryAfterSec} 秒后重试` });
                return;
            }
            const authRes = await cloudDb.authenticate(username, password, {
                ip,
                userAgent: req.headers['user-agent']
            });
            if (!authRes.ok) {
                recordLoginFailure(rateKeyIpUser, 8);
                if (username) recordLoginFailure(rateKeyUser, 16);
                sendJson(res, authRes.status || 401, { error: authRes.error });
                return;
            }
            clearLoginFailure(rateKeyIpUser);
            if (username) clearLoginFailure(rateKeyUser);
            const cookieFlags = [
                `cfx_cloud_token=${encodeURIComponent(authRes.token)}`,
                'Path=/',
                'HttpOnly',
                'SameSite=Strict',
                ...(useTls ? ['Secure'] : []),
                'Max-Age=86400'
            ].join('; ');
            sendJson(res, 200, {
                ok: true,
                user: authRes.user,
                expiresAt: authRes.expiresAt,
                directEgressDisabled: disableDirectEgress
            }, { 'Set-Cookie': cookieFlags });
            return;
        }

        if (pathname === '/api/auth/logout' && req.method === 'POST') {
            const token = extractSessionToken(req);
            const verified = cloudDb.verifySessionToken(token);
            if (verified?.user) {
                streams.disconnectUserSockets(verified.user.id, null, '已退出登录');
            }
            cloudDb.revokeSession(token, { ip });
            const clearCookie = [
                'cfx_cloud_token=',
                'Path=/',
                'HttpOnly',
                'SameSite=Strict',
                ...(useTls ? ['Secure'] : []),
                'Max-Age=0'
            ].join('; ');
            sendJson(res, 200, { ok: true }, { 'Set-Cookie': clearCookie });
            return;
        }

        // ---- Authenticated endpoints ----
        const token = extractSessionToken(req);
        const session = cloudDb.verifySessionToken(token);
        if (!session) {
            sendJson(res, 401, { error: '未登录或会话已失效，请重新登录' });
            return;
        }
        const user = session.user;
        const isAdminUser = cloudDb.isAdmin(user);

        if (pathname === '/api/auth/me' && req.method === 'GET') {
            const { projectMap, profileMap } = cloudDb.getUserGrants(user.id);
            sendJson(res, 200, {
                ok: true,
                user,
                isAdmin: isAdminUser,
                directEgressDisabled: disableDirectEgress,
                allPerms: ALL_PERMS,
                roleTemplates: ROLE_TEMPLATES,
                projectGrants: [...projectMap.entries()].map(([project_id, set]) => ({ project_id, perms: [...set] })),
                profileGrants: [...profileMap.entries()].map(([profile_id, set]) => ({ profile_id, perms: [...set] }))
            });
            return;
        }

        if (pathname === '/api/auth/change-password' && req.method === 'POST') {
            const body = await readJsonBody(req);
            const currentPassword = String(body.currentPassword || '');
            const newPassword = String(body.newPassword || '');
            const relogin = await cloudDb.changeOwnPassword(user.id, currentPassword, newPassword, {
                ip,
                userAgent: req.headers['user-agent']
            });
            if (!relogin.ok) {
                sendJson(res, relogin.status || 400, { error: relogin.error || '原密码错误' });
                return;
            }
            // Disconnect any other devices/sessions watching VNC streams for this user
            streams.disconnectUserSockets(user.id, null, '密码已修改，旧会话已断开', { excludeSessionId: relogin.sessionId });
            // Remove plaintext initial owner credentials file once owner rotates password
            if (user.role === 'owner' && credentialsFile) {
                try {
                    if (fs.existsSync(credentialsFile)) {
                        fs.unlinkSync(credentialsFile);
                    }
                } catch {}
            }
            const cookieFlags = [
                `cfx_cloud_token=${encodeURIComponent(relogin.token)}`,
                'Path=/',
                'HttpOnly',
                'SameSite=Strict',
                ...(useTls ? ['Secure'] : []),
                'Max-Age=86400'
            ].join('; ');
            sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookieFlags });
            return;
        }

        // ---- Projects ----
        if (pathname === '/api/projects' && req.method === 'GET') {
            const allProjects = await callStudioRpc('projects', {});
            const list = Array.isArray(allProjects) ? allProjects : [];
            if (isAdminUser) {
                sendJson(res, 200, { ok: true, projects: list });
                return;
            }
            const { projectMap } = cloudDb.getUserGrants(user.id);
            const visible = list.filter((proj) => projectMap.has(proj.id));
            sendJson(res, 200, { ok: true, projects: visible });
            return;
        }

        if (pathname === '/api/projects' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可创建分组' });
                return;
            }
            const body = await readJsonBody(req);
            const created = await callStudioRpc('create_project', { name: body.name });
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'project.create', target: created?.id, detail: { name: body.name } });
            sendJson(res, 201, { ok: true, project: created });
            return;
        }

        const projDeleteMatch = pathname.match(/^\/api\/projects\/([^/]+)$/);
        if (projDeleteMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可删除分组' });
                return;
            }
            const id = decodeURIComponent(projDeleteMatch[1]);
            // Snapshot profiles in this project before deletion so we can re-enforce active streams
            const beforeProfiles = await callStudioRpc('profiles', {});
            const affectedProfileIds = new Set(
                (Array.isArray(beforeProfiles) ? beforeProfiles : [])
                    .filter((p) => p && p.project_id === id)
                    .map((p) => p.id)
            );
            await callStudioRpc('delete_project', { id });
            invalidateProfileCache();
            // Re-enforce revocation for any non-admin user with active streams/viewers on profiles formerly in this project
            if (affectedProfileIds.size > 0) {
                const affectedUserIds = new Set();
                for (const sess of streams.listSessions()) {
                    if (!affectedProfileIds.has(sess.profileId)) continue;
                    if (sess.userId) affectedUserIds.add(sess.userId);
                    const full = streams.getSession(sess.profileId);
                    if (full?.wsClients) {
                        for (const entry of full.wsClients) {
                            if (entry && typeof entry === 'object' && entry.userId) {
                                affectedUserIds.add(entry.userId);
                            }
                        }
                    }
                }
                if (typeof streams.hasPendingStarts === 'function' && streams.hasPendingStarts()) {
                    for (const u of cloudDb.listUsers()) {
                        if (!cloudDb.isAdmin(u) && streams.hasPendingStarts(u.id)) {
                            affectedUserIds.add(u.id);
                        }
                    }
                }
                for (const uid of affectedUserIds) {
                    const u = cloudDb.getUserById(uid);
                    if (u && !cloudDb.isAdmin(u)) {
                        await enforceRevocationForUser(uid, user, '所属分组已被管理员删除');
                    }
                }
            }
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'project.delete', target: id });
            sendJson(res, 200, { ok: true });
            return;
        }

        // ---- Presets ----
        if (pathname === '/api/presets' && req.method === 'GET') {
            const presets = await callStudioRpc('suite_presets', {});
            sendJson(res, 200, { ok: true, presets });
            return;
        }

        // ---- Proxies ----
        if (pathname === '/api/proxies' && req.method === 'GET') {
            if (!isAdminUser && !cloudDb.hasAnyPerm(user, ['edit_proxy', 'create_profile'])) {
                sendJson(res, 403, { error: '无权查看代理池列表' });
                return;
            }
            const allProxies = await callStudioRpc('proxies', {});
            const list = Array.isArray(allProxies) ? allProxies : [];
            sendJson(res, 200, {
                ok: true,
                proxies: list.map((px) => redactProxyForUser(px, isAdminUser))
            });
            return;
        }

        if (pathname === '/api/proxies' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可新增/修改代理池' });
                return;
            }
            const body = await readJsonBody(req);
            const saved = await callStudioRpc('save_proxy', { proxy: body });
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'proxy.save', target: saved?.id, detail: { name: body.name, host: body.host, port: body.port } });
            sendJson(res, 200, { ok: true, proxy: saved });
            return;
        }

        if (pathname === '/api/proxies/batch' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可批量导入代理池' });
                return;
            }
            const body = await readJsonBody(req);
            const items = Array.isArray(body?.proxies) ? body.proxies.slice(0, 500) : [];
            if (items.length === 0) {
                sendJson(res, 400, { error: '请至少提供一条有效代理' });
                return;
            }
            const added = [];
            const failed = [];
            for (const item of items) {
                try {
                    const saved = await callStudioRpc('save_proxy', { proxy: item });
                    added.push(saved);
                } catch (err) {
                    failed.push({
                        raw: item?.raw || `${item?.host || ''}:${item?.port || ''}`,
                        error: err?.message || String(err)
                    });
                }
            }
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'proxy.batch_import',
                detail: { requested: items.length, added: added.length, failed: failed.length }
            });
            sendJson(res, 200, {
                ok: true,
                added: added.length,
                failedCount: failed.length,
                failed: failed.slice(0, 20),
                proxies: added
            });
            return;
        }

        const proxyIdMatch = pathname.match(/^\/api\/proxies\/([^/]+)$/);
        if (proxyIdMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可删除代理' });
                return;
            }
            const id = decodeURIComponent(proxyIdMatch[1]);
            const activeSessions = streams.listSessions();
            if (activeSessions.length > 0) {
                const allProfiles = await callStudioRpc('profiles', {});
                updateProfileCacheFromList(allProfiles);
                const profById = new Map((Array.isArray(allProfiles) ? allProfiles : []).map((p) => [p.id, p]));
                const busy = activeSessions.filter((s) => profById.get(s.profileId)?.proxy_id === id);
                if (busy.length > 0) {
                    sendJson(res, 409, {
                        error: `该代理正被 ${busy.length} 个运行中的云端会话使用，请先关闭对应会话后再删除代理`,
                        activeProfileIds: busy.map((s) => s.profileId)
                    });
                    return;
                }
            }
            await callStudioRpc('delete_proxy', { id });
            invalidateProfileCache();
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'proxy.delete', target: id });
            sendJson(res, 200, { ok: true });
            return;
        }

        const proxyCheckMatch = pathname.match(/^\/api\/proxies\/([^/]+)\/check$/);
        if (proxyCheckMatch && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可检测代理' });
                return;
            }
            const id = decodeURIComponent(proxyCheckMatch[1]);
            const result = await callStudioRpc('check_proxy', { proxyId: id });
            sendJson(res, 200, { ok: true, result });
            return;
        }

        // ---- Profiles ----
        if (pathname === '/api/profiles' && req.method === 'GET') {
            const allProfiles = await callStudioRpc('profiles', {});
            const list = Array.isArray(allProfiles) ? allProfiles : [];
            updateProfileCacheFromList(list);
            const visible = [];
            for (const p of list) {
                const perms = cloudDb.resolveProfilePerms(user, p);
                if (perms.length === 0) continue;
                visible.push(redactProfileForUser(p, perms, streams.getSession(p.id)));
            }
            sendJson(res, 200, { ok: true, profiles: visible, directEgressDisabled: disableDirectEgress });
            return;
        }

        if (pathname === '/api/profiles' && req.method === 'POST') {
            const body = await readJsonBody(req);
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const existing = body.id ? (allProfiles || []).find((p) => p.id === body.id) : null;
            let sanitizedPayload;
            let effectivePerms;

            if (existing) {
                const perms = cloudDb.resolveProfilePerms(user, existing);
                effectivePerms = perms;
                if (!perms.includes('edit_profile') && !isAdminUser) {
                    sendJson(res, 403, { error: '无权编辑此环境' });
                    return;
                }

                // Detect forbidden field modifications explicitly before building whitelisted payload
                const hasFingerprintPerm = isAdminUser || perms.includes('edit_fingerprint');
                const hasProxyPerm = isAdminUser || perms.includes('edit_proxy');
                const hasRevealPerm = isAdminUser || perms.includes('reveal_secrets');

                if (!hasFingerprintPerm) {
                    for (const f of EDIT_FINGERPRINT_FIELDS) {
                        if (body[f] !== undefined && JSON.stringify(body[f]) !== JSON.stringify(existing[f])) {
                            sendJson(res, 403, { error: `无权修改环境指纹或启动配置字段（${f}）` });
                            return;
                        }
                    }
                }
                if (!hasProxyPerm && body.proxy_id !== undefined && body.proxy_id !== existing.proxy_id) {
                    sendJson(res, 403, { error: '无权更换环境代理' });
                    return;
                }

                // Handle project_id reassignment strictly
                let nextProjectId = existing.project_id ?? null;
                if (body.project_id !== undefined && body.project_id !== existing.project_id) {
                    const targetProjId = body.project_id || null;
                    const canMove = isAdminUser || (
                        cloudDb.hasProjectPerm(user, targetProjId, 'create_profile')
                        && perms.includes('delete_profile')
                    );
                    if (!canMove) {
                        sendJson(res, 403, { error: '无权将环境移动到目标分组' });
                        return;
                    }
                    nextProjectId = targetProjId;
                }

                if (isAdminUser) {
                    sanitizedPayload = { ...existing, ...body, id: existing.id, project_id: nextProjectId };
                } else {
                    if (body.project_name_new !== undefined && String(body.project_name_new).trim() !== '') {
                        delete body.project_name_new;
                    }
                    sanitizedPayload = { ...existing, id: existing.id, project_id: nextProjectId };
                    delete sanitizedPayload.project_name_new;
                    for (const f of EDIT_PROFILE_FIELDS) {
                        if (body[f] !== undefined) sanitizedPayload[f] = body[f];
                    }
                    if (hasRevealPerm) {
                        for (const f of REVEAL_SECRET_FIELDS) {
                            if (body[f] !== undefined) sanitizedPayload[f] = body[f];
                        }
                    } else {
                        sanitizedPayload.account_password = existing.account_password;
                        sanitizedPayload.account_totp = existing.account_totp;
                    }
                    if (hasFingerprintPerm) {
                        for (const f of EDIT_FINGERPRINT_FIELDS) {
                            if (body[f] !== undefined) sanitizedPayload[f] = body[f];
                        }
                    }
                    if (hasProxyPerm) {
                        for (const f of EDIT_PROXY_FIELDS) {
                            if (body[f] !== undefined) sanitizedPayload[f] = body[f];
                        }
                    }
                }
            } else {
                const projId = body.project_id || null;
                if (!isAdminUser && !cloudDb.hasProjectPerm(user, projId, 'create_profile')) {
                    sendJson(res, 403, { error: '无权在此分组下新建环境' });
                    return;
                }
                if (isAdminUser) {
                    sanitizedPayload = { ...body };
                } else {
                    const allowedOnCreate = new Set([
                        'project_id',
                        ...EDIT_PROFILE_FIELDS,
                        ...EDIT_PROXY_FIELDS,
                        ...EDIT_FINGERPRINT_FIELDS,
                        ...(cloudDb.hasProjectPerm(user, projId, 'reveal_secrets') ? REVEAL_SECRET_FIELDS : [])
                    ]);
                    sanitizedPayload = {};
                    for (const key of allowedOnCreate) {
                        if (body[key] !== undefined) sanitizedPayload[key] = body[key];
                    }
                    sanitizedPayload.project_id = projId;
                    delete sanitizedPayload.project_name_new;
                }
            }

            // Enforce no-direct-egress policy: proxy_id is mandatory on server and must exist & be non-wireguard
            if (disableDirectEgress && !sanitizedPayload.proxy_id) {
                sendJson(res, 400, { error: '服务器已禁用直连出口（无直通模式），必须为环境绑定有效代理。' });
                return;
            }
            if (sanitizedPayload.proxy_id) {
                const allProxies = await callStudioRpc('proxies', {});
                const matchedProxy = (Array.isArray(allProxies) ? allProxies : []).find((px) => px && px.id === sanitizedPayload.proxy_id);
                if (!matchedProxy) {
                    sendJson(res, 400, { error: '绑定的代理不存在，请刷新代理列表后重试。' });
                    return;
                }
                if (disableDirectEgress && String(matchedProxy.kind || '').toLowerCase() === 'wireguard') {
                    sendJson(res, 400, { error: '无直通模式下不允许绑定 wireguard 代理类型。' });
                    return;
                }
            }
            sanitizedPayload.allow_no_proxy = false;

            const saved = await callStudioRpc('save_profile', { profile: sanitizedPayload });
            invalidateProfileCache();
            const returnedPerms = effectivePerms || cloudDb.resolveProfilePerms(user, saved || sanitizedPayload);
            const redactedSaved = saved ? redactProfileForUser(saved, returnedPerms, streams.getSession(saved.id)) : saved;

            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: existing ? 'profile.update' : 'profile.create',
                target: saved?.id || sanitizedPayload.id,
                detail: { name: sanitizedPayload.name, project_id: sanitizedPayload.project_id, proxy_id: sanitizedPayload.proxy_id }
            });
            sendJson(res, existing ? 200 : 201, { ok: true, profile: redactedSaved });
            return;
        }

        const profileDeleteMatch = pathname.match(/^\/api\/profiles\/([^/]+)$/);
        if (profileDeleteMatch && req.method === 'DELETE') {
            const id = decodeURIComponent(profileDeleteMatch[1]);
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (allProfiles || []).find((p) => p.id === id);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!cloudDb.hasProfilePerm(user, target, 'delete_profile')) {
                sendJson(res, 403, { error: '无权删除此环境' });
                return;
            }
            await streams.stopStreamSession(id, { reason: 'profile_deleted', actor: user });
            await callStudioRpc('delete_profile', { id });
            invalidateProfileCache();
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'profile.delete', target: id });
            sendJson(res, 200, { ok: true });
            return;
        }

        // ---- Cloud Stream Launch / Stop ----
        const streamLaunchMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/launch$/);
        if (streamLaunchMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(streamLaunchMatch[1]);
            const body = await readJsonBody(req).catch(() => ({}));
            if (disableDirectEgress) {
                const health = await fetchBackendHealth();
                if (!health.strictEgressVerified) {
                    sendJson(res, 503, { error: '后端未开启严格无直通模式（strictNoDirectEgress），已拒绝启动浏览器环境。' });
                    return;
                }
            }
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (allProfiles || []).find((p) => p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!cloudDb.hasProfilePerm(user, target, 'launch')) {
                sendJson(res, 403, { error: '无权启动此浏览器环境' });
                return;
            }
            if (disableDirectEgress && !target.proxy_id) {
                sendJson(res, 409, { error: '服务器已禁用直连出口（无直通模式），请先为该环境绑定有效代理后再启动。' });
                return;
            }
            const sess = await streams.startStreamSession({
                profileId,
                user,
                width: body.width || 1440,
                height: body.height || 900
            });
            // Post-launch TOCTOU re-check: verify session & launch permission were not revoked while launching
            const postSession = cloudDb.verifySessionToken(token);
            if (!postSession || !cloudDb.hasProfilePerm(postSession.user, target, 'launch')) {
                await streams.stopStreamSession(profileId, { reason: 'revoked_during_launch', actor: user });
                sendJson(res, 403, { error: '启动期间会话失效或权限已被收回' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                stream: {
                    profileId: sess.profileId,
                    display: sess.display,
                    width: sess.width,
                    height: sess.height,
                    wsPath: `/ws/vnc/${encodeURIComponent(sess.profileId)}`,
                    viewerUrl: `/viewer.html?profile=${encodeURIComponent(sess.profileId)}&name=${encodeURIComponent(target.name || profileId)}`
                }
            });
            return;
        }

        const streamStopMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/stop$/);
        if (streamStopMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(streamStopMatch[1]);
            const active = streams.getSession(profileId);
            const isOwnerOfSession = Boolean(active && active.userId === user.id);
            if (!isAdminUser && !isOwnerOfSession) {
                sendJson(res, 403, { error: '仅管理员或当前会话启动者可关闭此浏览器会话' });
                return;
            }
            await streams.stopStreamSession(profileId, { reason: 'user_stopped', actor: user });
            sendJson(res, 200, { ok: true });
            return;
        }

        const exportCookiesMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/cookies$/);
        if (exportCookiesMatch && req.method === 'GET') {
            const profileId = decodeURIComponent(exportCookiesMatch[1]);
            const allProfiles = await callStudioRpc('profiles', {});
            const target = (allProfiles || []).find((p) => p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!cloudDb.hasProfilePerm(user, target, 'export_cookies')) {
                sendJson(res, 403, { error: '无权导出此环境的 Cookies' });
                return;
            }
            const cookies = await callStudioRpc('export_cookies', { id: profileId });
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'profile.export_cookies', target: profileId });
            sendJson(res, 200, { ok: true, cookies });
            return;
        }

        // ---- Admin: User & Permission Management ----
        if (pathname === '/api/admin/users' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可访问用户列表' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                users: cloudDb.listUsers(),
                activeStreams: streams.listSessions()
            });
            return;
        }

        if (pathname === '/api/admin/users/generate' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可执行此操作' });
                return;
            }
            const body = await readJsonBody(req).catch(() => ({}));
            const uLen = Math.max(6, Math.min(32, Number(body.usernameLength) || 12));
            const pLen = Math.max(12, Math.min(64, Number(body.passwordLength) || 16));
            sendJson(res, 200, {
                ok: true,
                username: generateAdminUsername(uLen),
                password: generateStrongPassword(pLen)
            });
            return;
        }

        if (pathname === '/api/admin/users' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可创建子用户' });
                return;
            }
            const body = await readJsonBody(req);
            const username = body.username || generateAdminUsername(12);
            const password = body.password || generateStrongPassword(16);
            const created = await cloudDb.createUser({
                username,
                password,
                displayName: body.display_name || body.displayName || username,
                role: body.role || 'member',
                actor: user,
                ip
            });
            if (Array.isArray(body.project_grants)) {
                for (const g of body.project_grants) {
                    if (g?.project_id) {
                        cloudDb.setProjectGrant(created.id, g.project_id, g.perms || ['view', 'launch'], { actor: user, ip });
                    }
                }
            }
            sendJson(res, 201, {
                ok: true,
                user: created,
                credentials: { username, password }
            });
            return;
        }

        const adminUserMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)$/);
        if (adminUserMatch && req.method === 'PATCH') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可修改用户' });
                return;
            }
            const targetId = decodeURIComponent(adminUserMatch[1]);
            const targetUser = cloudDb.getUserById(targetId);
            if (!targetUser) {
                sendJson(res, 404, { error: '用户不存在' });
                return;
            }
            if (targetUser.role === 'owner' && user.role !== 'owner') {
                sendJson(res, 403, { error: '仅主管理员可修改或重置主管理员账号' });
                return;
            }
            const body = await readJsonBody(req);
            const updated = await cloudDb.updateUser(targetId, {
                displayName: body.display_name ?? body.displayName,
                role: body.role,
                disabled: body.disabled,
                password: body.password
            }, { actor: user, ip });
            let terminated = [];
            if (body.disabled === true || body.password || body.role) {
                terminated = await enforceRevocationForUser(targetId, user, '管理员已修改或禁用您的账号');
            }
            sendJson(res, 200, { ok: true, user: updated, terminatedStreams: terminated });
            return;
        }

        if (adminUserMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可删除用户' });
                return;
            }
            const targetId = decodeURIComponent(adminUserMatch[1]);
            const targetUser = cloudDb.getUserById(targetId);
            if (!targetUser) {
                sendJson(res, 404, { error: '用户不存在' });
                return;
            }
            if (targetUser.role === 'owner' && user.role !== 'owner') {
                sendJson(res, 403, { error: '仅主管理员可操作主管理员账号' });
                return;
            }
            // Revoke and delete user in DB FIRST so no concurrent launch/WS upgrade can slip in while stopping streams
            const deleted = cloudDb.deleteUser(targetId, { actor: user, ip });
            streams.disconnectUserSockets(targetId, null, '账号已被管理员删除');
            const terminated = await streams.terminateUserSessions(targetId, { reason: 'user_deleted', actor: user });
            sendJson(res, 200, { ok: true, deleted, terminatedStreams: terminated });
            return;
        }

        const kickMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/kick$/);
        if (kickMatch && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可强制踢下线' });
                return;
            }
            const targetId = decodeURIComponent(kickMatch[1]);
            const targetUser = cloudDb.getUserById(targetId);
            if (!targetUser) {
                sendJson(res, 404, { error: '用户不存在' });
                return;
            }
            if (targetUser.role === 'owner' && user.role !== 'owner') {
                sendJson(res, 403, { error: '仅主管理员可强制踢下线主管理员账号' });
                return;
            }
            cloudDb.revokeAllUserSessions(targetId, { actor: user });
            streams.disconnectUserSockets(targetId, null, '已被管理员强制下线');
            const terminated = await streams.terminateUserSessions(targetId, { reason: 'admin_kicked', actor: user });
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'user.kick', target: targetId, detail: { terminated } });
            sendJson(res, 200, { ok: true, terminatedStreams: terminated });
            return;
        }

        const projGrantMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/project-grants$/);
        if (projGrantMatch && req.method === 'PUT') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可调整分组权限' });
                return;
            }
            const targetId = decodeURIComponent(projGrantMatch[1]);
            const body = await readJsonBody(req);
            const grant = cloudDb.setProjectGrant(targetId, body.project_id, body.perms, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已变更分组权限');
            sendJson(res, 200, { ok: true, grant, terminatedStreams: terminated });
            return;
        }

        const projGrantDelMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/project-grants\/([^/]+)$/);
        if (projGrantDelMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可收回分组权限' });
                return;
            }
            const targetId = decodeURIComponent(projGrantDelMatch[1]);
            const projectId = decodeURIComponent(projGrantDelMatch[2]);
            cloudDb.removeProjectGrant(targetId, projectId, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已收回分组访问权限');
            sendJson(res, 200, { ok: true, terminatedStreams: terminated });
            return;
        }

        const profGrantMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/profile-grants$/);
        if (profGrantMatch && req.method === 'PUT') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可调整单环境权限' });
                return;
            }
            const targetId = decodeURIComponent(profGrantMatch[1]);
            const body = await readJsonBody(req);
            const grant = cloudDb.setProfileGrant(targetId, body.profile_id, body.perms, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已变更环境权限');
            sendJson(res, 200, { ok: true, grant, terminatedStreams: terminated });
            return;
        }

        const profGrantDelMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/profile-grants\/([^/]+)$/);
        if (profGrantDelMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可收回单环境权限' });
                return;
            }
            const targetId = decodeURIComponent(profGrantDelMatch[1]);
            const profileId = decodeURIComponent(profGrantDelMatch[2]);
            cloudDb.removeProfileGrant(targetId, profileId, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已收回此环境访问权限');
            sendJson(res, 200, { ok: true, terminatedStreams: terminated });
            return;
        }

        if (pathname === '/api/admin/streams' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看活跃云端流' });
                return;
            }
            sendJson(res, 200, { ok: true, streams: streams.listSessions() });
            return;
        }

        if (pathname === '/api/admin/audit' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看审计日志' });
                return;
            }
            const limit = Number(reqUrl.searchParams.get('limit') || 200);
            sendJson(res, 200, { ok: true, logs: cloudDb.listAudit({ limit }) });
            return;
        }

        // ---- Admin: Server Hot-Update & Release Management ----
        if (pathname === '/api/admin/update/status' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看服务器版本与热更新状态' });
                return;
            }
            sendJson(res, 200, { ok: true, status: updater.getStatus() });
            return;
        }

        if (pathname === '/api/admin/update/check' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可检查上游更新' });
                return;
            }
            const body = await readJsonBody(req).catch(() => ({}));
            const result = await updater.checkUpstream({
                remote: body.remote,
                branch: body.branch
            });
            sendJson(res, 200, result);
            return;
        }

        if (pathname === '/api/admin/update/upload' && req.method === 'POST') {
            if (!isAdminUser) {
                req.resume();
                sendJson(res, 403, { error: '仅管理员可上传发版包进行热更新' });
                return;
            }
            const sha256 = String(req.headers['x-release-sha256'] || reqUrl.searchParams.get('sha256') || '').trim();
            const force = parseBoolFlag(
                reqUrl.searchParams.get('force') ?? req.headers['x-release-force'],
                false
            );
            const deferRaw = reqUrl.searchParams.get('defer')
                ?? reqUrl.searchParams.get('deferWhenBusy')
                ?? req.headers['x-release-defer'];
            const deferWhenBusy = force ? false : parseBoolFlag(deferRaw, true);

            let tarBuf;
            if (hasJsonContentType(req)) {
                const body = await readJsonBody(req, DEFAULT_MAX_ARCHIVE_BYTES);
                tarBuf = body?.tarballBase64 ? Buffer.from(String(body.tarballBase64), 'base64') : Buffer.alloc(0);
            } else {
                tarBuf = await readRawBody(req, DEFAULT_MAX_ARCHIVE_BYTES);
            }

            const result = await updater.applyTarballBuffer(tarBuf, {
                sha256,
                deferWhenBusy,
                force,
                actor: user.username || user.id
            });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'updater.upload_apply',
                target: result.releaseId || null,
                detail: {
                    version: result.version,
                    mode: result.mode,
                    restartRequired: result.restartRequired,
                    deferred: result.deferred,
                    fileCount: result.fileCount
                }
            });
            sendJson(res, 200, result);
            return;
        }

        if (pathname === '/api/admin/update/git-pull' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可执行 Git 拉取更新' });
                return;
            }
            const body = await readJsonBody(req).catch(() => ({}));
            const force = Boolean(body.force);
            const deferWhenBusy = force ? false : (body.deferWhenBusy !== false && body.defer !== false);
            const result = await updater.applyGitPull({
                remote: body.remote,
                branch: body.branch,
                deferWhenBusy,
                force,
                actor: user.username || user.id
            });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'updater.git_pull',
                target: result.releaseId || null,
                detail: {
                    version: result.version || null,
                    upToDate: Boolean(result.upToDate),
                    mode: result.mode || null,
                    deferred: Boolean(result.deferred)
                }
            });
            sendJson(res, 200, result);
            return;
        }

        if (pathname === '/api/admin/update/rollback' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可执行版本回滚' });
                return;
            }
            const body = await readJsonBody(req).catch(() => ({}));
            const force = body.force !== undefined ? Boolean(body.force) : true;
            const deferWhenBusy = force ? false : (body.deferWhenBusy !== false && body.defer !== false);
            const result = await updater.rollback({
                backupName: body.backupName,
                force,
                deferWhenBusy,
                actor: user.username || user.id
            });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'updater.rollback',
                target: result.rolledBackTo || body.backupName || null,
                detail: { version: result.version, mode: result.mode }
            });
            sendJson(res, 200, result);
            return;
        }

        if (pathname === '/api/admin/releases/publish' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可发布客户端安装包' });
                return;
            }
            const version = String(reqUrl.searchParams.get('version') || req.headers['x-release-version'] || '').trim();
            const platform = String(reqUrl.searchParams.get('platform') || req.headers['x-release-platform'] || 'universal').trim();
            const filename = String(reqUrl.searchParams.get('filename') || req.headers['x-release-filename'] || '').trim();
            let notes = String(reqUrl.searchParams.get('notes') || '').trim();
            if (!notes && req.headers['x-release-notes']) {
                try {
                    notes = decodeURIComponent(String(req.headers['x-release-notes']));
                } catch {
                    notes = String(req.headers['x-release-notes']);
                }
            }
            const buffer = await readRawBody(req, DEFAULT_MAX_CLIENT_ASSET_BYTES);
            const result = updater.publishClientRelease({
                version,
                platform,
                filename,
                buffer,
                notes,
                actor: user.username || user.id
            });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'releases.publish',
                target: `${version}:${platform}:${filename}`,
                detail: { size: buffer.length, sha256: result.asset?.sha256 }
            });
            sendJson(res, 200, result);
            return;
        }

        // ---- Authenticated Client Release Check & Download ----
        if (pathname === '/api/releases/latest' && req.method === 'GET') {
            sendJson(res, 200, {
                ok: true,
                release: updater.getLatestClientRelease()
            });
            return;
        }

        const releaseDlMatch = pathname.match(/^\/api\/releases\/download\/([^/]+)$/);
        if (releaseDlMatch && (req.method === 'GET' || req.method === 'HEAD')) {
            const filename = decodeURIComponent(releaseDlMatch[1]);
            const asset = updater.resolveReleaseAsset(filename);
            if (!asset) {
                sendJson(res, 404, { error: '未找到指定的发布文件' });
                return;
            }
            res.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Content-Length': String(asset.size),
                'Content-Disposition': `attachment; filename="${asset.filename.replace(/["\\]/g, '_')}"`,
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
                'Referrer-Policy': 'no-referrer'
            });
            if (req.method === 'HEAD') {
                res.end();
                return;
            }
            const stream = fs.createReadStream(asset.filePath);
            pipeline(stream, res, (err) => {
                if (err && !res.destroyed) {
                    try { res.destroy(); } catch {}
                }
            });
            return;
        }

        sendJson(res, 404, { error: `Unknown endpoint: ${req.method} ${pathname}` });
    }

    const requestHandler = async (req, res) => {
        try {
            const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
            if (reqUrl.pathname.startsWith('/api/')) {
                await handleApi(req, res, reqUrl);
                return;
            }
            if (reqUrl.pathname.startsWith('/novnc/')) {
                // Only serve noVNC assets to authenticated users
                const token = extractSessionToken(req);
                if (!cloudDb.verifySessionToken(token)) {
                    sendJson(res, 401, { error: '请先登录' });
                    return;
                }
                serveStaticFile(req, res, novncDir, reqUrl.pathname.slice('/novnc/'.length));
                return;
            }
            const targetFile = reqUrl.pathname === '/' ? 'index.html' : reqUrl.pathname.slice(1);
            serveStaticFile(req, res, PUBLIC_DIR, targetFile);
        } catch (err) {
            const status = typeof err?.status === 'number' ? err.status : 500;
            sendJson(res, status, { error: err?.message || 'Internal Server Error', code: err?.code || null });
        }
    };

    const server = useTls
        ? https.createServer({
            cert: fs.readFileSync(tlsCertPath),
            key: fs.readFileSync(tlsKeyPath)
        }, requestHandler)
        : http.createServer(requestHandler);
    server.requestTimeout = 300_000;
    server.headersTimeout = 15_000;
    server.keepAliveTimeout = 65_000;

    const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false });

    server.on('upgrade', async (req, socket, head) => {
        try {
            const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
            const match = reqUrl.pathname.match(/^\/ws\/vnc\/([^/]+)$/);
            if (!match) {
                socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
                socket.destroy();
                return;
            }
            // CSWSH protection: strictly validate Origin & Sec-Fetch-Site on WebSocket upgrade
            if (!isOriginAllowed(req, { requireOrigin: true, allowedOrigins: normalizedAllowedOrigins })) {
                socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
                socket.destroy();
                return;
            }
            const profileId = decodeURIComponent(match[1]);
            const token = extractSessionToken(req);
            const session = cloudDb.verifySessionToken(token);
            if (!session) {
                socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
                socket.destroy();
                return;
            }
            const user = session.user;
            const target = await getProfileMeta(profileId);
            if (!target || !cloudDb.hasProfilePerm(user, target, 'launch')) {
                socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
                socket.destroy();
                return;
            }
            const activeStream = streams.getSession(profileId);
            if (!activeStream) {
                socket.write('HTTP/1.1 409 Conflict\r\n\r\n');
                socket.destroy();
                return;
            }
            if (activeStream.userId !== user.id && !cloudDb.isAdmin(user)) {
                socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
                socket.destroy();
                return;
            }

            wss.handleUpgrade(req, socket, head, (ws) => {
                try { ws._socket?.setNoDelay?.(true); } catch {}
                streams.registerWsClient(profileId, { ws, userId: user.id, sessionId: session.sessionId });

                const vncSock = activeStream.rfbUnixPath
                    ? net.createConnection({ path: activeStream.rfbUnixPath })
                    : net.createConnection({ host: '127.0.0.1', port: activeStream.rfbPort, noDelay: true });
                try { vncSock.setNoDelay?.(true); } catch {}

                let vncPaused = false;
                let wsPaused = false;
                let wsAlive = true;
                let permCheckInFlight = false;

                ws.on('pong', () => {
                    wsAlive = true;
                });

                const heartbeatTimer = setInterval(() => {
                    if (ws.readyState !== ws.OPEN) return;
                    if (!wsAlive) {
                        try { ws.terminate(); } catch {}
                        if (!vncSock.destroyed) vncSock.destroy();
                        return;
                    }
                    wsAlive = false;
                    try { ws.ping(); } catch {}
                }, WS_HEARTBEAT_INTERVAL_MS);
                heartbeatTimer.unref?.();

                // Re-validate auth & permission every 5s locally in SQLite using cached profile metadata (no 5s RPC storm)
                const permCheckTimer = setInterval(async () => {
                    if (permCheckInFlight) return;
                    permCheckInFlight = true;
                    try {
                        const stillAuthed = cloudDb.verifySessionToken(token);
                        if (!stillAuthed) {
                            ws.close(4001, '会话已过期或被踢下线');
                            vncSock.destroy();
                            return;
                        }
                        if (!cloudDb.isAdmin(stillAuthed.user)) {
                            const prof = await getProfileMeta(profileId);
                            if (!prof || !cloudDb.hasProfilePerm(stillAuthed.user, prof, 'launch')) {
                                ws.close(4003, '管理员已收回此环境权限');
                                vncSock.destroy();
                            }
                        }
                    } catch {
                        // Ignore transient errors on periodic check
                    } finally {
                        permCheckInFlight = false;
                    }
                }, 5000);
                permCheckTimer.unref?.();

                const cleanupTimers = () => {
                    clearInterval(permCheckTimer);
                    clearInterval(heartbeatTimer);
                };

                vncSock.on('data', (chunk) => {
                    if (ws.readyState !== ws.OPEN) return;
                    if (ws.bufferedAmount > WS_HIGH_WATERMARK && !vncPaused) {
                        vncPaused = true;
                        vncSock.pause();
                    }
                    ws.send(chunk, { binary: true }, () => {
                        if (vncPaused && ws.bufferedAmount < WS_LOW_WATERMARK && !vncSock.destroyed) {
                            vncPaused = false;
                            vncSock.resume();
                        }
                    });
                });
                vncSock.on('error', () => {
                    cleanupTimers();
                    try { ws.close(1011, 'VNC backend error'); } catch {}
                });
                vncSock.on('close', () => {
                    cleanupTimers();
                    try { ws.close(1000, 'VNC session closed'); } catch {}
                });

                ws.on('message', (data) => {
                    if (vncSock.destroyed) return;
                    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
                    const ok = vncSock.write(buf);
                    if (!ok && !wsPaused) {
                        wsPaused = true;
                        try { ws.pause?.(); } catch {}
                        vncSock.once('drain', () => {
                            wsPaused = false;
                            if (ws.readyState === ws.OPEN) {
                                try { ws.resume?.(); } catch {}
                            }
                        });
                    }
                });
                ws.on('close', () => {
                    cleanupTimers();
                    if (!vncSock.destroyed) vncSock.destroy();
                });
                ws.on('error', () => {
                    cleanupTimers();
                    if (!vncSock.destroyed) vncSock.destroy();
                });
            });
        } catch {
            try {
                socket.write('HTTP/1.1 500 Internal Server Error\r\n\r\n');
                socket.destroy();
            } catch {}
        }
    });

    async function close() {
        clearInterval(maintenanceTimer);
        await streams.shutdownAll();
        try { server.closeIdleConnections?.(); } catch {}
        try { server.closeAllConnections?.(); } catch {}
        await new Promise((resolve) => server.close(() => resolve()));
        cloudDb.close();
    }

    return {
        server,
        wss,
        cloudDb,
        streams,
        updater,
        boot,
        close
    };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
    const gateway = createCloudGateway();
    gateway.server.listen(LISTEN_PORT, LISTEN_HOST, () => {
        const proto = (TLS_CERT_PATH && TLS_KEY_PATH && fs.existsSync(TLS_CERT_PATH) && fs.existsSync(TLS_KEY_PATH)) ? 'https' : 'http';
        console.log(`[Camoufox Cloud Gateway] Listening on ${proto}://${LISTEN_HOST}:${LISTEN_PORT}`);
        console.log(`[Camoufox Cloud Gateway] Backend: ${BACKEND_URL} | Direct Egress Disabled: ${DISABLE_DIRECT_EGRESS}`);
        if (gateway.boot.created) {
            console.log(`[Camoufox Cloud Gateway] Initialized owner account "${gateway.boot.user.username}" (credentials saved to ${CREDENTIALS_FILE} with 0600 permissions)`);
        }
    });

    const shutdown = async () => {
        console.log('[Camoufox Cloud Gateway] Shutting down...');
        await gateway.close();
        process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
}
