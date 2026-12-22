// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Cloud (Sub-Account Edition) — Minimal Loopback Bridge Server
// Strictly cloud-only: ZERO local browser profiles, ZERO local Camoufox binary,
// ZERO local proxies/extensions/API keys. Only provides:
//   1. Built-in 5-second cryptographic UDP port-knocking (cloud_knock)
//   2. TLS SHA-256 fingerprint-pinned reverse proxy (/cloud-proxy/* HTTP + WebSocket)
//   3. Minimal UI preferences & cloud connection settings persisted in 0600 JSON.

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream';
import { fileURLToPath } from 'node:url';
import {
    decodeKnockToken,
    normalizeCloudConfig,
    probeCloudHealth,
    proxyCloudHttpRequest,
    proxyCloudWebSocketUpgrade,
    resolveCloudTlsPinForServer,
    sendCloudKnockSequence
} from './cloud-bridge.mjs';
import { authenticateCloudUpdateCredentials, createDesktopAppUpdater } from './app-updater.mjs';
import { sanitizeTelemetryText } from './browser-telemetry.mjs';
import { createDesktopTelemetry } from './telemetry.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DIST_DIR = path.join(__dirname, 'dist');
const HOST = process.env.CAMOUFOX_UI_HOST || '127.0.0.1';
const parsedPort = Number.parseInt(process.env.CAMOUFOX_UI_PORT ?? '17420', 10);
const PORT = Number.isInteger(parsedPort) && parsedPort >= 0 && parsedPort <= 65535 ? parsedPort : 17420;
const BOOTED_AT = new Date().toISOString();

function resolveAppVersion() {
    for (const candidate of [
        path.join(__dirname, 'package.json'),
        path.resolve(__dirname, '..', 'package.json')
    ]) {
        try {
            const pkg = JSON.parse(fs.readFileSync(candidate, 'utf8'));
            if (pkg?.version) return String(pkg.version).trim();
        } catch {
            // try next
        }
    }
    return '1.1.4';
}

const APP_VERSION = resolveAppVersion();

const CLIENT_TELEMETRY_EMAIL_KEY_RE = /^(?:email|account_?email|user_?email|login_?email)$/i;
const CLIENT_TELEMETRY_SECRET_KEY_RE = /^(?:password|passwd|pwd|secret|totp|totp_?secret|totp_?code|otpauth(?:_?uri)?|token|lease_?token|access_?token|refresh_?token|id_?token|api_?key|cookie|cookies|storage_?state|good_?storage_?state|authorization)$/i;

function scrubClientRpcTelemetryValue(val, depth = 0) {
    if (val === null || val === undefined) return val;
    if (typeof val === 'string') return sanitizeTelemetryText(val);
    if (typeof val !== 'object') return val;
    if (depth > 4) return '[truncated]';
    if (Array.isArray(val)) return val.slice(0, 20).map((v) => scrubClientRpcTelemetryValue(v, depth + 1));
    const out = {};
    for (const [k, v] of Object.entries(val)) {
        if (CLIENT_TELEMETRY_EMAIL_KEY_RE.test(k)) {
            const clean = String(v || '').trim().toLowerCase();
            out.emailHash = clean ? crypto.createHash('sha256').update(clean).digest('hex').slice(0, 12) : null;
            continue;
        }
        if (CLIENT_TELEMETRY_SECRET_KEY_RE.test(k)) {
            out[k] = v ? '[redacted]' : null;
            continue;
        }
        out[k] = scrubClientRpcTelemetryValue(v, depth + 1);
    }
    return out;
}

const clientSessionCookies = new Map();

function normalizeClientServerKey(serverUrl) {
    return String(serverUrl || '').trim().replace(/\/+$/, '');
}

export function getClientCloudSessionCookie(serverUrl) {
    const key = normalizeClientServerKey(serverUrl);
    if (!key) return '';
    return clientSessionCookies.get(key) || '';
}

const clientScopedUpdateTokens = new Map();

function getClientScopedUpdateToken(serverUrl) {
    const key = normalizeClientServerKey(serverUrl);
    if (!key) return '';
    const entry = clientScopedUpdateTokens.get(key);
    if (!entry) return '';
    if (Date.now() >= entry.expiresAtMs - 15_000) {
        clientScopedUpdateTokens.delete(key);
        return '';
    }
    return entry.token || '';
}

function setClientScopedUpdateToken(serverUrl, token, expiresAtIso) {
    const key = normalizeClientServerKey(serverUrl);
    if (!key) return;
    const cleanTok = String(token || '').trim();
    if (!cleanTok) {
        clientScopedUpdateTokens.delete(key);
        return;
    }
    const parsedExp = expiresAtIso ? Date.parse(String(expiresAtIso)) : NaN;
    const expiresAtMs = Number.isFinite(parsedExp) ? parsedExp : (Date.now() + 25 * 60 * 1000);
    clientScopedUpdateTokens.set(key, { token: cleanTok, expiresAtMs });
}

export function setClientCloudSessionCookie(serverUrl, cookiePair) {
    const key = normalizeClientServerKey(serverUrl);
    if (!key) return;
    const trimmed = String(cookiePair || '').trim();
    if (!trimmed) {
        clientSessionCookies.delete(key);
        clientScopedUpdateTokens.delete(key);
    } else {
        clientSessionCookies.set(key, trimmed);
    }
}

const clientAppUpdater = createDesktopAppUpdater({
    edition: 'client',
    currentVersion: APP_VERSION,
    getCloudConfig: () => loadClientState().cloudConfig,
    getAuthCredentials: (serverUrl) => {
        const target = serverUrl || loadClientState().cloudConfig.serverUrl;
        const cookie = getClientCloudSessionCookie(target);
        if (cookie) return { cookie, bearerToken: '' };
        return { cookie: '', bearerToken: getClientScopedUpdateToken(target) };
    },
    requireAuth: true,
    baseDir: __dirname,
    getActiveProfilesCount: () => 0
});

const isDirectEntry =
    Boolean(process.argv[1]) &&
    (path.resolve(process.argv[1]) === __filename ||
        process.argv[1].endsWith('desktop/server.mjs') ||
        process.argv[1].endsWith('desktop/cloud-client-server.mjs'));

function getClientStateDir() {
    return process.env.CAMOUFOX_CLOUD_CLIENT_STATE_DIR
        || path.join(os.homedir(), '.local', 'state', 'camoufox-cloud-client');
}

const clientTelemetryEnabled =
    process.env.CAMOUFOX_TELEMETRY_DISABLED !== '1' &&
    process.env.CAMOUFOX_DISABLE_TELEMETRY !== '1' &&
    (isDirectEntry ||
        process.env.CAMOUFOX_STUDIO_FORCE_LISTEN === '1' ||
        process.env.CAMOUFOX_TELEMETRY_ENABLED === '1');

export const clientTelemetry = createDesktopTelemetry({
    edition: 'client',
    appVersion: APP_VERSION,
    getCloudConfig: () => loadClientState().cloudConfig,
    baseDir: __dirname,
    stateDir: getClientStateDir(),
    collectLogs: clientTelemetryEnabled,
    enabled: clientTelemetryEnabled
});

function loadBundledCloudDefaults() {
    const candidates = [
        path.join(__dirname, 'cloud-defaults.json'),
        path.resolve(__dirname, '..', 'desktop', 'cloud-defaults.json')
    ];
    for (const file of candidates) {
        try {
            if (!fs.existsSync(file)) continue;
            const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
            if (parsed && typeof parsed === 'object') return parsed;
        } catch {
            // ignore unreadable defaults
        }
    }
    return {};
}

const BUNDLED_DEFAULTS = loadBundledCloudDefaults();

function getStateFilePath() {
    const baseDir = getClientStateDir();
    fs.mkdirSync(baseDir, { recursive: true, mode: 0o700 });
    return path.join(baseDir, 'cloud-client-state.json');
}

function normalizeClientCloudConfig(raw = {}, { previousServerUrl = '', previousPin = '' } = {}) {
    const base = normalizeCloudConfig(raw || {});
    const healedPin = resolveCloudTlsPinForServer(base.serverUrl, base.tlsFingerprintSha256, {
        previousServerUrl,
        previousPin,
        bundledDefaults: BUNDLED_DEFAULTS
    });
    let healedToken = base.knockToken;
    if (healedToken && base.serverUrl) {
        try {
            const targetHost = new URL(base.serverUrl).hostname.toLowerCase();
            const parsedTok = decodeKnockToken(healedToken);
            const tokHost = String(parsedTok?.host || '').toLowerCase();
            if (
                (tokHost === '156.238.245.223' && targetHost === '156.240.236.16')
                || (tokHost === '156.240.236.16' && targetHost === '156.238.245.223')
            ) {
                healedToken = '';
            }
        } catch {
            // ignore URL parse failure
        }
    }
    return {
        ...base,
        knockToken: healedToken,
        tlsFingerprintSha256: healedPin
    };
}

function loadClientState() {
    const file = getStateFilePath();
    let stored = {};
    try {
        if (fs.existsSync(file)) {
            stored = JSON.parse(fs.readFileSync(file, 'utf8')) || {};
        }
    } catch {
        stored = {};
    }
    let storedCloud = (stored.cloudConfig && typeof stored.cloudConfig === 'object') ? stored.cloudConfig : {};
    let migratedDirty = false;
    if (
        !stored.vpn1ToTp5DefaultMigrated
        && (BUNDLED_DEFAULTS.serverUrl || 'https://156.240.236.16:8443') === 'https://156.240.236.16:8443'
    ) {
        const curUrl = String(storedCloud.serverUrl || '').trim().toLowerCase();
        const curHost = String(decodeKnockToken(storedCloud.knockToken || '')?.host || '').toLowerCase();
        if (curUrl.includes('156.238.245.223') || curHost === '156.238.245.223') {
            storedCloud = {
                serverUrl: BUNDLED_DEFAULTS.serverUrl || 'https://156.240.236.16:8443',
                knockToken: BUNDLED_DEFAULTS.knockToken || '',
                tlsFingerprintSha256: BUNDLED_DEFAULTS.tlsFingerprintSha256 || '',
                lastUsername: String(storedCloud.lastUsername || '').trim(),
                lastKnockedAt: null
            };
        }
        migratedDirty = true;
    }
    const mergedCloud = normalizeClientCloudConfig(
        {
            ...BUNDLED_DEFAULTS,
            ...storedCloud,
            knockToken: storedCloud.knockToken ? storedCloud.knockToken : (BUNDLED_DEFAULTS.knockToken || '')
        },
        {
            previousServerUrl: BUNDLED_DEFAULTS.serverUrl || '',
            previousPin: BUNDLED_DEFAULTS.tlsFingerprintSha256 || ''
        }
    );
    const loadedState = {
        uiPrefs: (stored.uiPrefs && typeof stored.uiPrefs === 'object' && !Array.isArray(stored.uiPrefs))
            ? stored.uiPrefs
            : {},
        cloudConfig: mergedCloud,
        vpn1ToTp5DefaultMigrated: true
    };
    if (migratedDirty) {
        try { saveClientState(loadedState); } catch {}
    }
    return loadedState;
}

function saveClientState(state) {
    const file = getStateFilePath();
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, file);
}

const ALLOWED_UI_PREF_KEYS = new Set(['language', 'theme']);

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
    '.ttf': 'font/ttf'
};

let boundServerPort = PORT;
function getBoundServerPort() {
    const addr = server.address();
    if (addr && typeof addr === 'object' && Number.isInteger(addr.port) && addr.port > 0) {
        boundServerPort = addr.port;
    }
    return boundServerPort;
}

function isLoopbackHostname(hostname) {
    return ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(String(hostname || '').toLowerCase());
}

function isAllowedLoopbackRequest(req) {
    const activePort = getBoundServerPort();
    const secFetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
    if (secFetchSite === 'cross-site') return false;
    const hostHeader = req.headers.host;
    if (hostHeader) {
        try {
            const parsedHost = new URL(`http://${hostHeader}`);
            if (!isLoopbackHostname(parsedHost.hostname)) return false;
            if (parsedHost.port && Number(parsedHost.port) !== Number(activePort)) return false;
        } catch {
            return false;
        }
    }
    const origin = req.headers.origin;
    if (!origin) return true;
    if (origin === 'null') return false;
    try {
        const u = new URL(origin);
        if (
            (u.protocol === 'tauri:' && u.hostname === 'localhost') ||
            ((u.protocol === 'http:' || u.protocol === 'https:') && u.hostname === 'tauri.localhost')
        ) {
            return true;
        }
        if (!isLoopbackHostname(u.hostname)) return false;
        const originPort = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80);
        return originPort === Number(activePort);
    } catch {
        return false;
    }
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        req.on('data', (chunk) => {
            size += chunk.length;
            if (size > maxBytes) {
                reject(Object.assign(new Error('Request body too large'), { status: 413 }));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            try {
                const text = Buffer.concat(chunks).toString('utf8');
                resolve(text ? JSON.parse(text) : {});
            } catch {
                reject(Object.assign(new Error('Invalid JSON payload'), { status: 400 }));
            }
        });
        req.on('error', reject);
    });
}

function sendJson(res, status, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Cross-Origin-Resource-Policy': 'same-origin'
    });
    res.end(body);
}

const STATIC_ASSET_EXTENSIONS = new Set([
    '.js', '.mjs', '.cjs', '.css', '.map', '.wasm',
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.avif',
    '.woff', '.woff2', '.ttf', '.otf', '.eot', '.json'
]);
const staticAsset404SeenAt = new Map();

function isStaticAssetPathname(pathname) {
    const clean = String(pathname || '');
    if (clean.startsWith('/assets/')) return true;
    const ext = path.extname(clean).toLowerCase();
    return Boolean(ext && STATIC_ASSET_EXTENSIONS.has(ext));
}

function serveStatic(req, res) {
    const reqUrl = new URL(req.url || '/', `http://${HOST}:${getBoundServerPort()}`);
    let pathname = decodeURIComponent(reqUrl.pathname);
    if (pathname === '/') pathname = '/index.html';

    const resolved = path.resolve(DIST_DIR, '.' + pathname);
    if (!resolved.startsWith(DIST_DIR + path.sep) && resolved !== DIST_DIR) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
    }

    let filePath = resolved;
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        if (isStaticAssetPathname(pathname)) {
            const now = Date.now();
            const lastAt = staticAsset404SeenAt.get(pathname) || 0;
            if (now - lastAt >= 60_000) {
                staticAsset404SeenAt.set(pathname, now);
                if (staticAsset404SeenAt.size > 64) {
                    staticAsset404SeenAt.delete(staticAsset404SeenAt.keys().next().value);
                }
                clientTelemetry.capture({
                    level: 'warn',
                    category: 'static-asset-404',
                    message: `Missing static asset requested: ${pathname}`,
                    context: {
                        pathname,
                        method: req.method || 'GET',
                        referer: req.headers?.referer || null
                    }
                });
            }
            res.writeHead(404, {
                'Content-Type': 'text/plain; charset=utf-8',
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
                'Cross-Origin-Resource-Policy': 'same-origin'
            });
            res.end('Not Found');
            return;
        }
        filePath = path.join(DIST_DIR, 'index.html');
    }
    if (!fs.existsSync(filePath)) {
        res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('UI build missing.');
        return;
    }
    const ext = path.extname(filePath).toLowerCase();
    const isHashedAsset = pathname.startsWith('/assets/') && filePath !== path.join(DIST_DIR, 'index.html');
    res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': isHashedAsset ? 'public, max-age=31536000, immutable' : 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'Cross-Origin-Resource-Policy': 'same-origin'
    });
    if (req.method === 'HEAD') {
        res.end();
        return;
    }
    pipeline(fs.createReadStream(filePath), res, () => {});
}

async function handleClientRpc(method, params = {}) {
    const state = loadClientState();

    switch (method) {
        case 'shell_state':
            return {
                server_url: state.cloudConfig.serverUrl || null,
                machine_name: os.hostname(),
                signed_in: false,
                native: true,
                mode: 'local',
                edition: 'client',
                local_runner_ready: false,
                agent_ready: true,
                core_ready: true,
                core_problem: null,
                core_outdated: null,
                core_stale: null,
                log_file: null,
                core_download: null,
                remember_org_key: false,
                version: `${APP_VERSION} (Camoufox Cloud Client)`,
                org_key_ready: false,
                last_email: null,
                last_server: state.cloudConfig.serverUrl || null,
                awaiting_key: false
            };

        case 'check_update': {
            const targetCfg = normalizeClientCloudConfig(
                {
                    ...state.cloudConfig,
                    ...(params?.serverUrl ? { serverUrl: params.serverUrl } : {}),
                    ...(params?.tlsFingerprintSha256 !== undefined ? { tlsFingerprintSha256: params.tlsFingerprintSha256 } : {})
                },
                {
                    previousServerUrl: state.cloudConfig.serverUrl,
                    previousPin: state.cloudConfig.tlsFingerprintSha256
                }
            );
            const effectiveCfg = params?.updateServerUrl
                ? { ...targetCfg, updateServerUrl: String(params.updateServerUrl).trim() }
                : targetCfg;
            let authOverride = null;
            const hasInlineCreds = typeof params?.username === 'string' && params.username.trim().length > 0
                && typeof params?.password === 'string' && params.password.length > 0;
            if (hasInlineCreds) {
                try {
                    const authRes = await authenticateCloudUpdateCredentials(effectiveCfg.serverUrl, {
                        username: params.username.trim(),
                        password: params.password,
                        tlsFingerprintSha256: effectiveCfg.tlsFingerprintSha256,
                        updateServerUrl: effectiveCfg.updateServerUrl || ''
                    });
                    setClientScopedUpdateToken(effectiveCfg.serverUrl, authRes.updateToken, authRes.expiresAt);
                    authOverride = { bearerToken: authRes.updateToken };
                } catch (credErr) {
                    if (credErr?.authRejected || credErr?.status === 401 || credErr?.status === 403) {
                        return {
                            current: APP_VERSION,
                            latest: null,
                            url: null,
                            download: null,
                            notes: null,
                            status: 'unauthenticated',
                            code: credErr.code || 'invalid_credentials',
                            httpStatus: credErr.status || 401,
                            message: credErr.message || '账号或密码错误，无法检查或下载更新。',
                            edition: 'client',
                            asset: null
                        };
                    }
                    return {
                        current: APP_VERSION,
                        latest: null,
                        url: null,
                        download: null,
                        notes: null,
                        status: 'unreachable',
                        code: credErr?.code || 'update_unreachable',
                        message: credErr?.message || '无法连接更新服务器',
                        edition: 'client',
                        asset: null
                    };
                }
            }
            if (!authOverride && !getClientCloudSessionCookie(effectiveCfg.serverUrl) && !getClientScopedUpdateToken(effectiveCfg.serverUrl)) {
                return {
                    current: APP_VERSION,
                    latest: null,
                    url: null,
                    download: null,
                    notes: null,
                    status: 'unauthenticated',
                    code: 'update_auth_required',
                    message: '未认证：请先登录云端账号（或输入正确账号密码免敲门）后再检查与下载更新。',
                    edition: 'client',
                    asset: null
                };
            }
            try {
                const res = await clientAppUpdater.checkUpdate({
                    allowAutoKnock: hasInlineCreds ? false : Boolean(params?.allowAutoKnock),
                    authOverride,
                    configOverride: effectiveCfg
                });
                if (res?.status === 'unreachable') {
                    clientTelemetry.capture({
                        level: 'warn',
                        category: 'updater',
                        message: res.message || 'Update server unreachable',
                        context: { action: 'check_update', result: res }
                    });
                }
                return res;
            } catch (err) {
                clientTelemetry.capture({
                    level: 'error',
                    category: 'updater',
                    error: err instanceof Error ? err : null,
                    message: err?.message || String(err),
                    context: { action: 'check_update', edition: 'client', currentVersion: APP_VERSION }
                });
                if (err && typeof err === 'object') {
                    try { err.__telemetryCaptured = true; } catch {}
                }
                throw err;
            }
        }

        case 'install_update': {
            const targetCfg = normalizeClientCloudConfig(
                {
                    ...state.cloudConfig,
                    ...(params?.serverUrl ? { serverUrl: params.serverUrl } : {}),
                    ...(params?.tlsFingerprintSha256 !== undefined ? { tlsFingerprintSha256: params.tlsFingerprintSha256 } : {})
                },
                {
                    previousServerUrl: state.cloudConfig.serverUrl,
                    previousPin: state.cloudConfig.tlsFingerprintSha256
                }
            );
            const effectiveCfg = params?.updateServerUrl
                ? { ...targetCfg, updateServerUrl: String(params.updateServerUrl).trim() }
                : targetCfg;
            let authOverride = null;
            const hasInlineCreds = typeof params?.username === 'string' && params.username.trim().length > 0
                && typeof params?.password === 'string' && params.password.length > 0;
            if (hasInlineCreds) {
                const authRes = await authenticateCloudUpdateCredentials(effectiveCfg.serverUrl, {
                    username: params.username.trim(),
                    password: params.password,
                    tlsFingerprintSha256: effectiveCfg.tlsFingerprintSha256,
                    updateServerUrl: effectiveCfg.updateServerUrl || ''
                });
                setClientScopedUpdateToken(effectiveCfg.serverUrl, authRes.updateToken, authRes.expiresAt);
                authOverride = { bearerToken: authRes.updateToken };
            }
            if (!authOverride && !getClientCloudSessionCookie(effectiveCfg.serverUrl) && !getClientScopedUpdateToken(effectiveCfg.serverUrl)) {
                throw Object.assign(
                    new Error('未认证：请先登录云端账号（或输入正确账号密码免敲门）后再下载安装更新。'),
                    { status: 401, code: 'update_auth_required' }
                );
            }
            try {
                return await clientAppUpdater.installUpdate({
                    allowAutoKnock: hasInlineCreds ? false : Boolean(params?.allowAutoKnock),
                    authOverride,
                    configOverride: effectiveCfg
                });
            } catch (err) {
                if (err?.code === 'update_in_progress') {
                    if (err && typeof err === 'object') {
                        try { err.__telemetryCaptured = true; } catch {}
                    }
                    throw err;
                }
                clientTelemetry.capture({
                    level: 'error',
                    category: 'updater',
                    error: err instanceof Error ? err : null,
                    message: err?.message || String(err),
                    context: {
                        action: 'install_update',
                        edition: 'client',
                        currentVersion: APP_VERSION,
                        progress: clientAppUpdater.getProgress()
                    }
                });
                if (err && typeof err === 'object') {
                    try { err.__telemetryCaptured = true; } catch {}
                }
                throw err;
            }
        }

        case 'update_progress':
            return clientAppUpdater.getProgress();

        case 'telemetry_report': {
            clientTelemetry.capture({
                level: params?.level || 'error',
                category: params?.category || 'frontend',
                message: params?.message || '',
                stack: params?.stack || null,
                context: params?.context || null
            });
            return { ok: true, queued: clientTelemetry.getQueueSize() };
        }

        case 'get_ui_prefs':
            return state.uiPrefs || {};

        case 'set_ui_prefs': {
            const patch = params?.patch;
            if (patch && typeof patch === 'object' && !Array.isArray(patch)) {
                for (const [k, v] of Object.entries(patch)) {
                    if (!ALLOWED_UI_PREF_KEYS.has(k)) continue;
                    if (v === null || v === undefined) delete state.uiPrefs[k];
                    else state.uiPrefs[k] = String(v);
                }
                saveClientState(state);
            }
            return state.uiPrefs;
        }

        case 'cloud_get_config': {
            const cfg = state.cloudConfig;
            const parsed = decodeKnockToken(cfg.knockToken);
            return {
                ...cfg,
                tokenValid: Boolean(parsed),
                knockHost: parsed?.host || null,
                knockPorts: parsed?.ports || null,
                proxyBase: '/cloud-proxy'
            };
        }

        case 'cloud_save_config': {
            const prevServerUrl = state.cloudConfig.serverUrl;
            const prevPin = state.cloudConfig.tlsFingerprintSha256;
            const next = normalizeClientCloudConfig(
                {
                    ...state.cloudConfig,
                    ...(params?.config && typeof params.config === 'object' ? params.config : params)
                },
                {
                    previousServerUrl: prevServerUrl,
                    previousPin: prevPin
                }
            );
            if (prevServerUrl && normalizeClientServerKey(prevServerUrl) !== normalizeClientServerKey(next.serverUrl)) {
                setClientCloudSessionCookie(prevServerUrl, '');
            }
            state.cloudConfig = next;
            saveClientState(state);
            const parsed = decodeKnockToken(next.knockToken);
            return {
                ...next,
                tokenValid: Boolean(parsed),
                knockHost: parsed?.host || null,
                knockPorts: parsed?.ports || null,
                proxyBase: '/cloud-proxy'
            };
        }

        case 'cloud_probe': {
            const cfg = normalizeClientCloudConfig(
                {
                    ...state.cloudConfig,
                    ...(params?.serverUrl ? { serverUrl: params.serverUrl } : {}),
                    ...(params?.tlsFingerprintSha256 !== undefined ? { tlsFingerprintSha256: params.tlsFingerprintSha256 } : {})
                },
                {
                    previousServerUrl: state.cloudConfig.serverUrl,
                    previousPin: state.cloudConfig.tlsFingerprintSha256
                }
            );
            const health = await probeCloudHealth(cfg.serverUrl, {
                tlsFingerprintSha256: cfg.tlsFingerprintSha256
            });
            if (!health.ok) {
                clientTelemetry.capture({
                    level: 'warn',
                    category: 'cloud-probe',
                    message: health.error || `Cloud probe failed (HTTP ${health.status})`,
                    context: { serverUrl: cfg.serverUrl, health }
                });
            }
            return { ...health, serverUrl: cfg.serverUrl };
        }

        case 'cloud_knock': {
            const cfg = normalizeClientCloudConfig(
                {
                    ...state.cloudConfig,
                    ...(params?.serverUrl ? { serverUrl: params.serverUrl } : {}),
                    ...(params?.knockToken !== undefined ? { knockToken: params.knockToken } : {}),
                    ...(params?.tlsFingerprintSha256 !== undefined ? { tlsFingerprintSha256: params.tlsFingerprintSha256 } : {})
                },
                {
                    previousServerUrl: state.cloudConfig.serverUrl,
                    previousPin: state.cloudConfig.tlsFingerprintSha256
                }
            );
            const parsed = decodeKnockToken(cfg.knockToken);
            const host = parsed?.host || String(params?.host || '').trim();
            const ports = parsed?.ports || (Array.isArray(params?.ports) ? params.ports.map(Number) : []);
            const secret = parsed?.secret || String(params?.secret || '').trim();
            if (!host || !secret || ports.length !== 3) {
                throw Object.assign(
                    new Error('请先粘贴管理员发放的敲门 Token（包含服务器地址、3 个端口与密钥）。'),
                    { status: 400, code: 'cloud_knock_config_missing' }
                );
            }
            let knockResult;
            try {
                knockResult = await sendCloudKnockSequence({
                    host,
                    ports,
                    secret,
                    delayMs: Number(params?.delayMs) || 120
                });
            } catch (err) {
                clientTelemetry.capture({
                    level: 'error',
                    category: 'cloud-knock',
                    error: err instanceof Error ? err : null,
                    message: err?.message || String(err),
                    context: { host, ports, serverUrl: cfg.serverUrl }
                });
                if (err && typeof err === 'object') {
                    try { err.__telemetryCaptured = true; } catch {}
                }
                throw err;
            }
            if (knockResult.protocol === 'udp' && knockResult.tcpFallbackError) {
                clientTelemetry.capture({
                    level: 'warn',
                    category: 'cloud-knock',
                    message: `TCP knock fell back to UDP (${knockResult.tcpFallbackError})`,
                    context: {
                        host,
                        ports,
                        serverUrl: cfg.serverUrl,
                        protocol: knockResult.protocol,
                        tcpFallbackError: knockResult.tcpFallbackError,
                        elapsedMs: knockResult.elapsedMs
                    }
                });
            }
            cfg.lastKnockedAt = new Date().toISOString();
            if (!cfg.serverUrl && parsed?.url) cfg.serverUrl = parsed.url;
            state.cloudConfig = cfg;
            saveClientState(state);
            await new Promise((r) => setTimeout(r, 200));
            let probe = await probeCloudHealth(cfg.serverUrl, {
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                timeoutMs: 15_000
            });
            if (!probe.ok && probe.code === 'ETIMEDOUT') {
                await new Promise((r) => setTimeout(r, 500));
                probe = await probeCloudHealth(cfg.serverUrl, {
                    tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                    timeoutMs: 15_000
                });
            }
            if (!probe.ok) {
                clientTelemetry.capture({
                    level: 'error',
                    category: 'cloud-knock',
                    message: probe.error || `Post-knock cloud health probe failed (HTTP ${probe.status})`,
                    context: {
                        host,
                        ports,
                        serverUrl: cfg.serverUrl,
                        protocol: knockResult.protocol || 'unknown',
                        tcpFallbackError: knockResult.tcpFallbackError || null,
                        elapsedMs: knockResult.elapsedMs,
                        probe
                    }
                });
            }
            return {
                ok: probe.ok,
                knocked: true,
                protocol: knockResult.protocol || 'tcp',
                elapsedMs: knockResult.elapsedMs,
                lastKnockedAt: cfg.lastKnockedAt,
                serverUrl: cfg.serverUrl,
                proxyBase: '/cloud-proxy',
                probe
            };
        }

        case 'cloud_local_status':
            return {
                supported: false,
                localRunnerReady: false,
                edition: 'client',
                reason: 'cloud_only_runtime',
                autoSyncOnClose: false,
                activeSessions: [],
                inFlight: [],
                pendingQueue: [],
                recentSyncs: []
            };

        default:
            throw Object.assign(
                new Error(`Operation "${method}" is disabled in Camoufox Cloud Client (cloud-only) edition.`),
                { status: 403, code: 'cloud_only_edition' }
            );
    }
}

export const server = http.createServer(async (req, res) => {
    if (!isAllowedLoopbackRequest(req)) {
        sendJson(res, 403, { status: 403, message: 'Non-loopback Host or cross-origin request forbidden.' });
        return;
    }
    const activePort = getBoundServerPort();
    const reqUrl = new URL(req.url || '/', `http://${HOST}:${activePort}`);

    if (reqUrl.pathname === '/api/health' && req.method === 'GET') {
        sendJson(res, 200, {
            ok: true,
            service: 'camoufox-studio-ui',
            edition: 'client',
            version: APP_VERSION,
            port: activePort,
            pid: process.pid,
            bootedAt: BOOTED_AT,
            nonce: process.env.CAMOUFOX_UI_HEALTH_NONCE || null
        });
        return;
    }

    if (reqUrl.pathname === '/cloud-proxy' || reqUrl.pathname.startsWith('/cloud-proxy/')) {
        const state = loadClientState();
        proxyCloudHttpRequest(req, res, {
            serverUrl: state.cloudConfig.serverUrl,
            tlsFingerprintSha256: state.cloudConfig.tlsFingerprintSha256,
            proxyPrefix: '/cloud-proxy',
            onCloudSessionCookie: (cookiePair) => {
                setClientCloudSessionCookie(state.cloudConfig.serverUrl, cookiePair);
            }
        });
        return;
    }

    if (reqUrl.pathname === '/rpc' && req.method === 'POST') {
        const ct = String(req.headers['content-type'] || '').toLowerCase();
        if (!ct.includes('application/json')) {
            sendJson(res, 415, { ok: false, status: 415, message: 'Content-Type must be application/json.' });
            return;
        }
        let rpcMethod = null;
        let rpcParams = null;
        try {
            const { method, params } = await readJsonBody(req);
            rpcMethod = method;
            rpcParams = params || {};
            if (!method || typeof method !== 'string') {
                throw Object.assign(new Error('Missing RPC method name.'), { status: 400 });
            }
            const result = await handleClientRpc(method, rpcParams);
            sendJson(res, 200, { ok: true, result });
        } catch (err) {
            const status = typeof err?.status === 'number' ? err.status : 500;
            if (!err?.__telemetryCaptured && rpcMethod !== 'telemetry_report' && err?.code !== 'update_in_progress') {
                const isSensitive = /^(?:accounts_|cloud_vault_|vault_|antigravity\.)/.test(String(rpcMethod || ''));
                clientTelemetry.capture({
                    level: status >= 500 ? 'error' : 'warn',
                    category: 'rpc-error',
                    message: sanitizeTelemetryText(err?.message || 'Internal cloud client error'),
                    error: isSensitive ? null : (err instanceof Error ? err : null),
                    context: {
                        method: rpcMethod,
                        params: scrubClientRpcTelemetryValue(rpcParams, 0),
                        status,
                        code: err?.code || null
                    }
                });
            }
            sendJson(res, status, {
                ok: false,
                status,
                code: err?.code || null,
                message: err?.message || 'Internal cloud client error'
            });
        }
        return;
    }

    if (req.method === 'GET' || req.method === 'HEAD') {
        serveStatic(req, res);
        return;
    }

    res.writeHead(405);
    res.end('Method Not Allowed');
});

server.on('upgrade', (req, socket, head) => {
    try {
        if (!isAllowedLoopbackRequest(req)) {
            socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
            socket.destroy();
            return;
        }
        const activePort = getBoundServerPort();
        const reqUrl = new URL(req.url || '/', `http://${HOST}:${activePort}`);
        if (reqUrl.pathname.startsWith('/cloud-proxy/')) {
            const state = loadClientState();
            proxyCloudWebSocketUpgrade(req, socket, head, {
                serverUrl: state.cloudConfig.serverUrl,
                tlsFingerprintSha256: state.cloudConfig.tlsFingerprintSha256,
                proxyPrefix: '/cloud-proxy'
            });
            return;
        }
        socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
        socket.destroy();
    } catch {
        try { socket.destroy(); } catch {}
    }
});

const parentDesktopPid = Number.parseInt(String(process.env.CAMOUFOX_UI_PARENT_PID || ''), 10);
if (Number.isInteger(parentDesktopPid) && parentDesktopPid > 1) {
    const parentWatchdog = setInterval(() => {
        try {
            process.kill(parentDesktopPid, 0);
        } catch (err) {
            if (err && err.code === 'ESRCH') {
                clearInterval(parentWatchdog);
                Promise.race([
                    Promise.allSettled([clientTelemetry.flush(), clientTelemetry.flushLogs()]),
                    new Promise((r) => setTimeout(r, 800))
                ]).finally(() => {
                    try { clientTelemetry.dispose(); } catch {}
                    process.exit(0);
                });
            }
        }
    }, 3000);
    parentWatchdog.unref();
}

for (const sig of ['SIGINT', 'SIGTERM']) {
    process.once(sig, () => {
        Promise.race([
            Promise.allSettled([clientTelemetry.flush(), clientTelemetry.flushLogs()]),
            new Promise((r) => setTimeout(r, 800))
        ]).finally(() => {
            try { clientTelemetry.dispose(); } catch {}
            process.exit(0);
        });
    });
}

if (isDirectEntry || process.env.CAMOUFOX_STUDIO_FORCE_LISTEN === '1') {
    clientTelemetry.installGlobalHooks();
    server.listen(PORT, HOST, () => {
        const addr = server.address();
        if (addr && typeof addr === 'object' && Number.isInteger(addr.port) && addr.port > 0) {
            boundServerPort = addr.port;
        }
        clientTelemetry.capture({
            level: 'info',
            category: 'app-boot',
            message: `Camoufox Cloud Client v${APP_VERSION} booted`,
            context: {
                port: boundServerPort,
                pid: process.pid
            }
        });
        console.log(`[Camoufox Cloud Client] Listening on http://${HOST}:${boundServerPort} (edition=client, v${APP_VERSION})`);
    });
}
