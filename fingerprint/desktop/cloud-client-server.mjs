// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Cloud (Sub-Account Edition) — Minimal Loopback Bridge Server
// Strictly cloud-only: ZERO local browser profiles, ZERO local Camoufox binary,
// ZERO local proxies/extensions/API keys. Only provides:
//   1. Built-in 5-second cryptographic UDP port-knocking (cloud_knock)
//   2. TLS SHA-256 fingerprint-pinned reverse proxy (/cloud-proxy/* HTTP + WebSocket)
//   3. Minimal UI preferences & cloud connection settings persisted in 0600 JSON.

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
    sendCloudKnockSequence
} from './cloud-bridge.mjs';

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
    const baseDir = process.env.CAMOUFOX_CLOUD_CLIENT_STATE_DIR
        || path.join(os.homedir(), '.local', 'state', 'camoufox-cloud-client');
    fs.mkdirSync(baseDir, { recursive: true, mode: 0o700 });
    return path.join(baseDir, 'cloud-client-state.json');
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
    const mergedCloud = normalizeCloudConfig({
        ...BUNDLED_DEFAULTS,
        ...(stored.cloudConfig || {}),
        // If user hasn't saved a knock token yet, inherit bundled one
        knockToken: stored.cloudConfig?.knockToken || BUNDLED_DEFAULTS.knockToken || ''
    });
    return {
        uiPrefs: (stored.uiPrefs && typeof stored.uiPrefs === 'object' && !Array.isArray(stored.uiPrefs))
            ? stored.uiPrefs
            : {},
        cloudConfig: mergedCloud
    };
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

        case 'check_update':
            return {
                current: APP_VERSION,
                latest: null,
                url: null,
                download: null,
                notes: null,
                status: 'current',
                message: 'Camoufox Cloud Client is up to date.'
            };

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
            const next = normalizeCloudConfig({
                ...state.cloudConfig,
                ...(params?.config && typeof params.config === 'object' ? params.config : params)
            });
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
            const cfg = normalizeCloudConfig({
                ...state.cloudConfig,
                ...(params?.serverUrl ? { serverUrl: params.serverUrl } : {}),
                ...(params?.tlsFingerprintSha256 !== undefined ? { tlsFingerprintSha256: params.tlsFingerprintSha256 } : {})
            });
            const health = await probeCloudHealth(cfg.serverUrl, {
                tlsFingerprintSha256: cfg.tlsFingerprintSha256
            });
            return { ...health, serverUrl: cfg.serverUrl };
        }

        case 'cloud_knock': {
            const cfg = normalizeCloudConfig({
                ...state.cloudConfig,
                ...(params?.serverUrl ? { serverUrl: params.serverUrl } : {}),
                ...(params?.knockToken !== undefined ? { knockToken: params.knockToken } : {}),
                ...(params?.tlsFingerprintSha256 !== undefined ? { tlsFingerprintSha256: params.tlsFingerprintSha256 } : {})
            });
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
            const knockResult = await sendCloudKnockSequence({
                host,
                ports,
                secret,
                delayMs: Number(params?.delayMs) || 120
            });
            cfg.lastKnockedAt = new Date().toISOString();
            if (!cfg.serverUrl && parsed?.url) cfg.serverUrl = parsed.url;
            state.cloudConfig = cfg;
            saveClientState(state);
            await new Promise((r) => setTimeout(r, 180));
            const probe = await probeCloudHealth(cfg.serverUrl, {
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                timeoutMs: 5000
            });
            return {
                ok: probe.ok,
                knocked: true,
                elapsedMs: knockResult.elapsedMs,
                lastKnockedAt: cfg.lastKnockedAt,
                serverUrl: cfg.serverUrl,
                proxyBase: '/cloud-proxy',
                probe
            };
        }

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
            proxyPrefix: '/cloud-proxy'
        });
        return;
    }

    if (reqUrl.pathname === '/rpc' && req.method === 'POST') {
        const ct = String(req.headers['content-type'] || '').toLowerCase();
        if (!ct.includes('application/json')) {
            sendJson(res, 415, { ok: false, status: 415, message: 'Content-Type must be application/json.' });
            return;
        }
        try {
            const { method, params } = await readJsonBody(req);
            if (!method || typeof method !== 'string') {
                throw Object.assign(new Error('Missing RPC method name.'), { status: 400 });
            }
            const result = await handleClientRpc(method, params || {});
            sendJson(res, 200, { ok: true, result });
        } catch (err) {
            const status = typeof err?.status === 'number' ? err.status : 500;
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
                process.exit(0);
            }
        }
    }, 3000);
    parentWatchdog.unref();
}

const isDirectEntry =
    Boolean(process.argv[1]) &&
    (path.resolve(process.argv[1]) === __filename ||
        process.argv[1].endsWith('desktop/server.mjs') ||
        process.argv[1].endsWith('desktop/cloud-client-server.mjs'));

if (isDirectEntry || process.env.CAMOUFOX_STUDIO_FORCE_LISTEN === '1') {
    server.listen(PORT, HOST, () => {
        const addr = server.address();
        if (addr && typeof addr === 'object' && Number.isInteger(addr.port) && addr.port > 0) {
            boundServerPort = addr.port;
        }
        console.log(`[Camoufox Cloud Client] Listening on http://${HOST}:${boundServerPort} (edition=client, v${APP_VERSION})`);
    });
}
