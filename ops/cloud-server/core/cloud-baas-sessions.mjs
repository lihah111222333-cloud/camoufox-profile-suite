// SPDX-License-Identifier: AGPL-3.0-or-later
// L1 Public Cloud BaaS Session Control Plane, Embeddable Viewer Policy & Knock-Free Server Core.
//
// Implements:
//   - Tenant S2S Bearer token auth (cfx_s2s_..., SHA-256 + timingSafeEqual)
//   - Single-use 60s launchTicket lifecycle (atomic consume, replay rejection, instant rotation invalidation)
//   - Single-session memory-only scopedToken (bound to sessionId + client IP/UA digest)
//   - Cloud Session REST API:
//       POST   /api/cloud/v1/sessions
//       POST   /api/cloud/v1/sessions/:id/ticket
//       GET    /api/cloud/v1/sessions/:id
//       DELETE /api/cloud/v1/sessions/:id
//       POST   /api/cloud/v1/sessions/redeem
//   - WebSocket RFB bridge:
//       WSS    /ws/cloud-vnc/:sessionId  (Sec-WebSocket-Protocol: cfx-vnc-v1, bearer.<scopedToken>)
//   - Dynamic viewer.html CSP frame-ancestors without conflicting X-Frame-Options
//   - Graceful browser stop (AGENTS.md §5: never SIGKILL active browser) + SSRF-safe HMAC Webhook
//   - Standalone public_baas HTTP/WSS server core for promo-gateway.mjs & cloud-baas-gateway.mjs
//
// Zero dependency on farm/, biz/, extensions/, or products/.

import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { pipeline } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
    createCamoufoxEphemeralLauncher,
    createLocalStreamNodeAdapter
} from './cloud-browser-runtime.mjs';
import {
    assertSafeId,
    createCloudBaasStore,
    resolveProfileKey,
    sanitizeMetadata
} from './cloud-baas-store.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLOUD_SERVER_DIR = path.resolve(__dirname, '..');

export const CLOUD_VNC_SUBPROTOCOL = 'cfx-vnc-v1';
export const S2S_TOKEN_PREFIX = 'cfx_s2s_';
export const LAUNCH_TICKET_PREFIX = 'cfx_tkt_';
export const SCOPED_TOKEN_PREFIX = 'cfx_sc_';
export const DEFAULT_TICKET_TTL_SEC = 60;
export const DEFAULT_MAX_DURATION_SEC = 1800;
export const MAX_ALLOWED_DURATION_SEC = 14400;
export const VALID_SESSION_MODES = Object.freeze(['ephemeral', 'persistent']);

const VALID_SESSION_MODE_SET = new Set(VALID_SESSION_MODES);
const DEFAULT_CALLBACK_AUTO_CLOSE_DELAY_MS = 1500;
const DEFAULT_PLUGIN_DIR_NAME = 'extensions';
const WS_HIGH_WATERMARK = 512 * 1024;
const WS_LOW_WATERMARK = 128 * 1024;
const WS_HEARTBEAT_INTERVAL_MS = 30_000;

const MIME_TYPES = Object.freeze({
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
    '.webp': 'image/webp',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.mp3': 'audio/mpeg',
    '.ogg': 'audio/ogg'
});

let cachedWebSocketServerCtor;
let wsLoadAttempted = false;

async function resolveWebSocketServerCtor() {
    if (wsLoadAttempted) return cachedWebSocketServerCtor || null;
    wsLoadAttempted = true;
    try {
        const mod = await import('ws');
        if (typeof mod?.WebSocketServer === 'function') {
            cachedWebSocketServerCtor = mod.WebSocketServer;
            return cachedWebSocketServerCtor;
        }
    } catch {
        // Fallback: probe NODE_PATH if running in an isolated unpacked directory
    }
    const nodePathRaw = String(process.env.NODE_PATH || '').trim();
    if (nodePathRaw) {
        const searchDirs = nodePathRaw.split(path.delimiter).map((s) => s.trim()).filter(Boolean);
        for (const dir of searchDirs) {
            for (const entry of ['ws/wrapper.mjs', 'ws/index.js']) {
                const candidate = path.join(dir, entry);
                if (!fs.existsSync(candidate)) continue;
                try {
                    const mod = await import(pathToFileURL(candidate).href);
                    const ctor = mod?.WebSocketServer || mod?.default?.WebSocketServer;
                    if (typeof ctor === 'function') {
                        cachedWebSocketServerCtor = ctor;
                        return cachedWebSocketServerCtor;
                    }
                } catch {
                    // try next candidate
                }
            }
        }
    }
    cachedWebSocketServerCtor = null;
    return null;
}

function sha256Buf(text) {
    return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest();
}

function sha256Hex(text) {
    return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

function timingSafeHexEqual(aHex, bHex) {
    if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
    if (aHex.length !== bHex.length || aHex.length === 0) return false;
    try {
        const a = Buffer.from(aHex, 'utf8');
        const b = Buffer.from(bHex, 'utf8');
        return a.length === b.length && crypto.timingSafeEqual(a, b);
    } catch {
        return false;
    }
}

export function normalizeOrigin(rawOrigin) {
    if (typeof rawOrigin !== 'string') return null;
    const trimmed = rawOrigin.trim();
    if (!trimmed || trimmed.length > 512 || /[\r\n\0;,'"<>\\\s]/.test(trimmed)) return null;
    try {
        const u = new URL(trimmed);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
        return u.origin.toLowerCase();
    } catch {
        return null;
    }
}

export function parseFrameAncestorsAllowlist(raw) {
    const items = Array.isArray(raw)
        ? raw
        : (typeof raw === 'string' ? raw.split(/[\s,]+/) : []);
    const out = [];
    const seen = new Set();
    for (const item of items) {
        const token = String(item || '').trim();
        if (!token || token === "'self'" || token === 'self' || token === '*' || token === "'none'") continue;
        const normalized = normalizeOrigin(token);
        if (!normalized || seen.has(normalized)) continue;
        seen.add(normalized);
        out.push(normalized);
    }
    return out;
}

export function buildViewerCspHeader(frameAncestorsAllowlist = [], { isPublicBaas = false } = {}) {
    const ancestors = parseFrameAncestorsAllowlist(frameAncestorsAllowlist);
    const frameAncestorsDirective = ancestors.length > 0
        ? `frame-ancestors 'self' ${ancestors.join(' ')}`
        : "frame-ancestors 'self'";
    const csp = [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline'",
        "style-src 'self' 'unsafe-inline'",
        "connect-src 'self' ws: wss:",
        "img-src 'self' data: blob:",
        frameAncestorsDirective
    ].join('; ');
    return {
        csp,
        frameAncestors: ancestors,
        omitXFrameOptions: Boolean(isPublicBaas || ancestors.length > 0)
    };
}

export function buildNonViewerHtmlCspHeader() {
    return "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data: blob:; frame-ancestors 'none'";
}

function isPrivateOrBlockedIpv4(ipStr) {
    const parts = String(ipStr || '').split('.').map((p) => Number(p));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
    return false;
}

function isPrivateOrBlockedIpv6(rawIp) {
    const clean = String(rawIp || '').trim().toLowerCase().split('%')[0];
    if (!net.isIPv6(clean)) return true;
    const halves = clean.split('::');
    if (halves.length > 2) return true;
    const parseGroups = (part) => {
        if (!part) return [];
        const segs = part.split(':');
        const out = [];
        for (let i = 0; i < segs.length; i += 1) {
            const s = segs[i];
            if (s.includes('.') && i === segs.length - 1) {
                const v4 = s.split('.').map((p) => Number(p));
                if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
                const v4Int = (((v4[0] << 24) | (v4[1] << 16) | (v4[2] << 8) | v4[3]) >>> 0);
                out.push((v4Int >>> 16) & 0xffff, v4Int & 0xffff);
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(s)) return null;
                out.push(parseInt(s, 16));
            }
        }
        return out;
    };
    const left = parseGroups(halves[0]);
    const right = halves.length === 2 ? parseGroups(halves[1]) : [];
    if (!left || !right) return true;
    let groups;
    if (halves.length === 2) {
        const missing = 8 - (left.length + right.length);
        if (missing < 0) return true;
        groups = [...left, ...new Array(missing).fill(0), ...right];
    } else {
        if (left.length !== 8) return true;
        groups = left;
    }
    let val = 0n;
    for (const g of groups) {
        val = (val << 16n) | BigInt(g);
    }
    if (val === 0n || val === 1n) return true;
    const upper96 = val >> 32n;
    // IPv4-mapped (::ffff:0.0.0.0/96), IPv4-compatible (::/96), NAT64 (64:ff9b::/96), SIIT (::ffff:0:0/96)
    if (
        upper96 === 0xffffn
        || upper96 === 0n
        || upper96 === 0x0064ff9b0000000000000000n
        || upper96 === 0xffff0000n
    ) {
        if (upper96 === 0xffff0000n) return true; // SIIT reserved range (::ffff:0:0/96)
        const low32 = Number(val & 0xffffffffn);
        const mappedV4 = `${(low32 >>> 24) & 0xff}.${(low32 >>> 16) & 0xff}.${(low32 >>> 8) & 0xff}.${low32 & 0xff}`;
        return isPrivateOrBlockedIpv4(mappedV4);
    }
    if ((val >> 112n) === 0x2002n) return true; // 6to4 (2002::/16)
    if ((val >> 96n) === 0x20010000n) return true; // Teredo (2001:0000::/32)
    if ((val >> 121n) === 0x7en) return true; // Unique local fc00::/7
    if ((val >> 118n) === 0x3fan) return true; // Link-local fe80::/10
    if ((val >> 118n) === 0x3fbn) return true; // Deprecated site-local fec0::/10
    if ((val >> 120n) === 0xffn) return true; // Multicast ff00::/8
    return false;
}

export function isPrivateOrBlockedIp(rawIp) {
    const clean = String(rawIp || '').trim().replace(/^\[|\]$/g, '');
    if (net.isIPv4(clean)) return isPrivateOrBlockedIpv4(clean);
    if (net.isIPv6(clean)) return isPrivateOrBlockedIpv6(clean);
    return true;
}

export function validateWebhookUrl(rawUrl, { allowPrivateHosts = false } = {}) {
    if (rawUrl === undefined || rawUrl === null || String(rawUrl).trim() === '') return null;
    const trimmed = String(rawUrl).trim();
    if (/[\r\n\0]/.test(trimmed) || trimmed.length > 2048) {
        throw Object.assign(new Error('Invalid webhookUrl format'), {
            status: 400,
            code: 'webhook_url_invalid'
        });
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw Object.assign(new Error('webhookUrl must be a valid http(s) URL'), {
            status: 400,
            code: 'webhook_url_invalid'
        });
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw Object.assign(new Error(`Disallowed webhookUrl protocol: ${parsed.protocol}`), {
            status: 403,
            code: 'webhook_ssrf_blocked'
        });
    }
    if (!allowPrivateHosts) {
        let host = String(parsed.hostname || '').trim().toLowerCase().replace(/\.+$/, '');
        if (host.startsWith('[') && host.endsWith(']')) {
            host = host.slice(1, -1);
        }
        if (!host) {
            throw Object.assign(new Error('webhookUrl missing hostname'), {
                status: 400,
                code: 'webhook_url_invalid'
            });
        }
        if (net.isIPv4(host)) {
            if (isPrivateOrBlockedIpv4(host)) {
                throw Object.assign(new Error('webhookUrl points to a private or loopback IPv4 address (SSRF blocked)'), {
                    status: 403,
                    code: 'webhook_ssrf_blocked'
                });
            }
        } else if (net.isIPv6(host)) {
            if (isPrivateOrBlockedIpv6(host)) {
                throw Object.assign(new Error('webhookUrl points to a private or loopback IPv6 address (SSRF blocked)'), {
                    status: 403,
                    code: 'webhook_ssrf_blocked'
                });
            }
        } else if (
            host === 'localhost'
            || host.endsWith('.localhost')
            || host === 'localhost.localdomain'
            || host.endsWith('.localhost.localdomain')
            || host === 'ip6-localhost'
            || host === 'ip6-loopback'
            || host === 'metadata'
            || host === 'metadata.google.internal'
            || host.endsWith('.local')
            || host.endsWith('.internal')
        ) {
            throw Object.assign(new Error('webhookUrl points to a local or internal hostname (SSRF blocked)'), {
                status: 403,
                code: 'webhook_ssrf_blocked'
            });
        }
    }
    return trimmed;
}

export function validateStartUrl(rawUrl) {
    if (rawUrl === undefined || rawUrl === null || String(rawUrl).trim() === '') return null;
    const trimmed = String(rawUrl).trim();
    if (/[\r\n\0]/.test(trimmed) || trimmed.length > 4096) {
        throw Object.assign(new Error('Invalid startUrl format'), {
            status: 400,
            code: 'invalid_start_url'
        });
    }
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw Object.assign(new Error('startUrl must be a valid http(s) URL'), {
            status: 400,
            code: 'invalid_start_url'
        });
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw Object.assign(new Error(`Disallowed startUrl protocol "${parsed.protocol}" (only http/https allowed)`), {
            status: 400,
            code: 'invalid_start_url'
        });
    }
    return {
        raw: parsed.href,
        redacted: `${parsed.origin}${parsed.pathname}`
    };
}

export function normalizeCaptureCallbackConfig(rawConfig) {
    if (rawConfig === undefined || rawConfig === null) return null;
    if (typeof rawConfig !== 'object' || Array.isArray(rawConfig)) {
        throw Object.assign(new Error('captureCallback must be an object'), {
            status: 400,
            code: 'invalid_capture_callback'
        });
    }
    const rawPattern = rawConfig.urlPattern ?? rawConfig.callbackPattern ?? '';
    const urlPattern = typeof rawPattern === 'string' && rawPattern.trim()
        ? rawPattern.trim().slice(0, 512)
        : null;

    const redirectHosts = [];
    if (rawConfig.redirectHosts !== undefined && rawConfig.redirectHosts !== null) {
        if (!Array.isArray(rawConfig.redirectHosts)) {
            throw Object.assign(new Error('captureCallback.redirectHosts must be an array'), {
                status: 400,
                code: 'invalid_capture_callback'
            });
        }
        for (const h of rawConfig.redirectHosts) {
            const clean = String(h || '').trim().toLowerCase();
            if (!clean || /[\s\r\n\0/\\]/.test(clean) || clean.length > 255) {
                throw Object.assign(new Error(`Invalid redirectHost: "${h}"`), {
                    status: 400,
                    code: 'invalid_capture_callback'
                });
            }
            if (!redirectHosts.includes(clean)) redirectHosts.push(clean);
        }
    }

    const loopbackPorts = [];
    if (rawConfig.loopbackPorts !== undefined && rawConfig.loopbackPorts !== null) {
        if (!Array.isArray(rawConfig.loopbackPorts)) {
            throw Object.assign(new Error('captureCallback.loopbackPorts must be an array'), {
                status: 400,
                code: 'invalid_capture_callback'
            });
        }
        for (const p of rawConfig.loopbackPorts) {
            const num = Number(p);
            if (!Number.isInteger(num) || num < 1 || num > 65535) {
                throw Object.assign(new Error(`Invalid loopbackPort: "${p}" (must be 1..65535)`), {
                    status: 400,
                    code: 'invalid_capture_callback'
                });
            }
            if (!loopbackPorts.includes(num)) loopbackPorts.push(num);
        }
    }

    if (!urlPattern && redirectHosts.length === 0 && loopbackPorts.length === 0) {
        throw Object.assign(
            new Error('captureCallback requires at least one of urlPattern, redirectHosts, or loopbackPorts'),
            { status: 400, code: 'invalid_capture_callback' }
        );
    }

    return {
        urlPattern,
        redirectHosts,
        loopbackPorts,
        autoCloseOnCallback: Boolean(rawConfig.autoCloseOnCallback)
    };
}

export function redactCallbackForViewer(payload, { autoClosing = false } = {}) {
    if (!payload || typeof payload !== 'object') return null;
    return {
        captured: true,
        capturedAt: payload.capturedAt || null,
        state: payload.state ?? null,
        origin: payload.origin || null,
        pathname: payload.pathname || null,
        hasCode: Boolean(payload.code),
        hasError: Boolean(payload.error),
        autoClosing: Boolean(autoClosing)
    };
}

export function redactProxyForSummary(proxyOverride) {
    if (!proxyOverride) return null;
    if (typeof proxyOverride === 'string') {
        const trimmed = proxyOverride.trim();
        if (!trimmed) return null;
        try {
            const parsed = new URL(trimmed);
            if (parsed.username || parsed.password) {
                const pathPart = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '';
                return `${parsed.protocol}//[REDACTED]@${parsed.host}${pathPart}`.slice(0, 160);
            }
            return `${parsed.protocol}//${parsed.host}`.slice(0, 160);
        } catch {
            // Greedy up to the last '@' inside authority so passwords containing raw '@' never leak
            return trimmed
                .replace(/((?:socks5h?|socks4a?|https?):\/\/)([^/\s"'<>]+)@/gi, '$1[REDACTED]@')
                .slice(0, 160);
        }
    }
    if (typeof proxyOverride === 'object') {
        const scheme = String(proxyOverride.type || proxyOverride.kind || 'socks5').trim().toLowerCase();
        const host = String(proxyOverride.host || '').trim();
        const port = Number(proxyOverride.port);
        if (host && Number.isInteger(port) && port > 0 && port <= 65535) {
            return `${scheme}://${host}:${port}`;
        }
        if (typeof proxyOverride.server === 'string' && proxyOverride.server.trim()) {
            return redactProxyForSummary(proxyOverride.server);
        }
    }
    return null;
}

export function extractRequestClientIp(req, { trustProxy = false } = {}) {
    if (trustProxy) {
        const xff = String(req?.headers?.['x-forwarded-for'] || '').trim();
        if (xff) {
            const first = xff.split(',')[0].trim();
            if (first) return first.replace(/^::ffff:/i, '');
        }
        const xRealIp = String(req?.headers?.['x-real-ip'] || '').trim();
        if (xRealIp) return xRealIp.replace(/^::ffff:/i, '');
    }
    const raw = String(req?.socket?.remoteAddress || '127.0.0.1').trim();
    return raw.replace(/^::ffff:/i, '') || '127.0.0.1';
}

function buildClientBinding(req, { trustProxy = false } = {}) {
    const ip = extractRequestClientIp(req, { trustProxy });
    const ua = String(req?.headers?.['user-agent'] || '').trim().slice(0, 256);
    const uaDigest = ua ? sha256Hex(ua).slice(0, 32) : '';
    return {
        ip,
        uaDigest,
        digest: sha256Hex(`${ip}|${uaDigest}`)
    };
}

function extractBearerToken(req) {
    const auth = String(req?.headers?.authorization || '').trim();
    if (!auth) return '';
    const match = /^Bearer\s+(.+)$/i.exec(auth);
    return match ? match[1].trim() : '';
}

export function parseWebSocketSubprotocols(req) {
    const raw = req?.headers?.['sec-websocket-protocol'];
    const headerVal = Array.isArray(raw) ? raw.join(',') : String(raw || '');
    const tokens = headerVal
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    const hasVncProtocol = tokens.includes(CLOUD_VNC_SUBPROTOCOL);
    const bearerEntry = tokens.find((t) => t.startsWith('bearer.')) || '';
    const scopedToken = bearerEntry ? bearerEntry.slice('bearer.'.length).trim() : '';
    return {
        tokens,
        hasVncProtocol,
        scopedToken
    };
}

export function parseS2sTokensConfig(rawInput) {
    let parsed = rawInput;
    if (typeof parsed === 'string') {
        const trimmed = parsed.trim();
        if (!trimmed) return [];
        try {
            parsed = JSON.parse(trimmed);
        } catch {
            throw new Error('Invalid CLOUD_S2S_TOKENS_JSON: failed to parse JSON');
        }
    }
    if (!parsed) return [];
    const entries = [];
    const pushEntry = (rawToken, meta = {}) => {
        const m = (meta && typeof meta === 'object') ? meta : {};
        const explicitHash = typeof m.tokenHash === 'string' ? m.tokenHash.trim().toLowerCase() : '';
        let tokenDigest = null;
        if (explicitHash && /^[0-9a-f]{64}$/.test(explicitHash)) {
            tokenDigest = Buffer.from(explicitHash, 'hex');
        } else if (typeof rawToken === 'string' && rawToken.trim()) {
            const clean = rawToken.trim();
            if (clean.startsWith('sha256:') && /^[0-9a-f]{64}$/i.test(clean.slice(7))) {
                tokenDigest = Buffer.from(clean.slice(7).toLowerCase(), 'hex');
            } else {
                tokenDigest = sha256Buf(clean);
            }
        }
        if (!tokenDigest) return;
        const tenantId = String(m.tenantId || m.tenant_id || 'default').trim() || 'default';
        const scopes = Array.isArray(m.scopes) && m.scopes.length > 0
            ? m.scopes.map((s) => String(s).trim()).filter(Boolean)
            : [
                'sessions:write',
                'sessions:read',
                'sessions:delete',
                'tickets:write',
                'environments:read',
                'environments:delete',
                'stats:read'
            ];
        entries.push({
            id: String(m.id || tenantId),
            tokenDigest,
            tenantId,
            productId: m.productId ? String(m.productId).trim() : null,
            scopes: new Set(scopes),
            allowedFrameAncestors: parseFrameAncestorsAllowlist(m.allowedFrameAncestors || []),
            maxDurationSec: Number.isFinite(Number(m.maxDurationSec)) && Number(m.maxDurationSec) > 0
                ? Math.min(MAX_ALLOWED_DURATION_SEC, Math.floor(Number(m.maxDurationSec)))
                : null,
            webhookSecret: typeof m.webhookSecret === 'string' && m.webhookSecret.trim()
                ? m.webhookSecret.trim()
                : null
        });
    };

    if (Array.isArray(parsed)) {
        for (const item of parsed) {
            if (!item || typeof item !== 'object') continue;
            pushEntry(item.token || '', item);
        }
    } else if (typeof parsed === 'object') {
        for (const [k, v] of Object.entries(parsed)) {
            if (typeof v === 'string') {
                pushEntry(k, { tenantId: v });
            } else if (v && typeof v === 'object') {
                pushEntry(v.token || k, v);
            }
        }
    }
    return entries;
}

function sendBaasJson(res, status, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(Buffer.byteLength(body)),
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        ...extraHeaders
    });
    res.end(body);
}

function readBaasJsonBody(req, maxBytes = 256 * 1024) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        let settled = false;
        req.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (total > maxBytes) {
                settled = true;
                req.resume?.();
                reject(Object.assign(new Error('Request body too large'), { status: 413, code: 'body_too_large' }));
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (settled) return;
            settled = true;
            try {
                const raw = Buffer.concat(chunks).toString('utf8').trim();
                resolve(raw ? JSON.parse(raw) : {});
            } catch {
                reject(Object.assign(new Error('Invalid JSON request body'), { status: 400, code: 'invalid_json' }));
            }
        });
        req.on('error', (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        });
    });
}

function isBaasRequestOriginAllowed(req, extraAllowedOrigins = []) {
    const rawOrigin = req?.headers?.origin;
    if (rawOrigin === undefined || rawOrigin === '') {
        return true;
    }
    const normalized = normalizeOrigin(rawOrigin);
    if (!normalized) return false;
    const extraSet = new Set(parseFrameAncestorsAllowlist(extraAllowedOrigins));
    if (extraSet.has(normalized)) return true;
    const hostHeader = String(req?.headers?.host || '').trim().toLowerCase();
    if (!hostHeader) return false;
    try {
        const parsedOrigin = new URL(normalized);
        return parsedOrigin.host.toLowerCase() === hostHeader;
    } catch {
        return false;
    }
}

function parseQueryTimestampMs(raw, label = 'timestamp') {
    if (raw === undefined || raw === null) return null;
    const text = String(raw).trim();
    if (!text) return null;
    if (/^\d+$/.test(text)) {
        const num = Number(text);
        if (Number.isFinite(num) && num >= 0) return Math.floor(num);
    }
    const parsed = Date.parse(text);
    if (!Number.isFinite(parsed)) {
        throw Object.assign(new Error(`Invalid ${label} timestamp "${text}"`), {
            status: 400,
            code: 'invalid_time_range'
        });
    }
    return parsed;
}

function parseOptionalBoolQuery(raw) {
    if (raw === undefined || raw === null) return undefined;
    const text = String(raw).trim().toLowerCase();
    if (!text) return undefined;
    if (text === 'true' || text === '1') return true;
    if (text === 'false' || text === '0') return false;
    return undefined;
}

function normalizePromoteOnCloseConfig(rawPromote) {
    if (rawPromote === undefined || rawPromote === null || rawPromote === false) {
        return false;
    }
    if (rawPromote === true) {
        return {
            enabled: true,
            subjectId: null,
            targetSubjectId: null,
            subjectLabel: null,
            metadata: null,
            onlyOnCallback: false
        };
    }
    if (typeof rawPromote !== 'object' || Array.isArray(rawPromote)) {
        throw Object.assign(new Error('promoteOnClose must be a boolean or plain object'), {
            status: 400,
            code: 'invalid_promote_config'
        });
    }
    if (rawPromote.enabled === false) return false;
    const rawTarget = rawPromote.subjectId ?? rawPromote.targetSubjectId ?? '';
    const targetSubjectId = String(rawTarget).trim()
        ? assertSafeId(String(rawTarget), 'targetSubjectId')
        : null;
    const subjectLabel = typeof rawPromote.subjectLabel === 'string' && rawPromote.subjectLabel.trim()
        ? rawPromote.subjectLabel.trim().slice(0, 160)
        : null;
    const metadata = rawPromote.metadata !== undefined && rawPromote.metadata !== null
        ? sanitizeMetadata(rawPromote.metadata)
        : null;
    return {
        enabled: true,
        subjectId: targetSubjectId,
        targetSubjectId,
        subjectLabel,
        metadata,
        onlyOnCallback: Boolean(rawPromote.onlyOnCallback)
    };
}

function hasS2sScope(principal, allowedScopes) {
    if (!principal?.scopes) return false;
    for (const sc of allowedScopes) {
        if (principal.scopes.has(sc)) return true;
    }
    return false;
}

function resolveScopedTenantForQuery(principal, reqUrl) {
    const requested = String(reqUrl?.searchParams?.get('tenantId') || '').trim();
    if (principal.tenantId === '*') {
        return requested ? assertSafeId(requested, 'tenantId') : '*';
    }
    if (requested && requested !== principal.tenantId) {
        throw Object.assign(new Error('Cross-tenant query denied'), {
            status: 403,
            code: 'tenant_mismatch'
        });
    }
    return principal.tenantId;
}

export function createCloudBaasSessionManager({
    productId = 'cloud-baas',
    tenantId: defaultTenantId = 'default',
    s2sTokens = process.env.CLOUD_S2S_TOKENS_JSON || null,
    store = null,
    dataDir = null,
    profilesRootDir = null,
    streamNodeAdapter = null,
    sessionLauncher = null,
    usedDisplays = null,
    ephemeralLauncherOptions = null,
    allowedFrameAncestors = process.env.CLOUD_ALLOWED_FRAME_ANCESTORS || '',
    defaultMaxDurationSec = Number(process.env.CLOUD_DEFAULT_MAX_DURATION_SEC || DEFAULT_MAX_DURATION_SEC),
    maxDurationCapSec = Number(process.env.CLOUD_MAX_DURATION_CAP_SEC || MAX_ALLOWED_DURATION_SEC),
    ticketTtlSec = Number(process.env.CLOUD_TICKET_TTL_SEC || DEFAULT_TICKET_TTL_SEC),
    idleTimeoutSec = Number(process.env.CLOUD_IDLE_TIMEOUT_SEC || 0),
    publicBaseUrl = process.env.CLOUD_PUBLIC_BASE_URL || '',
    webhookSecret = process.env.CLOUD_WEBHOOK_SECRET || '',
    webhookTimeoutMs = 5000,
    allowPrivateWebhookHosts = false,
    dnsLookupImpl = null,
    callbackAutoCloseDelayMs = DEFAULT_CALLBACK_AUTO_CLOSE_DELAY_MS,
    trustProxy = process.env.CLOUD_TRUST_PROXY === '1',
    policyHooks = [],
    fetchImpl = globalThis.fetch,
    nowImpl = () => Date.now(),
    onAudit = null
} = {}) {
    const cleanProductId = String(productId || 'cloud-baas').trim() || 'cloud-baas';
    const cleanDefaultTenantId = String(defaultTenantId || 'default').trim() || 'default';
    const ownsStore = !store;
    const activeStore = store || createCloudBaasStore({
        dataDir: dataDir || null,
        profilesRootDir: profilesRootDir || null,
        nowImpl
    });
    const normalizedGlobalAncestors = parseFrameAncestorsAllowlist(allowedFrameAncestors);
    const effectiveDefaultMaxDuration = Math.max(
        30,
        Math.min(MAX_ALLOWED_DURATION_SEC, Math.floor(Number(defaultMaxDurationSec) || DEFAULT_MAX_DURATION_SEC))
    );
    const effectiveDurationCap = Math.max(
        60,
        Math.min(MAX_ALLOWED_DURATION_SEC, Math.floor(Number(maxDurationCapSec) || MAX_ALLOWED_DURATION_SEC))
    );
    const effectiveTicketTtlMs = Math.max(5, Math.min(600, Number(ticketTtlSec) || DEFAULT_TICKET_TTL_SEC)) * 1000;
    const effectiveIdleTimeoutMs = Number(idleTimeoutSec) > 0 ? Math.floor(Number(idleTimeoutSec) * 1000) : 0;
    const effectiveAutoCloseDelayMs = Math.max(
        10,
        Math.min(30_000, Number.isFinite(Number(callbackAutoCloseDelayMs)) ? Number(callbackAutoCloseDelayMs) : DEFAULT_CALLBACK_AUTO_CLOSE_DELAY_MS)
    );
    const cleanPublicBaseUrl = String(publicBaseUrl || '').trim().replace(/\/+$/, '');
    const effectiveDnsLookup = typeof dnsLookupImpl === 'function'
        ? dnsLookupImpl
        : (host, opts) => dns.promises.lookup(host, opts);

    const s2sEntries = parseS2sTokensConfig(s2sTokens);
    const activePolicyHooks = Array.isArray(policyHooks) ? policyHooks.filter((fn) => typeof fn === 'function') : [];
    const defaultLauncherUsed = !streamNodeAdapter && typeof sessionLauncher !== 'function';
    const adapter = streamNodeAdapter
        || (typeof sessionLauncher === 'function'
            ? null
            : createLocalStreamNodeAdapter({
                ...(usedDisplays instanceof Set ? { usedDisplays } : {}),
                launchBrowserImpl: createCamoufoxEphemeralLauncher(
                    ephemeralLauncherOptions && typeof ephemeralLauncherOptions === 'object'
                        ? ephemeralLauncherOptions
                        : {}
                )
            }));

    const sessions = new Map(); // sessionId -> sessionRecord
    const subjectIndex = new Map(); // `${tenantId}:${subjectId}` -> sessionId
    const pendingEnvironments = new Map(); // `${tenantId}:${subjectId}` -> { sessionId, tenantId, subjectId, mode }
    const tickets = new Map(); // ticketHash -> ticketRecord
    const scopedTokenIndex = new Map(); // scopedTokenHash -> { sessionId, clientBinding, createdAtMs, expiresAtMs }
    const pendingWebhooks = new Set();

    let cloudWss = null;
    let closed = false;

    async function getCloudWss() {
        if (cloudWss) return cloudWss;
        const WssCtor = await resolveWebSocketServerCtor();
        if (!WssCtor) return null;
        cloudWss = new WssCtor({
            noServer: true,
            perMessageDeflate: false,
            handleProtocols(protocols) {
                if (protocols && typeof protocols.has === 'function' && protocols.has(CLOUD_VNC_SUBPROTOCOL)) {
                    return CLOUD_VNC_SUBPROTOCOL;
                }
                if (Array.isArray(protocols) && protocols.includes(CLOUD_VNC_SUBPROTOCOL)) {
                    return CLOUD_VNC_SUBPROTOCOL;
                }
                return false;
            }
        });
        return cloudWss;
    }

    function addPolicyHook(fn) {
        if (typeof fn === 'function' && !activePolicyHooks.includes(fn)) {
            activePolicyHooks.push(fn);
        }
    }

    function addS2sToken(rawToken, meta = {}) {
        const parsed = parseS2sTokensConfig([{ token: rawToken, ...meta }]);
        for (const entry of parsed) {
            s2sEntries.push(entry);
        }
    }

    function emitAudit(action, detail = {}) {
        if (typeof onAudit === 'function') {
            try {
                onAudit({
                    action,
                    productId: cleanProductId,
                    at: new Date(nowImpl()).toISOString(),
                    ...detail
                });
            } catch {
                // audit callback must not break control flow
            }
        }
    }

    function authenticateS2s(req) {
        const bearer = extractBearerToken(req);
        if (!bearer || !bearer.startsWith(S2S_TOKEN_PREFIX)) return null;
        const incomingDigest = sha256Buf(bearer);
        let matched = null;
        for (const entry of s2sEntries) {
            if (
                entry.tokenDigest.length === incomingDigest.length
                && crypto.timingSafeEqual(entry.tokenDigest, incomingDigest)
            ) {
                matched = entry;
            }
        }
        return matched;
    }

    function verifyScopedToken(rawToken, expectedSessionId, req) {
        if (!rawToken || !rawToken.startsWith(SCOPED_TOKEN_PREFIX)) {
            return { ok: false, status: 401, code: 'scoped_token_invalid', error: 'Invalid or missing scoped token' };
        }
        const tokenHash = sha256Hex(rawToken);
        const rec = scopedTokenIndex.get(tokenHash);
        if (!rec) {
            return { ok: false, status: 401, code: 'scoped_token_invalid', error: 'Scoped token is invalid or revoked' };
        }
        const now = nowImpl();
        if (now >= rec.expiresAtMs) {
            scopedTokenIndex.delete(tokenHash);
            return { ok: false, status: 401, code: 'scoped_token_expired', error: 'Scoped token has expired' };
        }
        if (expectedSessionId && rec.sessionId !== expectedSessionId) {
            return {
                ok: false,
                status: 403,
                code: 'scoped_token_session_mismatch',
                error: 'Scoped token is bound to a different cloud session'
            };
        }
        const session = sessions.get(rec.sessionId);
        if (!session) {
            scopedTokenIndex.delete(tokenHash);
            return { ok: false, status: 401, code: 'session_not_found', error: 'Cloud session no longer exists' };
        }
        const liveBinding = buildClientBinding(req, { trustProxy });
        if (liveBinding.ip !== rec.clientBinding.ip) {
            return {
                ok: false,
                status: 403,
                code: 'scoped_token_client_mismatch',
                error: 'Scoped token client IP binding mismatch'
            };
        }
        if (rec.clientBinding.uaDigest && liveBinding.uaDigest && rec.clientBinding.uaDigest !== liveBinding.uaDigest) {
            return {
                ok: false,
                status: 403,
                code: 'scoped_token_client_mismatch',
                error: 'Scoped token client User-Agent binding mismatch'
            };
        }
        return { ok: true, session, tokenHash, rec };
    }

    function buildViewerUrl(launchTicket, embed) {
        const qs = `ticket=${encodeURIComponent(launchTicket)}${embed ? '&embed=1' : ''}`;
        return cleanPublicBaseUrl ? `${cleanPublicBaseUrl}/viewer.html?${qs}` : `/viewer.html?${qs}`;
    }

    function issueTicketForSession(session, { embed = session.embed } = {}) {
        const now = nowImpl();
        if (session.activeTicketHash) {
            const prev = tickets.get(session.activeTicketHash);
            if (prev) prev.invalidated = true;
        }
        const launchTicket = `${LAUNCH_TICKET_PREFIX}${crypto.randomBytes(24).toString('base64url')}`;
        const ticketHash = sha256Hex(launchTicket);
        const ticketExpiresAtMs = Math.min(session.expiresAtMs, now + effectiveTicketTtlMs);
        tickets.set(ticketHash, {
            ticketHash,
            sessionId: session.sessionId,
            tenantId: session.tenantId,
            embed: Boolean(embed),
            issuedAtMs: now,
            expiresAtMs: ticketExpiresAtMs,
            consumed: false,
            invalidated: false
        });
        session.activeTicketHash = ticketHash;
        session.embed = Boolean(embed);
        return {
            launchTicket,
            ticketExpiresAt: new Date(ticketExpiresAtMs).toISOString(),
            viewerUrl: buildViewerUrl(launchTicket, Boolean(embed))
        };
    }

    function peekFrameAncestorsForRequest(reqUrl) {
        const merged = [...normalizedGlobalAncestors];
        for (const entry of s2sEntries) {
            if (entry.allowedFrameAncestors.length > 0) {
                merged.push(...entry.allowedFrameAncestors);
            }
        }
        const rawTicket = reqUrl?.searchParams?.get('ticket') || '';
        if (rawTicket && rawTicket.startsWith(LAUNCH_TICKET_PREFIX)) {
            const tRec = tickets.get(sha256Hex(rawTicket));
            if (tRec && !tRec.invalidated && !tRec.consumed) {
                const sess = sessions.get(tRec.sessionId);
                if (sess && Array.isArray(sess.allowedFrameAncestors)) {
                    merged.push(...sess.allowedFrameAncestors);
                }
            }
        }
        return parseFrameAncestorsAllowlist(merged);
    }

    function findActiveSessionForEnvironment(tenantId, subjectId, { excludeSessionId = null, persistentOnly = false } = {}) {
        const envKey = `${tenantId}:${subjectId}`;
        const pending = pendingEnvironments.get(envKey);
        if (pending && (!excludeSessionId || pending.sessionId !== excludeSessionId)) {
            if (!persistentOnly || pending.mode === 'persistent') {
                return { sessionId: pending.sessionId, tenantId: pending.tenantId, subjectId: pending.subjectId, pending: true };
            }
        }
        for (const s of sessions.values()) {
            if (s.status !== 'running' && s.status !== 'stopping') continue;
            if (excludeSessionId && s.sessionId === excludeSessionId) continue;
            if (s.tenantId !== tenantId) continue;
            if (s.sessionMode === 'persistent' && s.subjectId === subjectId) {
                return s;
            }
            if (!persistentOnly && s.sessionMode === 'ephemeral' && s.promoteOnClose && typeof s.promoteOnClose === 'object') {
                const target = s.promoteOnClose.subjectId || s.promoteOnClose.targetSubjectId || s.subjectId;
                if (target && target === subjectId) {
                    return s;
                }
            }
        }
        return null;
    }

    function serializeSessionSummary(session, { includeSensitiveCallback = false } = {}) {
        const now = nowImpl();
        const remainingSec = session.status === 'running'
            ? Math.max(0, Math.ceil((session.expiresAtMs - now) / 1000))
            : 0;
        const callbackEvent = session.callbackPayload
            ? (includeSensitiveCallback
                ? {
                    ...session.callbackPayload,
                    captured: true,
                    autoClosing: Boolean(session.callbackAutoClosing)
                }
                : redactCallbackForViewer(session.callbackPayload, {
                    autoClosing: Boolean(session.callbackAutoClosing)
                }))
            : null;

        return {
            sessionId: session.sessionId,
            tenantId: session.tenantId,
            productId: session.productId,
            sessionMode: session.sessionMode || 'persistent',
            subjectId: session.subjectId,
            subjectLabel: session.subjectLabel,
            profileId: session.profileId || null,
            environmentPersisted: session.sessionMode === 'persistent',
            operatorId: session.operatorId,
            executionPolicy: 'cloud_only',
            startUrl: session.startUrlRedacted || null,
            callbackCaptureEnabled: Boolean(session.captureCallback),
            callbackCaptured: Boolean(session.callbackCaptured),
            callbackEvent,
            promoteOnClose: Boolean(session.promoteOnClose),
            promoted: Boolean(session.promoted),
            promotedSubjectId: session.promotedSubjectId || null,
            promotedProfileId: session.promotedProfileId || null,
            ...(session.promoteError ? {
                promoteError: session.promoteError,
                promoteErrorCode: session.promoteErrorCode || null
            } : {}),
            metadata: session.metadata || {},
            status: session.status,
            viewers: session.wsClients.size,
            embed: session.embed,
            createdAt: session.createdAt,
            expiresAt: session.expiresAt,
            remainingSec,
            stoppedAt: session.stoppedAt,
            durationSec: session.durationSec ?? null,
            stopReason: session.stopReason,
            revision: session.revision,
            exitSummary: session.exitSummary || (session.proxyRedacted ? { proxy: session.proxyRedacted } : null)
        };
    }

    function dispatchSignedWebhook(session, eventName, payload) {
        if (!session.webhookUrl || typeof fetchImpl !== 'function') return false;
        const rawBody = JSON.stringify(payload);
        const timestamp = String(Math.floor(nowImpl() / 1000));
        const headers = {
            'Content-Type': 'application/json; charset=utf-8',
            'X-Camoufox-Event': eventName,
            'X-Camoufox-Timestamp': timestamp,
            'X-Camoufox-Product': cleanProductId
        };
        const secret = session.webhookSecret || webhookSecret || '';
        if (secret) {
            const sig = crypto
                .createHmac('sha256', secret)
                .update(`${timestamp}.${rawBody}`)
                .digest('hex');
            headers['X-Camoufox-Signature-256'] = `sha256=${sig}`;
        }

        const p = (async () => {
            const ac = new AbortController();
            const timer = setTimeout(() => ac.abort(), webhookTimeoutMs);
            timer.unref?.();
            try {
                if (!allowPrivateWebhookHosts) {
                    const parsedUrl = new URL(session.webhookUrl);
                    let host = String(parsedUrl.hostname || '').trim().toLowerCase().replace(/\.+$/, '');
                    if (host.startsWith('[') && host.endsWith(']')) {
                        host = host.slice(1, -1);
                    }
                    if (!host) return;
                    if (net.isIP(host)) {
                        if (isPrivateOrBlockedIp(host)) {
                            emitAudit('cloud_baas.webhook.ssrf_blocked', {
                                sessionId: session.sessionId,
                                event: eventName,
                                host,
                                reason: 'blocked_literal_ip'
                            });
                            return;
                        }
                    } else {
                        const resolved = await effectiveDnsLookup(host, { all: true, verbatim: true });
                        const records = Array.isArray(resolved) ? resolved : (resolved?.address ? [resolved] : []);
                        if (records.length === 0) return;
                        for (const rec of records) {
                            const addr = String(rec?.address || '').trim();
                            if (!addr || isPrivateOrBlockedIp(addr)) {
                                emitAudit('cloud_baas.webhook.ssrf_blocked', {
                                    sessionId: session.sessionId,
                                    event: eventName,
                                    host,
                                    resolvedIp: addr || null,
                                    reason: 'dns_resolved_private_ip'
                                });
                                return;
                            }
                        }
                    }
                }
                await fetchImpl(session.webhookUrl, {
                    method: 'POST',
                    headers,
                    body: rawBody,
                    redirect: 'error',
                    signal: ac.signal
                });
            } catch {
                // Best-effort webhook delivery; never crashes gateway
            } finally {
                clearTimeout(timer);
            }
        })();
        pendingWebhooks.add(p);
        p.finally(() => pendingWebhooks.delete(p));
        return true;
    }

    function scheduleWebhook(session, reason) {
        return dispatchSignedWebhook(session, 'session.stopped', {
            event: 'session.stopped',
            sessionId: session.sessionId,
            tenantId: session.tenantId,
            productId: session.productId,
            sessionMode: session.sessionMode || 'persistent',
            subjectId: session.subjectId,
            operatorId: session.operatorId,
            executionPolicy: 'cloud_only',
            status: 'stopped',
            reason: String(reason || 'stopped'),
            callbackCaptured: Boolean(session.callbackCaptured),
            promoted: Boolean(session.promoted),
            promotedSubjectId: session.promotedSubjectId || null,
            promotedProfileId: session.promotedProfileId || null,
            ...(session.promoteError ? {
                promoteError: session.promoteError,
                promoteErrorCode: session.promoteErrorCode || null
            } : {}),
            durationSec: session.durationSec ?? 0,
            revision: session.revision,
            stoppedAt: session.stoppedAt
        });
    }

    function recordSessionCallback(sessionId, rawPayload = {}) {
        const session = sessions.get(String(sessionId || '').trim());
        if (!session) {
            return { recorded: false, reason: 'session_not_found' };
        }
        if (session.callbackCaptured) {
            return { recorded: false, duplicate: true, sessionId: session.sessionId };
        }
        const capturedAt = rawPayload?.capturedAt || new Date(nowImpl()).toISOString();
        const normalizedPayload = {
            url: typeof rawPayload?.url === 'string' ? rawPayload.url : null,
            origin: typeof rawPayload?.origin === 'string' ? rawPayload.origin : null,
            pathname: typeof rawPayload?.pathname === 'string' ? rawPayload.pathname : null,
            code: typeof rawPayload?.code === 'string' && rawPayload.code.length > 0 ? rawPayload.code : null,
            state: typeof rawPayload?.state === 'string' && rawPayload.state.length > 0 ? rawPayload.state : null,
            error: typeof rawPayload?.error === 'string' && rawPayload.error.length > 0 ? rawPayload.error : null,
            errorDescription: typeof rawPayload?.errorDescription === 'string' && rawPayload.errorDescription.length > 0
                ? rawPayload.errorDescription
                : null,
            params: rawPayload?.params && typeof rawPayload.params === 'object' && !Array.isArray(rawPayload.params)
                ? { ...rawPayload.params }
                : {},
            capturedAt
        };
        const shouldAutoClose = Boolean(
            session.captureCallback?.autoCloseOnCallback || rawPayload?.autoCloseOnCallback
        );

        session.callbackCaptured = true;
        session.callbackPayload = normalizedPayload;
        session.callbackAutoClosing = shouldAutoClose;

        try {
            activeStore.markSessionCallback(session.sessionId, normalizedPayload);
        } catch {
            // ledger update must not break callback webhook dispatch
        }

        const webhookScheduled = dispatchSignedWebhook(session, 'callback.captured', {
            event: 'callback.captured',
            sessionId: session.sessionId,
            tenantId: session.tenantId,
            productId: session.productId,
            sessionMode: session.sessionMode || 'persistent',
            subjectId: session.subjectId,
            operatorId: session.operatorId,
            executionPolicy: 'cloud_only',
            callback: normalizedPayload,
            autoClosing: shouldAutoClose
        });

        emitAudit('cloud_baas.callback.captured', {
            sessionId: session.sessionId,
            tenantId: session.tenantId,
            sessionMode: session.sessionMode,
            pathname: normalizedPayload.pathname,
            hasCode: Boolean(normalizedPayload.code),
            hasError: Boolean(normalizedPayload.error),
            autoClosing: shouldAutoClose
        });

        if (shouldAutoClose && session.status === 'running') {
            if (session.autoCloseTimer) {
                clearTimeout(session.autoCloseTimer);
                session.autoCloseTimer = null;
            }
            session.autoCloseTimer = setTimeout(() => {
                session.autoCloseTimer = null;
                if (session.status === 'running') {
                    stopSession(session.sessionId, {
                        reason: 'oauth_callback_captured',
                        closeCode: 4003
                    }).catch(() => {});
                }
            }, effectiveAutoCloseDelayMs);
            session.autoCloseTimer.unref?.();
        }

        return {
            recorded: true,
            sessionId: session.sessionId,
            webhookScheduled,
            autoClosing: shouldAutoClose,
            callbackEvent: redactCallbackForViewer(normalizedPayload, { autoClosing: shouldAutoClose })
        };
    }

    function clearSessionTimers(session) {
        if (session.expiryTimer) {
            clearTimeout(session.expiryTimer);
            session.expiryTimer = null;
        }
        if (session.idleTimer) {
            clearTimeout(session.idleTimer);
            session.idleTimer = null;
        }
        if (session.autoCloseTimer) {
            clearTimeout(session.autoCloseTimer);
            session.autoCloseTimer = null;
        }
    }

    function resetIdleTimer(session) {
        if (!effectiveIdleTimeoutMs || session.status !== 'running') return;
        if (session.idleTimer) {
            clearTimeout(session.idleTimer);
            session.idleTimer = null;
        }
        if (session.wsClients.size > 0) return;
        session.idleTimer = setTimeout(() => {
            if (session.status === 'running' && session.wsClients.size === 0) {
                stopSession(session.sessionId, { reason: 'idle_timeout', closeCode: 4003 }).catch(() => {});
            }
        }, effectiveIdleTimeoutMs);
        session.idleTimer.unref?.();
    }

    function closeSessionWebSockets(session, closeCode = 4003, reason = 'session_stopped') {
        const cleanReason = String(reason || 'session_stopped').slice(0, 120);
        for (const client of [...session.wsClients]) {
            try {
                if (typeof client.cleanup === 'function') {
                    client.cleanup();
                }
            } catch {}
            try {
                client.ws?.close?.(closeCode, cleanReason);
            } catch {}
            if (typeof client.ws?.terminate === 'function') {
                const wsRef = client.ws;
                const t = setTimeout(() => {
                    try {
                        if (wsRef.readyState !== 3) wsRef.terminate();
                    } catch {}
                }, 200);
                t.unref?.();
            }
            try {
                client.rfbSocket?.destroy?.();
            } catch {}
        }
        session.wsClients.clear();
        if (session.usedAdapter && adapter && typeof adapter.disconnectSessionSockets === 'function') {
            try {
                adapter.disconnectSessionSockets(session.sessionId, { closeCode, reason: cleanReason });
            } catch {}
        }
    }

    async function stopSession(sessionId, { reason = 'stopped', closeCode = 4003 } = {}) {
        const session = sessions.get(String(sessionId || '').trim());
        if (!session) {
            return { found: false, stopped: false };
        }
        if (session.stoppingPromise) {
            return session.stoppingPromise;
        }
        if (session.status === 'stopped') {
            return {
                found: true,
                stopped: true,
                sessionId: session.sessionId,
                status: 'stopped',
                reason: session.stopReason,
                revision: session.revision,
                promoted: Boolean(session.promoted),
                promotedSubjectId: session.promotedSubjectId || null,
                promotedProfileId: session.promotedProfileId || null,
                ...(session.promoteError ? {
                    promoteError: session.promoteError,
                    promoteErrorCode: session.promoteErrorCode || null
                } : {}),
                durationSec: session.durationSec ?? 0,
                stoppedAt: session.stoppedAt,
                webhookScheduled: false
            };
        }

        session.stoppingPromise = (async () => {
            session.status = 'stopping';
            clearSessionTimers(session);

            // Invalidate active ticket & all scoped tokens immediately
            if (session.activeTicketHash) {
                const tRec = tickets.get(session.activeTicketHash);
                if (tRec) tRec.invalidated = true;
                session.activeTicketHash = null;
            }
            for (const tokHash of session.scopedTokenHashes) {
                scopedTokenIndex.delete(tokHash);
            }
            session.scopedTokenHashes.clear();

            // Force-close active WebSocket viewers with explicit close code (4003)
            closeSessionWebSockets(session, closeCode, reason);

            const subjectKey = `${session.tenantId}:${session.subjectId}`;
            if (subjectIndex.get(subjectKey) === session.sessionId) {
                subjectIndex.delete(subjectKey);
            }

            // Strictly graceful browser shutdown (AGENTS.md §5: never SIGKILL active browser)
            let revision = session.revision;
            let stopOut = null;
            let stopThrownError = null;
            try {
                if (session.usedAdapter && adapter) {
                    stopOut = await adapter.stopSession(session.sessionId, reason);
                } else if (session.streamHandle) {
                    if (typeof session.streamHandle.gracefulStop === 'function') {
                        stopOut = await session.streamHandle.gracefulStop(reason);
                    } else if (typeof session.streamHandle.stop === 'function') {
                        stopOut = await session.streamHandle.stop(reason);
                    } else if (typeof session.streamHandle.close === 'function') {
                        await session.streamHandle.close();
                    }
                }
            } catch (err) {
                stopThrownError = err;
            }

            if (stopOut && stopOut.revision !== undefined && stopOut.revision !== null) {
                revision = stopOut.revision;
            }
            const promoteRes = session.lastPromoteResult || null;
            const promoteError = stopOut?.promoteError
                ? String(stopOut.promoteError)
                : (session.lastPromoteError?.message
                    ? String(session.lastPromoteError.message)
                    : (stopThrownError && session.promoteOnClose ? String(stopThrownError.message || 'promote_failed') : null));
            const promoteErrorCode = stopOut?.promoteErrorCode
                || session.lastPromoteError?.code
                || (stopThrownError && session.promoteOnClose ? (stopThrownError.code || null) : null)
                || null;

            const promoted = !promoteError && Boolean(stopOut?.promoted || promoteRes?.promoted);
            const promotedSubjectId = promoted
                ? (stopOut?.promotedSubjectId || promoteRes?.subjectId || null)
                : null;
            const promotedProfileId = promoted
                ? (stopOut?.promotedProfileId || promoteRes?.profileId || null)
                : null;

            const stoppedAtMs = nowImpl();
            const durationSec = Math.max(0, Math.round((stoppedAtMs - session.createdAtMs) / 1000));

            session.status = 'stopped';
            session.stopReason = String(reason || 'stopped');
            session.stoppedAt = new Date(stoppedAtMs).toISOString();
            session.durationSec = durationSec;
            session.revision = revision ?? null;
            session.promoted = promoted;
            session.promotedSubjectId = promotedSubjectId;
            session.promotedProfileId = promotedProfileId;
            session.promoteError = promoteError;
            session.promoteErrorCode = promoteErrorCode;

            try {
                activeStore.markSessionStopped({
                    sessionId: session.sessionId,
                    stoppedAt: session.stoppedAt,
                    stoppedAtMs,
                    durationSec,
                    stopReason: session.stopReason,
                    revision: session.revision,
                    promoted,
                    promotedSubjectId,
                    promotedProfileId,
                    callbackCaptured: session.callbackCaptured,
                    sessionMode: session.sessionMode,
                    tenantId: session.tenantId,
                    subjectId: session.subjectId
                });
            } catch {
                // ledger persistence failure must not break shutdown
            }

            const webhookScheduled = scheduleWebhook(session, session.stopReason);
            if (promoteError) {
                emitAudit('cloud_baas.session.promote_failed', {
                    sessionId: session.sessionId,
                    tenantId: session.tenantId,
                    subjectId: session.subjectId,
                    error: promoteError,
                    code: promoteErrorCode
                });
            }
            emitAudit('cloud_baas.session.stopped', {
                sessionId: session.sessionId,
                tenantId: session.tenantId,
                subjectId: session.subjectId,
                reason: session.stopReason,
                promoted,
                promotedSubjectId,
                ...(promoteError ? { promoteError, promoteErrorCode } : {}),
                durationSec,
                revision: session.revision
            });

            return {
                found: true,
                stopped: true,
                sessionId: session.sessionId,
                status: 'stopped',
                reason: session.stopReason,
                revision: session.revision,
                promoted,
                promotedSubjectId,
                promotedProfileId,
                ...(promoteError ? { promoteError, promoteErrorCode } : {}),
                durationSec,
                stoppedAt: session.stoppedAt,
                webhookScheduled
            };
        })();

        try {
            return await session.stoppingPromise;
        } finally {
            session.stoppingPromise = null;
        }
    }

    async function stopSessionsByOperator(tenantId, operatorId, reason = 'operator_disabled') {
        const cleanTenant = tenantId !== undefined && tenantId !== null ? String(tenantId).trim() : '';
        const cleanOperator = operatorId !== undefined && operatorId !== null ? String(operatorId).trim() : '';
        if (!cleanOperator) {
            return { stoppedCount: 0, sessionIds: [] };
        }
        const cleanReason = String(reason || 'operator_disabled').trim().slice(0, 80) || 'operator_disabled';
        const matchingIds = [];
        for (const s of sessions.values()) {
            if (s.status !== 'running' && s.status !== 'stopping') continue;
            if (cleanTenant && cleanTenant !== '*' && s.tenantId !== cleanTenant) continue;
            if (s.operatorId !== cleanOperator) continue;
            matchingIds.push(s.sessionId);
        }
        if (matchingIds.length === 0) {
            return { stoppedCount: 0, sessionIds: [] };
        }
        await Promise.allSettled(
            matchingIds.map((id) => stopSession(id, { reason: cleanReason, closeCode: 4003 }))
        );
        return {
            stoppedCount: matchingIds.length,
            sessionIds: matchingIds
        };
    }

    function forceKickSession(sessionId, reason = 'force_kicked') {
        const session = sessions.get(String(sessionId || '').trim());
        if (!session || session.status !== 'running') return false;
        for (const tokHash of session.scopedTokenHashes) {
            scopedTokenIndex.delete(tokHash);
        }
        session.scopedTokenHashes.clear();
        closeSessionWebSockets(session, 4003, reason);
        emitAudit('cloud_baas.session.force_kicked', {
            sessionId: session.sessionId,
            tenantId: session.tenantId,
            reason
        });
        return true;
    }

    async function createOrReuseSession(body, s2sPrincipal) {
        const rawExecutionPolicy = body?.executionPolicy !== undefined && body?.executionPolicy !== null
            ? String(body.executionPolicy).trim().toLowerCase()
            : 'cloud_only';
        if (rawExecutionPolicy !== 'cloud_only') {
            throw Object.assign(new Error('Cloud BaaS strictly requires executionPolicy="cloud_only"'), {
                status: 403,
                code: 'cloud_only_policy'
            });
        }

        const rawRequestedTenant = typeof body?.tenantId === 'string' ? body.tenantId.trim() : '';
        if (rawRequestedTenant === '*') {
            throw Object.assign(new Error('tenantId cannot be literal wildcard "*"'), {
                status: 400,
                code: 'invalid_tenant_id'
            });
        }
        const resolvedTenantRaw = rawRequestedTenant
            || (s2sPrincipal.tenantId && s2sPrincipal.tenantId !== '*' ? s2sPrincipal.tenantId : cleanDefaultTenantId);
        const requestedTenantId = assertSafeId(resolvedTenantRaw, 'tenantId');
        if (s2sPrincipal.tenantId !== '*' && requestedTenantId !== s2sPrincipal.tenantId) {
            throw Object.assign(new Error('tenantId does not match authenticated S2S token'), {
                status: 403,
                code: 'tenant_mismatch'
            });
        }

        const rawSubjectId = typeof body?.subjectId === 'string' ? body.subjectId.trim() : '';
        let sessionMode;
        if (body?.sessionMode !== undefined && body?.sessionMode !== null && String(body.sessionMode).trim() !== '') {
            sessionMode = String(body.sessionMode).trim().toLowerCase();
            if (!VALID_SESSION_MODE_SET.has(sessionMode)) {
                throw Object.assign(
                    new Error(`Invalid sessionMode "${sessionMode}" (expected ephemeral | persistent)`),
                    { status: 400, code: 'invalid_session_mode' }
                );
            }
        } else {
            sessionMode = rawSubjectId ? 'persistent' : 'ephemeral';
        }

        if (sessionMode === 'persistent' && (!rawSubjectId || rawSubjectId.length > 160)) {
            throw Object.assign(new Error('subjectId is required for persistent sessions (1..160 chars)'), {
                status: 400,
                code: 'invalid_subject_id'
            });
        }
        const subjectId = rawSubjectId
            ? assertSafeId(rawSubjectId, 'subjectId')
            : `eph_${crypto.randomBytes(6).toString('hex')}`;
        const operatorId = String(body?.operatorId || 'operator').trim().slice(0, 128) || 'operator';
        const subjectLabel = String(
            body?.subjectLabel || (sessionMode === 'ephemeral' && !rawSubjectId ? '无痕浏览器' : subjectId)
        ).trim().slice(0, 160);

        const validatedStartUrl = validateStartUrl(body?.startUrl);
        const captureCallback = normalizeCaptureCallbackConfig(body?.captureCallback);
        const rawProxy = body?.proxy ?? body?.proxyOverride ?? null;
        const fingerprintPreset = (
            (body?.fingerprintPreset && typeof body.fingerprintPreset === 'object' && !Array.isArray(body.fingerprintPreset))
            || (typeof body?.fingerprintPreset === 'string' && body.fingerprintPreset.trim())
        )
            ? body.fingerprintPreset
            : null;
        const metadata = sanitizeMetadata(body?.metadata);
        const promoteOnClose = normalizePromoteOnCloseConfig(body?.promoteOnClose);

        const effectivePromoteTargetId = (sessionMode === 'ephemeral' && promoteOnClose && typeof promoteOnClose === 'object')
            ? (promoteOnClose.targetSubjectId || subjectId)
            : null;
        if (effectivePromoteTargetId) {
            const conflicting = findActiveSessionForEnvironment(requestedTenantId, effectivePromoteTargetId);
            if (conflicting) {
                throw Object.assign(new Error('Target promotion environment is already in use by an active session'), {
                    status: 409,
                    code: 'environment_in_use',
                    activeSessionId: conflicting.sessionId
                });
            }
        }

        let requestedMaxDurationSec = Number(body?.maxDurationSec ?? body?.ttlSec ?? effectiveDefaultMaxDuration);
        if (!Number.isFinite(requestedMaxDurationSec) || requestedMaxDurationSec <= 0) {
            requestedMaxDurationSec = effectiveDefaultMaxDuration;
        }
        const tenantCap = s2sPrincipal.maxDurationSec || effectiveDurationCap;
        let maxDurationSec = Math.max(
            30,
            Math.min(effectiveDurationCap, tenantCap, Math.floor(requestedMaxDurationSec))
        );

        const embed = Boolean(body?.embed);
        const webhookUrl = validateWebhookUrl(body?.webhookUrl, { allowPrivateHosts: allowPrivateWebhookHosts });
        const requestAncestors = parseFrameAncestorsAllowlist(body?.allowedFrameAncestors || []);
        const effectiveAncestors = parseFrameAncestorsAllowlist([
            ...normalizedGlobalAncestors,
            ...s2sPrincipal.allowedFrameAncestors,
            ...requestAncestors
        ]);

        // Run optional registered extension session hooks
        const sessionIdPreview = crypto.randomUUID();
        let policyDraft = {
            sessionId: sessionIdPreview,
            tenantId: requestedTenantId,
            productId: cleanProductId,
            sessionMode,
            subjectId,
            subjectLabel,
            operatorId,
            executionPolicy: 'cloud_only',
            maxDurationSec,
            embed
        };

        for (const hook of activePolicyHooks) {
            const updated = await hook(policyDraft, { s2sPrincipal, body });
            if (updated && typeof updated === 'object') {
                policyDraft = { ...policyDraft, ...updated, executionPolicy: 'cloud_only' };
            }
        }

        maxDurationSec = Math.max(
            30,
            Math.min(effectiveDurationCap, tenantCap, Math.floor(Number(policyDraft.maxDurationSec) || maxDurationSec))
        );

        // Check existing session for (tenantId, subjectId) — persistent sessions reuse/lease-lock;
        // ephemeral sessions always spawn fresh isolated incognito environments unless reuseExisting === true.
        const subjectKey = `${requestedTenantId}:${subjectId}`;
        const existingId = sessionMode === 'persistent' || body?.reuseExisting === true
            ? subjectIndex.get(subjectKey)
            : null;
        if (existingId) {
            const existing = sessions.get(existingId);
            if (existing && existing.status === 'running') {
                if (existing.operatorId !== operatorId && body?.forceTakeover !== true) {
                    throw Object.assign(new Error('Active cloud session already held by another operator'), {
                        status: 409,
                        code: 'session_lease_conflict',
                        holder: existing.operatorId
                    });
                }
                if (body?.reuseExisting !== false && existing.operatorId === operatorId) {
                    const ticketInfo = issueTicketForSession(existing, { embed });
                    return {
                        reused: true,
                        session: existing,
                        ...ticketInfo
                    };
                }
                await stopSession(existing.sessionId, { reason: 'session_takeover', closeCode: 4003 });
            }
        }

        const now = nowImpl();
        const expiresAtMs = now + (maxDurationSec * 1000);
        const sessionId = sessionIdPreview;
        const proxyRedacted = redactProxyForSummary(rawProxy);

        // Resolve tenant-isolated persistent profile directory and collision-free profileId
        let persistentProfilesDir = null;
        let profileId;
        if (sessionMode === 'persistent') {
            const resolved = activeStore.ensureTenantProfilesDir(requestedTenantId, subjectId);
            persistentProfilesDir = resolved.tenantProfilesDir;
            profileId = resolved.profileId;
        } else {
            profileId = resolveProfileKey(subjectId);
        }

        // Buffer any callbacks that fire during startSession / first-hop startUrl redirect
        // before sessions.set(sessionId, session) runs so early OAuth callbacks are never lost.
        const earlyCallbackQueue = [];
        let sessionRegistered = false;
        let sessionRef = null;
        const handleLaunchCallback = (payload) => {
            if (!sessionRegistered) {
                earlyCallbackQueue.push(payload);
                return { recorded: true, buffered: true, sessionId };
            }
            return recordSessionCallback(sessionId, payload);
        };

        const handlePromoteSnapshot = async (info = {}) => {
            const effectiveCfg = info.promoteConfig !== undefined
                ? info.promoteConfig
                : (sessionRef ? sessionRef.promoteOnClose : promoteOnClose);
            if (!effectiveCfg) return false;
            const cfgObj = typeof effectiveCfg === 'object' ? effectiveCfg : {};
            const effectiveCallbackCaptured = Boolean(info.callbackCaptured || sessionRef?.callbackCaptured);
            if (cfgObj.onlyOnCallback === true && !effectiveCallbackCaptured) {
                return false;
            }
            try {
                const targetSubjectId = assertSafeId(
                    String(cfgObj.subjectId || cfgObj.targetSubjectId || info.subjectId || sessionRef?.subjectId || subjectId),
                    'targetSubjectId'
                );
                const conflict = findActiveSessionForEnvironment(requestedTenantId, targetSubjectId, {
                    excludeSessionId: sessionId,
                    persistentOnly: true
                });
                if (conflict) {
                    throw Object.assign(new Error('Target promotion environment is currently occupied by an active session'), {
                        status: 409,
                        code: 'environment_in_use'
                    });
                }
                const targetLabel = cfgObj.subjectLabel || sessionRef?.subjectLabel || targetSubjectId;
                const mergedMeta = {
                    ...(sessionRef?.metadata || metadata || {}),
                    ...(cfgObj.metadata ? sanitizeMetadata(cfgObj.metadata) : {})
                };
                const elapsedSec = sessionRef
                    ? Math.max(0, Math.round((nowImpl() - sessionRef.createdAtMs) / 1000))
                    : 0;
                const promOut = activeStore.promoteProfileDir({
                    tenantId: requestedTenantId,
                    subjectId: targetSubjectId,
                    sourceDir: info.profileDir,
                    sourceProfileId: info.profileId || profileId,
                    subjectLabel: targetLabel,
                    specHash: info.specHash || null,
                    proxyRedacted,
                    fingerprintPreset,
                    metadata: mergedMeta,
                    operatorId,
                    sessionId,
                    durationSec: elapsedSec,
                    callbackCaptured: effectiveCallbackCaptured
                });
                if (sessionRef) {
                    sessionRef.lastPromoteResult = promOut;
                    sessionRef.lastPromoteError = null;
                }
                return promOut;
            } catch (err) {
                if (sessionRef) {
                    sessionRef.lastPromoteError = {
                        message: err?.message || 'promote_failed',
                        code: err?.code || null
                    };
                }
                throw err;
            }
        };

        // Reserve target persistent / promotion environment keys synchronously BEFORE any async startSession
        // to eliminate TOCTOU race conditions with concurrent POST /sessions or DELETE /environments/:subjectId.
        const reservedEnvKeys = [];
        if (sessionMode === 'persistent') {
            const conflict = findActiveSessionForEnvironment(requestedTenantId, subjectId, {
                excludeSessionId: sessionId
            });
            if (conflict) {
                throw Object.assign(new Error('Environment is currently in use or being promoted by another active session'), {
                    status: 409,
                    code: 'environment_in_use',
                    activeSessionId: conflict.sessionId
                });
            }
            pendingEnvironments.set(subjectKey, {
                sessionId,
                tenantId: requestedTenantId,
                subjectId,
                mode: 'persistent'
            });
            reservedEnvKeys.push(subjectKey);
        }
        if (effectivePromoteTargetId) {
            const promKey = `${requestedTenantId}:${effectivePromoteTargetId}`;
            const conflict = findActiveSessionForEnvironment(requestedTenantId, effectivePromoteTargetId, {
                excludeSessionId: sessionId
            });
            if (conflict) {
                for (const k of reservedEnvKeys) pendingEnvironments.delete(k);
                throw Object.assign(new Error('Target promotion environment is already in use by an active session'), {
                    status: 409,
                    code: 'environment_in_use',
                    activeSessionId: conflict.sessionId
                });
            }
            if (!pendingEnvironments.has(promKey)) {
                pendingEnvironments.set(promKey, {
                    sessionId,
                    tenantId: requestedTenantId,
                    subjectId: effectivePromoteTargetId,
                    mode: 'ephemeral_promote'
                });
                reservedEnvKeys.push(promKey);
            }
        }

        const launchSpec = {
            sessionId,
            tenantId: requestedTenantId,
            productId: cleanProductId,
            sessionMode,
            subjectId,
            subjectLabel,
            profileId,
            ...(persistentProfilesDir ? { profilesDir: persistentProfilesDir } : {}),
            operatorId,
            executionPolicy: 'cloud_only',
            startUrl: validatedStartUrl?.raw || null,
            proxy: rawProxy,
            proxyOverride: rawProxy,
            fingerprintPreset,
            captureCallback,
            promoteOnClose,
            getPromoteConfig: () => (sessionRef ? sessionRef.promoteOnClose : promoteOnClose),
            getCallbackCaptured: () => Boolean(sessionRef?.callbackCaptured),
            onPromoteSnapshot: handlePromoteSnapshot,
            width: Number(body?.width) || 1440,
            height: Number(body?.height) || 900,
            maxDurationSec,
            onCallbackCaptured: handleLaunchCallback
        };

        let streamHandle = null;
        let usedAdapter = false;
        let session = null;
        try {
            if (typeof sessionLauncher === 'function') {
                streamHandle = await sessionLauncher(launchSpec);
            } else if (adapter) {
                streamHandle = await adapter.startSession(launchSpec);
                usedAdapter = true;
            }

            session = {
                sessionId,
                tenantId: requestedTenantId,
                productId: cleanProductId,
                sessionMode,
                subjectId,
                subjectLabel,
                profileId,
                operatorId,
                executionPolicy: 'cloud_only',
                startUrlRedacted: validatedStartUrl?.redacted || null,
                captureCallback,
                callbackCaptured: false,
                callbackPayload: null,
                callbackAutoClosing: false,
                promoteOnClose,
                promoted: false,
                promotedSubjectId: null,
                promotedProfileId: null,
                promoteError: null,
                promoteErrorCode: null,
                lastPromoteResult: null,
                lastPromoteError: null,
                metadata,
                status: 'running',
                embed,
                allowedFrameAncestors: effectiveAncestors,
                proxyRedacted,
                exitSummary: streamHandle?.exitSummary || (proxyRedacted ? { proxy: proxyRedacted } : null),
                webhookUrl,
                webhookSecret: s2sPrincipal.webhookSecret || webhookSecret || null,
                createdAt: new Date(now).toISOString(),
                createdAtMs: now,
                expiresAt: new Date(expiresAtMs).toISOString(),
                expiresAtMs,
                maxDurationSec,
                stoppedAt: null,
                durationSec: null,
                stopReason: null,
                revision: null,
                activeTicketHash: null,
                scopedTokenHashes: new Set(),
                wsClients: new Set(),
                streamHandle,
                usedAdapter,
                expiryTimer: null,
                idleTimer: null,
                autoCloseTimer: null,
                stoppingPromise: null
            };
            sessionRef = session;

            session.expiryTimer = setTimeout(() => {
                stopSession(session.sessionId, { reason: 'session_expired', closeCode: 4003 }).catch(() => {});
            }, Math.max(50, expiresAtMs - now));
            session.expiryTimer.unref?.();

            sessions.set(sessionId, session);
            if (sessionMode === 'persistent') {
                subjectIndex.set(subjectKey, sessionId);
            }
            resetIdleTimer(session);
        } finally {
            for (const k of reservedEnvKeys) {
                const cur = pendingEnvironments.get(k);
                if (cur && cur.sessionId === sessionId) {
                    pendingEnvironments.delete(k);
                }
            }
        }

        try {
            activeStore.upsertSessionCreated({
                sessionId,
                tenantId: requestedTenantId,
                productId: cleanProductId,
                sessionMode,
                subjectId,
                subjectLabel,
                profileId,
                operatorId,
                startUrlRedacted: session.startUrlRedacted,
                proxyRedacted,
                status: 'running',
                promoteOnClose: Boolean(promoteOnClose),
                metadata,
                createdAt: session.createdAt,
                createdAtMs: now,
                expiresAt: session.expiresAt
            });
            if (sessionMode === 'persistent') {
                activeStore.upsertEnvironmentActive({
                    tenantId: requestedTenantId,
                    subjectId,
                    profileId,
                    subjectLabel,
                    sourceMode: 'persistent',
                    specHash: streamHandle?.specHash || streamHandle?.browserHandle?.specHash || null,
                    proxyRedacted,
                    fingerprintPreset,
                    metadata,
                    lastSessionId: sessionId,
                    lastOperatorId: operatorId,
                    nowIso: session.createdAt
                });
            }
        } catch {
            // ledger write error should not crash active session creation
        }

        sessionRegistered = true;
        if (earlyCallbackQueue.length > 0) {
            for (const earlyPayload of earlyCallbackQueue) {
                recordSessionCallback(sessionId, earlyPayload);
            }
            earlyCallbackQueue.length = 0;
        }

        const ticketInfo = issueTicketForSession(session, { embed });
        emitAudit('cloud_baas.session.created', {
            sessionId,
            tenantId: requestedTenantId,
            sessionMode,
            subjectId,
            operatorId,
            startUrl: session.startUrlRedacted,
            callbackCaptureEnabled: Boolean(captureCallback),
            embed,
            maxDurationSec
        });

        return {
            reused: false,
            session,
            ...ticketInfo
        };
    }

    async function handleHttpRequest(req, res, reqUrl) {
        const pathname = reqUrl.pathname;
        if (!pathname.startsWith('/api/cloud/v1/')) return false;

        // Validate Origin if browser-supplied (note: cross-site iframe sends Origin=<gateway-origin> + Sec-Fetch-Site=cross-site,
        // which is safe here because Cloud BaaS never authenticates via cookies!)
        const allAncestors = peekFrameAncestorsForRequest(reqUrl);
        if (!isBaasRequestOriginAllowed(req, allAncestors)) {
            sendBaasJson(res, 403, { error: 'Origin not allowed', code: 'origin_not_allowed' });
            return true;
        }

        // POST /api/cloud/v1/sessions/redeem  (one-time launchTicket -> single-session memory scopedToken)
        if (pathname === '/api/cloud/v1/sessions/redeem' && req.method === 'POST') {
            const body = await readBaasJsonBody(req);
            const rawTicket = typeof body?.ticket === 'string' ? body.ticket.trim() : '';
            if (!rawTicket || !rawTicket.startsWith(LAUNCH_TICKET_PREFIX)) {
                sendBaasJson(res, 401, { error: 'Invalid or missing launch ticket', code: 'ticket_invalid' });
                return true;
            }
            const ticketHash = sha256Hex(rawTicket);
            const tRec = tickets.get(ticketHash);
            if (!tRec) {
                sendBaasJson(res, 401, { error: 'Launch ticket not found', code: 'ticket_invalid' });
                return true;
            }
            const now = nowImpl();
            if (tRec.invalidated) {
                sendBaasJson(res, 410, { error: 'Launch ticket has been superseded', code: 'ticket_invalidated' });
                return true;
            }
            if (tRec.consumed) {
                sendBaasJson(res, 410, { error: 'Launch ticket has already been redeemed', code: 'ticket_already_used' });
                return true;
            }
            if (now >= tRec.expiresAtMs) {
                tRec.invalidated = true;
                sendBaasJson(res, 410, { error: 'Launch ticket has expired', code: 'ticket_expired' });
                return true;
            }

            // Atomic single-use consumption BEFORE any async work
            tRec.consumed = true;

            const session = sessions.get(tRec.sessionId);
            if (!session || session.status !== 'running' || now >= session.expiresAtMs) {
                sendBaasJson(res, 410, { error: 'Cloud session is no longer running', code: 'session_not_running' });
                return true;
            }

            const scopedToken = `${SCOPED_TOKEN_PREFIX}${crypto.randomBytes(24).toString('base64url')}`;
            const scopedHash = sha256Hex(scopedToken);
            const clientBinding = buildClientBinding(req, { trustProxy });
            scopedTokenIndex.set(scopedHash, {
                sessionId: session.sessionId,
                clientBinding,
                createdAtMs: now,
                expiresAtMs: session.expiresAtMs
            });
            session.scopedTokenHashes.add(scopedHash);

            emitAudit('cloud_baas.ticket.redeemed', {
                sessionId: session.sessionId,
                tenantId: session.tenantId,
                clientIp: clientBinding.ip
            });

            sendBaasJson(res, 200, {
                ok: true,
                scopedToken,
                sessionId: session.sessionId,
                tenantId: session.tenantId,
                productId: session.productId,
                sessionMode: session.sessionMode || 'persistent',
                subjectId: session.subjectId,
                subjectLabel: session.subjectLabel,
                startUrl: session.startUrlRedacted || null,
                callbackCaptureEnabled: Boolean(session.captureCallback),
                callbackCaptured: Boolean(session.callbackCaptured),
                callbackEvent: session.callbackPayload
                    ? redactCallbackForViewer(session.callbackPayload, {
                        autoClosing: Boolean(session.callbackAutoClosing)
                    })
                    : null,
                embed: Boolean(tRec.embed),
                allowedFrameAncestors: [...session.allowedFrameAncestors],
                expiresAt: session.expiresAt,
                remainingSec: Math.max(0, Math.ceil((session.expiresAtMs - now) / 1000)),
                wsPath: `/ws/cloud-vnc/${encodeURIComponent(session.sessionId)}`,
                wsProtocol: CLOUD_VNC_SUBPROTOCOL
            });
            return true;
        }

        // GET /api/cloud/v1/sessions  (S2S paginated & filtered session ledger)
        if (pathname === '/api/cloud/v1/sessions' && req.method === 'GET') {
            const principal = authenticateS2s(req);
            if (!principal) {
                sendBaasJson(res, 401, { error: 'Valid S2S Bearer token required', code: 's2s_auth_required' });
                return true;
            }
            if (!hasS2sScope(principal, ['sessions:read', 'sessions:write'])) {
                sendBaasJson(res, 403, { error: 'S2S token lacks sessions:read scope', code: 's2s_scope_denied' });
                return true;
            }
            const tenantFilter = resolveScopedTenantForQuery(principal, reqUrl);
            const sp = reqUrl.searchParams;
            const fromMs = parseQueryTimestampMs(sp.get('from'), 'from');
            const toMs = parseQueryTimestampMs(sp.get('to'), 'to');
            const result = activeStore.listSessions({
                tenantId: tenantFilter,
                subjectId: String(sp.get('subjectId') || '').trim() || null,
                operatorId: String(sp.get('operatorId') || '').trim() || null,
                status: String(sp.get('status') || '').trim() || null,
                sessionMode: String(sp.get('sessionMode') || '').trim() || null,
                callbackCaptured: parseOptionalBoolQuery(sp.get('callbackCaptured')),
                promoted: parseOptionalBoolQuery(sp.get('promoted')),
                fromMs,
                toMs,
                limit: sp.get('limit'),
                offset: sp.get('offset')
            });
            sendBaasJson(res, 200, { ok: true, ...result });
            return true;
        }

        // POST /api/cloud/v1/sessions  (S2S authenticated)
        if (pathname === '/api/cloud/v1/sessions' && req.method === 'POST') {
            const principal = authenticateS2s(req);
            if (!principal) {
                sendBaasJson(res, 401, { error: 'Valid S2S Bearer token required', code: 's2s_auth_required' });
                return true;
            }
            if (!principal.scopes.has('sessions:write')) {
                sendBaasJson(res, 403, { error: 'S2S token lacks sessions:write scope', code: 's2s_scope_denied' });
                return true;
            }
            const body = await readBaasJsonBody(req);
            const result = await createOrReuseSession(body, principal);
            sendBaasJson(res, result.reused ? 200 : 201, {
                ok: true,
                reused: result.reused,
                sessionId: result.session.sessionId,
                tenantId: result.session.tenantId,
                productId: result.session.productId,
                sessionMode: result.session.sessionMode || 'persistent',
                subjectId: result.session.subjectId,
                profileId: result.session.profileId || null,
                environmentPersisted: result.session.sessionMode === 'persistent',
                startUrl: result.session.startUrlRedacted || null,
                callbackCaptureEnabled: Boolean(result.session.captureCallback),
                promoteOnClose: Boolean(result.session.promoteOnClose),
                metadata: result.session.metadata || {},
                status: result.session.status,
                executionPolicy: 'cloud_only',
                launchTicket: result.launchTicket,
                viewerUrl: result.viewerUrl,
                ticketExpiresAt: result.ticketExpiresAt,
                expiresAt: result.session.expiresAt,
                embed: result.session.embed
            });
            return true;
        }

        // POST /api/cloud/v1/sessions/:id/promote  (S2S authenticated, bind running ephemeral session for persistence on close)
        const promoteMatch = /^\/api\/cloud\/v1\/sessions\/([^/]+)\/promote$/.exec(pathname);
        if (promoteMatch && req.method === 'POST') {
            const principal = authenticateS2s(req);
            if (!principal) {
                sendBaasJson(res, 401, { error: 'Valid S2S Bearer token required', code: 's2s_auth_required' });
                return true;
            }
            if (!principal.scopes.has('sessions:write')) {
                sendBaasJson(res, 403, { error: 'S2S token lacks sessions:write scope', code: 's2s_scope_denied' });
                return true;
            }
            let sessionId;
            try {
                sessionId = decodeURIComponent(promoteMatch[1]);
            } catch {
                sendBaasJson(res, 400, { error: 'Invalid sessionId encoding', code: 'invalid_session_id' });
                return true;
            }
            const session = sessions.get(sessionId);
            if (!session) {
                sendBaasJson(res, 404, { error: 'Cloud session not found', code: 'session_not_found' });
                return true;
            }
            if (principal.tenantId !== '*' && session.tenantId !== principal.tenantId) {
                sendBaasJson(res, 403, { error: 'Cross-tenant session access denied', code: 'tenant_mismatch' });
                return true;
            }
            if (session.status !== 'running' || session.sessionMode !== 'ephemeral') {
                sendBaasJson(res, 409, {
                    error: 'Only running ephemeral sessions can be marked for promotion',
                    code: 'session_not_promotable'
                });
                return true;
            }
            const body = await readBaasJsonBody(req);
            const rawTarget = body?.subjectId ?? body?.targetSubjectId ?? '';
            const targetSubjectId = assertSafeId(String(rawTarget), 'subjectId');
            const conflicting = findActiveSessionForEnvironment(session.tenantId, targetSubjectId, {
                excludeSessionId: session.sessionId
            });
            if (conflicting) {
                sendBaasJson(res, 409, {
                    error: 'Target environment is currently occupied by another active session',
                    code: 'environment_in_use',
                    activeSessionId: conflicting.sessionId
                });
                return true;
            }
            const targetSubjectLabel = typeof body?.subjectLabel === 'string' && body.subjectLabel.trim()
                ? body.subjectLabel.trim().slice(0, 160)
                : targetSubjectId;
            const promoteMeta = body?.metadata !== undefined && body?.metadata !== null
                ? sanitizeMetadata(body.metadata)
                : null;
            const targetProfileId = resolveProfileKey(targetSubjectId);
            session.promoteOnClose = {
                enabled: true,
                subjectId: targetSubjectId,
                targetSubjectId,
                subjectLabel: targetSubjectLabel,
                metadata: promoteMeta,
                onlyOnCallback: Boolean(body?.onlyOnCallback)
            };
            try {
                activeStore.markSessionPromoteTarget(session.sessionId, session.promoteOnClose);
            } catch {}
            emitAudit('cloud_baas.session.promote_scheduled', {
                sessionId: session.sessionId,
                tenantId: session.tenantId,
                targetSubjectId,
                targetProfileId,
                onlyOnCallback: Boolean(body?.onlyOnCallback)
            });
            sendBaasJson(res, 200, {
                ok: true,
                sessionId: session.sessionId,
                promoteTarget: {
                    subjectId: targetSubjectId,
                    profileId: targetProfileId,
                    subjectLabel: targetSubjectLabel,
                    onlyOnCallback: Boolean(body?.onlyOnCallback)
                }
            });
            return true;
        }

        // POST /api/cloud/v1/sessions/:id/ticket  (S2S authenticated, immediately invalidates old ticket)
        const ticketMatch = /^\/api\/cloud\/v1\/sessions\/([^/]+)\/ticket$/.exec(pathname);
        if (ticketMatch && req.method === 'POST') {
            const principal = authenticateS2s(req);
            if (!principal) {
                sendBaasJson(res, 401, { error: 'Valid S2S Bearer token required', code: 's2s_auth_required' });
                return true;
            }
            if (!principal.scopes.has('tickets:write') && !principal.scopes.has('sessions:write')) {
                sendBaasJson(res, 403, { error: 'S2S token lacks tickets:write scope', code: 's2s_scope_denied' });
                return true;
            }
            let sessionId;
            try {
                sessionId = decodeURIComponent(ticketMatch[1]);
            } catch {
                sendBaasJson(res, 400, { error: 'Invalid sessionId encoding', code: 'invalid_session_id' });
                return true;
            }
            const session = sessions.get(sessionId);
            if (!session) {
                sendBaasJson(res, 404, { error: 'Cloud session not found', code: 'session_not_found' });
                return true;
            }
            if (principal.tenantId !== '*' && session.tenantId !== principal.tenantId) {
                sendBaasJson(res, 403, { error: 'Cross-tenant session access denied', code: 'tenant_mismatch' });
                return true;
            }
            if (session.status !== 'running' || nowImpl() >= session.expiresAtMs) {
                sendBaasJson(res, 409, { error: 'Cloud session is not running', code: 'session_not_running' });
                return true;
            }
            const body = await readBaasJsonBody(req).catch(() => ({}));
            const embed = body?.embed !== undefined ? Boolean(body.embed) : session.embed;
            const ticketInfo = issueTicketForSession(session, { embed });
            sendBaasJson(res, 200, {
                ok: true,
                sessionId: session.sessionId,
                launchTicket: ticketInfo.launchTicket,
                viewerUrl: ticketInfo.viewerUrl,
                ticketExpiresAt: ticketInfo.ticketExpiresAt,
                expiresAt: session.expiresAt
            });
            return true;
        }

        // GET / DELETE /api/cloud/v1/sessions/:id  (S2S token OR matching single-session scopedToken)
        const sessionMatch = /^\/api\/cloud\/v1\/sessions\/([^/]+)$/.exec(pathname);
        if (sessionMatch && (req.method === 'GET' || req.method === 'DELETE')) {
            let sessionId;
            try {
                sessionId = decodeURIComponent(sessionMatch[1]);
            } catch {
                sendBaasJson(res, 400, { error: 'Invalid sessionId encoding', code: 'invalid_session_id' });
                return true;
            }

            const bearer = extractBearerToken(req);
            let session = null;
            let historicalSession = null;
            let isS2sCaller = false;
            let s2sPrincipal = null;
            if (bearer.startsWith(S2S_TOKEN_PREFIX)) {
                isS2sCaller = true;
                const principal = authenticateS2s(req);
                if (!principal) {
                    sendBaasJson(res, 401, { error: 'Invalid S2S token', code: 's2s_auth_required' });
                    return true;
                }
                s2sPrincipal = principal;
                const requiredScope = req.method === 'DELETE' ? 'sessions:delete' : 'sessions:read';
                if (!principal.scopes.has(requiredScope) && !principal.scopes.has('sessions:write')) {
                    sendBaasJson(res, 403, { error: `S2S token lacks ${requiredScope} scope`, code: 's2s_scope_denied' });
                    return true;
                }
                session = sessions.get(sessionId) || null;
                if (!session && req.method === 'GET') {
                    historicalSession = activeStore.getSessionRecord(sessionId);
                }
                if (!session && !historicalSession) {
                    sendBaasJson(res, 404, { error: 'Cloud session not found', code: 'session_not_found' });
                    return true;
                }
                const ownerTenant = session ? session.tenantId : historicalSession.tenantId;
                if (principal.tenantId !== '*' && ownerTenant !== principal.tenantId) {
                    sendBaasJson(res, 403, { error: 'Cross-tenant session access denied', code: 'tenant_mismatch' });
                    return true;
                }
            } else if (bearer.startsWith(SCOPED_TOKEN_PREFIX)) {
                const check = verifyScopedToken(bearer, sessionId, req);
                if (!check.ok) {
                    sendBaasJson(res, check.status, { error: check.error, code: check.code });
                    return true;
                }
                session = check.session;
            } else {
                sendBaasJson(res, 401, { error: 'Bearer S2S token or scopedToken required', code: 'auth_required' });
                return true;
            }

            if (req.method === 'GET') {
                sendBaasJson(res, 200, {
                    ok: true,
                    session: session
                        ? serializeSessionSummary(session, { includeSensitiveCallback: isS2sCaller })
                        : historicalSession
                });
                return true;
            }

            const body = await readBaasJsonBody(req).catch(() => ({}));
            if (isS2sCaller && body && Object.prototype.hasOwnProperty.call(body, 'promoteOnClose')) {
                if (!s2sPrincipal?.scopes?.has('sessions:write')) {
                    sendBaasJson(res, 403, {
                        error: 'S2S token lacks sessions:write scope required to set promoteOnClose',
                        code: 's2s_scope_denied'
                    });
                    return true;
                }
                if (session.status === 'running' && session.sessionMode === 'ephemeral') {
                    const nextPromote = normalizePromoteOnCloseConfig(body.promoteOnClose);
                    const nextPromoteTarget = (nextPromote && typeof nextPromote === 'object')
                        ? (nextPromote.targetSubjectId || session.subjectId)
                        : null;
                    if (nextPromoteTarget) {
                        const conflict = findActiveSessionForEnvironment(session.tenantId, nextPromoteTarget, {
                            excludeSessionId: session.sessionId
                        });
                        if (conflict) {
                            sendBaasJson(res, 409, {
                                error: 'Target promotion environment is already in use by an active session',
                                code: 'environment_in_use',
                                activeSessionId: conflict.sessionId
                            });
                            return true;
                        }
                    }
                    session.promoteOnClose = nextPromote;
                    try {
                        activeStore.markSessionPromoteTarget(session.sessionId, nextPromote);
                    } catch {}
                }
            }

            const rawReason = (typeof body?.reason === 'string' && body.reason.trim())
                ? body.reason.trim()
                : String(reqUrl.searchParams.get('reason') || '').trim();
            const reason = rawReason
                ? rawReason.slice(0, 80)
                : 'client_requested_stop';
            const stopOut = await stopSession(session.sessionId, { reason, closeCode: 4003 });
            sendBaasJson(res, 200, {
                ok: true,
                ...stopOut
            });
            return true;
        }

        // GET /api/cloud/v1/environments  (S2S paginated list of cloud persistent environments)
        if (pathname === '/api/cloud/v1/environments' && req.method === 'GET') {
            const principal = authenticateS2s(req);
            if (!principal) {
                sendBaasJson(res, 401, { error: 'Valid S2S Bearer token required', code: 's2s_auth_required' });
                return true;
            }
            if (!hasS2sScope(principal, ['environments:read', 'sessions:read', 'sessions:write'])) {
                sendBaasJson(res, 403, { error: 'S2S token lacks environments:read scope', code: 's2s_scope_denied' });
                return true;
            }
            const tenantFilter = resolveScopedTenantForQuery(principal, reqUrl);
            const sp = reqUrl.searchParams;
            const listRes = activeStore.listEnvironments({
                tenantId: tenantFilter,
                subjectId: String(sp.get('subjectId') || '').trim() || null,
                operatorId: String(sp.get('operatorId') || '').trim() || null,
                includeDeleted: parseOptionalBoolQuery(sp.get('includeDeleted')) === true,
                search: String(sp.get('search') || '').trim(),
                limit: sp.get('limit'),
                offset: sp.get('offset')
            });
            const enrichedItems = listRes.items.map((env) => {
                const active = findActiveSessionForEnvironment(env.tenantId, env.subjectId, { persistentOnly: true });
                return {
                    ...env,
                    isRunning: Boolean(active),
                    activeSessionId: active ? active.sessionId : null
                };
            });
            sendBaasJson(res, 200, {
                ok: true,
                items: enrichedItems,
                total: listRes.total,
                limit: listRes.limit,
                offset: listRes.offset
            });
            return true;
        }

        // GET / DELETE /api/cloud/v1/environments/:subjectId  (S2S inspect or delete persistent environment)
        const envMatch = /^\/api\/cloud\/v1\/environments\/([^/]+)$/.exec(pathname);
        if (envMatch && (req.method === 'GET' || req.method === 'DELETE')) {
            const principal = authenticateS2s(req);
            if (!principal) {
                sendBaasJson(res, 401, { error: 'Valid S2S Bearer token required', code: 's2s_auth_required' });
                return true;
            }
            const requiredScopes = req.method === 'DELETE'
                ? ['environments:delete', 'sessions:delete', 'sessions:write']
                : ['environments:read', 'sessions:read', 'sessions:write'];
            if (!hasS2sScope(principal, requiredScopes)) {
                sendBaasJson(res, 403, { error: `S2S token lacks ${requiredScopes[0]} scope`, code: 's2s_scope_denied' });
                return true;
            }
            let rawSubject;
            try {
                rawSubject = decodeURIComponent(envMatch[1]);
            } catch {
                sendBaasJson(res, 400, { error: 'Invalid subjectId encoding', code: 'invalid_identifier' });
                return true;
            }
            const subjectId = assertSafeId(rawSubject, 'subjectId');
            const tenantFilter = resolveScopedTenantForQuery(principal, reqUrl);
            const effectiveTenant = tenantFilter === '*' ? cleanDefaultTenantId : tenantFilter;

            if (req.method === 'GET') {
                const env = activeStore.getEnvironment(effectiveTenant, subjectId);
                if (!env) {
                    sendBaasJson(res, 404, { error: 'Cloud environment not found', code: 'environment_not_found' });
                    return true;
                }
                const storage = activeStore.inspectEnvironmentStorage(effectiveTenant, subjectId);
                const active = findActiveSessionForEnvironment(effectiveTenant, subjectId, { persistentOnly: true });
                sendBaasJson(res, 200, {
                    ok: true,
                    environment: {
                        ...env,
                        storage,
                        isRunning: Boolean(active),
                        activeSessionId: active ? active.sessionId : null
                    }
                });
                return true;
            }

            // DELETE /api/cloud/v1/environments/:subjectId
            const active = findActiveSessionForEnvironment(effectiveTenant, subjectId);
            if (active) {
                sendBaasJson(res, 409, {
                    error: 'Cloud environment is currently in use by an active session',
                    code: 'environment_in_use',
                    activeSessionId: active.sessionId
                });
                return true;
            }
            const existingEnv = activeStore.getEnvironment(effectiveTenant, subjectId);
            const storageInfo = activeStore.inspectEnvironmentStorage(effectiveTenant, subjectId);
            if (!existingEnv && !storageInfo.exists) {
                sendBaasJson(res, 404, { error: 'Cloud environment not found', code: 'environment_not_found' });
                return true;
            }
            const delOut = activeStore.deleteEnvironmentStorage(effectiveTenant, subjectId);
            emitAudit('cloud_baas.environment.deleted', {
                tenantId: effectiveTenant,
                subjectId,
                removedStorage: delOut.removedStorage
            });
            sendBaasJson(res, 200, {
                ok: true,
                tenantId: effectiveTenant,
                subjectId,
                deleted: delOut.deleted,
                removedStorage: delOut.removedStorage
            });
            return true;
        }

        // GET /api/cloud/v1/stats  (S2S tenant-scoped ledger & environment statistics)
        if (pathname === '/api/cloud/v1/stats' && req.method === 'GET') {
            const principal = authenticateS2s(req);
            if (!principal) {
                sendBaasJson(res, 401, { error: 'Valid S2S Bearer token required', code: 's2s_auth_required' });
                return true;
            }
            if (!hasS2sScope(principal, ['stats:read', 'sessions:read', 'sessions:write'])) {
                sendBaasJson(res, 403, { error: 'S2S token lacks stats:read scope', code: 's2s_scope_denied' });
                return true;
            }
            const tenantFilter = resolveScopedTenantForQuery(principal, reqUrl);
            const sp = reqUrl.searchParams;
            const fromMs = parseQueryTimestampMs(sp.get('from'), 'from');
            const toMs = parseQueryTimestampMs(sp.get('to'), 'to');
            const stats = activeStore.getStats({
                tenantId: tenantFilter,
                operatorId: String(sp.get('operatorId') || '').trim() || null,
                fromMs,
                toMs
            });
            sendBaasJson(res, 200, {
                ok: true,
                tenantId: tenantFilter,
                stats
            });
            return true;
        }

        sendBaasJson(res, 404, { error: 'Not Found', code: 'cloud_baas_route_not_found' });
        return true;
    }

    async function handleCloudVncUpgrade(req, socket, head) {
        const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
        const match = /^\/ws\/cloud-vnc\/([^/]+)$/.exec(reqUrl.pathname);
        if (!match) return false;

        let sessionId;
        try {
            sessionId = decodeURIComponent(match[1]);
        } catch {
            socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }

        const session = sessions.get(sessionId);
        const allowedOrigins = session
            ? [...normalizedGlobalAncestors, ...session.allowedFrameAncestors]
            : normalizedGlobalAncestors;
        if (!isBaasRequestOriginAllowed(req, allowedOrigins)) {
            socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }

        const { hasVncProtocol, scopedToken } = parseWebSocketSubprotocols(req);
        if (!hasVncProtocol || !scopedToken) {
            socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }

        const tokenCheck = verifyScopedToken(scopedToken, sessionId, req);
        if (!tokenCheck.ok) {
            const statusText = tokenCheck.status === 403 ? '403 Forbidden' : '401 Unauthorized';
            socket.write(`HTTP/1.1 ${statusText}\r\nConnection: close\r\n\r\n`);
            socket.destroy();
            return true;
        }

        const activeSession = tokenCheck.session;
        if (activeSession.status !== 'running' || nowImpl() >= activeSession.expiresAtMs) {
            socket.write('HTTP/1.1 409 Conflict\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }

        const wss = await getCloudWss();
        if (!wss) {
            socket.write('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n');
            socket.destroy();
            return true;
        }

        wss.handleUpgrade(req, socket, head, async (ws) => {
            try { ws._socket?.setNoDelay?.(true); } catch {}
            if (activeSession.status !== 'running') {
                try { ws.close(4003, 'session_not_running'); } catch {}
                return;
            }
            if (activeSession.idleTimer) {
                clearTimeout(activeSession.idleTimer);
                activeSession.idleTimer = null;
            }

            let wsAlive = true;
            ws.on('pong', () => {
                wsAlive = true;
            });

            const heartbeatTimer = setInterval(() => {
                if (ws.readyState !== ws.OPEN) return;
                if (!wsAlive) {
                    try { ws.terminate(); } catch {}
                    return;
                }
                wsAlive = false;
                try { ws.ping(); } catch {}
            }, WS_HEARTBEAT_INTERVAL_MS);
            heartbeatTimer.unref?.();

            const clientEntry = {
                ws,
                rfbSocket: null,
                attachedAt: new Date(nowImpl()).toISOString(),
                cleanup: () => {
                    clearInterval(heartbeatTimer);
                }
            };
            activeSession.wsClients.add(clientEntry);

            const detachClient = () => {
                clearInterval(heartbeatTimer);
                activeSession.wsClients.delete(clientEntry);
                if (clientEntry.rfbSocket && !clientEntry.rfbSocket.destroyed) {
                    try { clientEntry.rfbSocket.destroy(); } catch {}
                }
                resetIdleTimer(activeSession);
            };
            ws.once('close', detachClient);
            ws.on('error', detachClient);

            try {
                if (activeSession.usedAdapter && adapter && typeof adapter.attachRfbStream === 'function') {
                    const attached = await adapter.attachRfbStream(activeSession.sessionId, ws, {
                        sessionId: activeSession.sessionId,
                        tenantId: activeSession.tenantId
                    });
                    if (!attached) {
                        detachClient();
                        try { ws.close(4003, 'session_not_running'); } catch {}
                    }
                    return;
                }

                const handle = activeSession.streamHandle;
                const endpoint = handle?.endpoint
                    || (handle?.rfbUnixPath ? { path: handle.rfbUnixPath } : null)
                    || (handle?.rfbPort ? { host: '127.0.0.1', port: handle.rfbPort } : null);
                if (!endpoint) {
                    detachClient();
                    try { ws.close(1011, 'rfb_endpoint_unavailable'); } catch {}
                    return;
                }

                const rfbSock = endpoint.path
                    ? net.createConnection({ path: endpoint.path })
                    : net.createConnection({ host: endpoint.host || '127.0.0.1', port: endpoint.port, noDelay: true });
                try { rfbSock.setNoDelay?.(true); } catch {}
                clientEntry.rfbSocket = rfbSock;

                let rfbPaused = false;
                let wsPaused = false;

                rfbSock.on('data', (chunk) => {
                    if (ws.readyState !== ws.OPEN) return;
                    if (ws.bufferedAmount > WS_HIGH_WATERMARK && !rfbPaused) {
                        rfbPaused = true;
                        rfbSock.pause();
                    }
                    ws.send(chunk, { binary: true }, () => {
                        if (rfbPaused && ws.bufferedAmount < WS_LOW_WATERMARK && !rfbSock.destroyed) {
                            rfbPaused = false;
                            rfbSock.resume();
                        }
                    });
                });
                rfbSock.on('error', () => {
                    detachClient();
                    try { ws.close(1011, 'rfb_backend_error'); } catch {}
                });
                rfbSock.on('close', () => {
                    detachClient();
                    try { ws.close(1000, 'rfb_closed'); } catch {}
                });
                ws.on('message', (data) => {
                    if (rfbSock.destroyed) return;
                    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
                    const ok = rfbSock.write(buf);
                    if (!ok && !wsPaused) {
                        wsPaused = true;
                        try { ws.pause?.(); } catch {}
                        rfbSock.once('drain', () => {
                            wsPaused = false;
                            if (ws.readyState === ws.OPEN) {
                                try { ws.resume?.(); } catch {}
                            }
                        });
                    }
                });
            } catch {
                detachClient();
                try { ws.close(1011, 'rfb_attach_failed'); } catch {}
            }
        });
        return true;
    }

    function getActiveSessionCount() {
        let count = 0;
        for (const s of sessions.values()) {
            if (s.status === 'running') count += 1;
        }
        return count;
    }

    function getSessionSummary(sessionId, { includeSensitiveCallback = false } = {}) {
        const s = sessions.get(String(sessionId || '').trim());
        return s ? serializeSessionSummary(s, { includeSensitiveCallback }) : null;
    }

    function isOriginAllowed(req, extraAllowedOrigins = []) {
        const merged = [...normalizedGlobalAncestors];
        for (const entry of s2sEntries) {
            if (entry.allowedFrameAncestors.length > 0) {
                merged.push(...entry.allowedFrameAncestors);
            }
        }
        if (Array.isArray(extraAllowedOrigins) && extraAllowedOrigins.length > 0) {
            merged.push(...extraAllowedOrigins);
        }
        return isBaasRequestOriginAllowed(req, merged);
    }

    function getActiveSessionForEnvironment(tenantId, subjectId, opts = {}) {
        const active = findActiveSessionForEnvironment(tenantId, subjectId, opts);
        if (!active) return null;
        if (active.pending) {
            return {
                sessionId: active.sessionId,
                tenantId: active.tenantId,
                subjectId: active.subjectId,
                status: 'starting',
                pending: true
            };
        }
        return serializeSessionSummary(active, { includeSensitiveCallback: false });
    }

    async function createSessionInternal(body = {}, virtualPrincipal = {}) {
        const vp = (virtualPrincipal && typeof virtualPrincipal === 'object') ? virtualPrincipal : {};
        const rawVpTenant = typeof vp.tenantId === 'string' && vp.tenantId.trim()
            ? vp.tenantId.trim()
            : (typeof body?.tenantId === 'string' && body.tenantId.trim() && body.tenantId.trim() !== '*'
                ? body.tenantId.trim()
                : cleanDefaultTenantId);
        const normalizedPrincipal = {
            id: String(vp.id || 'internal-plugin').trim() || 'internal-plugin',
            tenantId: rawVpTenant === '*' ? '*' : assertSafeId(rawVpTenant, 'tenantId'),
            productId: vp.productId ? String(vp.productId).trim() : cleanProductId,
            scopes: vp.scopes instanceof Set
                ? vp.scopes
                : new Set(Array.isArray(vp.scopes) && vp.scopes.length > 0
                    ? vp.scopes.map((s) => String(s).trim()).filter(Boolean)
                    : [
                        'sessions:write',
                        'sessions:read',
                        'sessions:delete',
                        'tickets:write',
                        'environments:read',
                        'environments:delete',
                        'stats:read'
                    ]),
            allowedFrameAncestors: parseFrameAncestorsAllowlist(vp.allowedFrameAncestors || []),
            maxDurationSec: Number.isFinite(Number(vp.maxDurationSec)) && Number(vp.maxDurationSec) > 0
                ? Math.min(MAX_ALLOWED_DURATION_SEC, Math.floor(Number(vp.maxDurationSec)))
                : null,
            webhookSecret: typeof vp.webhookSecret === 'string' && vp.webhookSecret.trim()
                ? vp.webhookSecret.trim()
                : null
        };
        const out = await createOrReuseSession(body, normalizedPrincipal);
        return {
            reused: Boolean(out.reused),
            session: serializeSessionSummary(out.session, { includeSensitiveCallback: true }),
            sessionId: out.session.sessionId,
            tenantId: out.session.tenantId,
            productId: out.session.productId,
            sessionMode: out.session.sessionMode || 'persistent',
            subjectId: out.session.subjectId,
            subjectLabel: out.session.subjectLabel,
            profileId: out.session.profileId || null,
            operatorId: out.session.operatorId,
            status: out.session.status,
            expiresAt: out.session.expiresAt,
            launchTicket: out.launchTicket,
            ticketExpiresAt: out.ticketExpiresAt,
            viewerUrl: out.viewerUrl
        };
    }

    async function waitForPendingWebhooks() {
        if (pendingWebhooks.size > 0) {
            await Promise.allSettled([...pendingWebhooks]);
        }
    }

    async function close() {
        if (closed) return;
        closed = true;
        const ids = [...sessions.keys()];
        await Promise.allSettled(ids.map((id) => stopSession(id, { reason: 'gateway_shutdown', closeCode: 4003 })));
        await waitForPendingWebhooks();
        if (adapter && typeof adapter.shutdownAll === 'function') {
            await adapter.shutdownAll('gateway_shutdown');
        }
        tickets.clear();
        scopedTokenIndex.clear();
        if (ownsStore && activeStore && typeof activeStore.close === 'function') {
            activeStore.close();
        }
    }

    return {
        productId: cleanProductId,
        hasDefaultEphemeralLauncher: defaultLauncherUsed,
        adapter,
        store: activeStore,
        usedDisplays: usedDisplays instanceof Set ? usedDisplays : null,
        addPolicyHook,
        addS2sToken,
        authenticateS2s,
        isOriginAllowed,
        createSessionInternal,
        findActiveSessionForEnvironment: getActiveSessionForEnvironment,
        getActiveSessionForEnvironment,
        handleHttpRequest,
        handleCloudVncUpgrade,
        recordSessionCallback,
        stopSession,
        stopSessionsByOperator,
        forceKickSession,
        peekFrameAncestorsForRequest,
        getActiveSessionCount,
        getSessionSummary,
        waitForPendingWebhooks,
        close
    };
}

// ---------------------------------------------------------------------------
// Standalone Public Cloud BaaS Gateway Server Kernel
// Used by ops/cloud-server/promo-gateway.mjs & ops/cloud-server/cloud-baas-gateway.mjs.
// Physically contains zero Admin / Vault / Sync / Local-Profile routes or dependencies.
// ---------------------------------------------------------------------------

function resolveReleaseVersion(baseDir = CLOUD_SERVER_DIR) {
    const envVer = String(process.env.CLOUD_VERSION || '').trim();
    if (envVer) return envVer;
    const candidates = [
        path.resolve(baseDir, '..', '.release-meta.json'),
        path.resolve(baseDir, '.release-meta.json'),
        path.resolve(baseDir, '..', 'VERSION'),
        path.resolve(baseDir, '..', '..', 'VERSION')
    ];
    for (const filePath of candidates) {
        if (!fs.existsSync(filePath)) continue;
        try {
            const raw = fs.readFileSync(filePath, 'utf8').trim();
            if (filePath.endsWith('.json')) {
                const parsed = JSON.parse(raw);
                const ver = String(parsed?.productVersion || parsed?.version || parsed?.coreVersion || '').trim();
                if (ver) return ver;
            } else if (raw) {
                return raw.split(/\r?\n/)[0].trim();
            }
        } catch {
            // continue
        }
    }
    return '1.0.0';
}

function resolveDefaultPluginRoots(explicitPluginDirs = null) {
    if (Array.isArray(explicitPluginDirs) && explicitPluginDirs.length > 0) {
        return explicitPluginDirs.map((d) => path.resolve(String(d)));
    }
    const envDirsRaw = String(process.env.CAMOUFOX_CLOUD_PLUGIN_DIRS || '').trim();
    if (envDirsRaw) {
        return envDirsRaw
            .split(path.delimiter)
            .flatMap((part) => part.split(','))
            .map((s) => s.trim())
            .filter(Boolean)
            .map((p) => path.resolve(p));
    }
    const dirName = String(process.env.CAMOUFOX_PLUGIN_ROOT_DIR || DEFAULT_PLUGIN_DIR_NAME).trim() || DEFAULT_PLUGIN_DIR_NAME;
    const bases = [
        path.resolve(CLOUD_SERVER_DIR, '..'),
        path.resolve(CLOUD_SERVER_DIR, '..', '..'),
        path.resolve(CLOUD_SERVER_DIR, '..', 'shared'),
        path.resolve(CLOUD_SERVER_DIR, '..', '..', 'shared')
    ];
    const roots = [];
    const seen = new Set();
    for (const base of bases) {
        const candidate = path.join(base, dirName);
        if (!seen.has(candidate)) {
            seen.add(candidate);
            roots.push(candidate);
        }
    }
    return roots;
}

async function discoverPublicBaasPlugins(roots, { allowedExtensions = null, disabledExtensions = new Set() } = {}) {
    const allowSet = Array.isArray(allowedExtensions)
        ? new Set(allowedExtensions.map((s) => String(s || '').trim().toLowerCase()).filter(Boolean))
        : null;
    if (allowSet && allowSet.size === 0) return [];
    const loaded = [];
    const seenIds = new Set();
    for (const root of roots) {
        if (!root || !fs.existsSync(root)) continue;
        let entries;
        try {
            entries = fs.readdirSync(root, { withFileTypes: true });
        } catch {
            continue;
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const ent of entries) {
            if (!ent.isDirectory()) continue;
            const dirId = ent.name.toLowerCase();
            if (disabledExtensions.has(dirId)) continue;
            if (allowSet && !allowSet.has(dirId)) continue;
            const entryFile = path.join(root, ent.name, 'cloud-plugin.mjs');
            if (!fs.existsSync(entryFile)) continue;
            try {
                const mod = await import(pathToFileURL(entryFile).href);
                const plugin = mod?.cloudPlugin
                    || mod?.default
                    || (typeof mod?.createCloudPlugin === 'function' ? mod.createCloudPlugin() : null);
                if (!plugin || typeof plugin !== 'object' || !plugin.id) continue;
                const pid = String(plugin.id).trim().toLowerCase();
                if (!pid || disabledExtensions.has(pid) || seenIds.has(pid)) continue;
                if (allowSet && !allowSet.has(pid)) continue;
                if (Array.isArray(plugin.allowedModes) && plugin.allowedModes.length > 0 && !plugin.allowedModes.includes('public_baas')) {
                    continue;
                }
                seenIds.add(pid);
                loaded.push(plugin);
            } catch {
                // Optional plugin load failure never crashes cold start
            }
        }
    }
    return loaded;
}

function servePublicStaticFile(req, res, baseDir, relPath, { csp = null, omitXFrameOptions = false, cacheControl = null } = {}) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
        sendBaasJson(res, 405, { error: 'Method Not Allowed' });
        return;
    }
    const safeRel = String(relPath || '').replace(/^\/+/, '');
    const resolved = path.resolve(baseDir, safeRel);
    const rootResolved = path.resolve(baseDir);
    if (!resolved.startsWith(rootResolved + path.sep) && resolved !== rootResolved) {
        sendBaasJson(res, 403, { error: 'Forbidden' });
        return;
    }
    let stat;
    try {
        stat = fs.statSync(resolved);
    } catch {
        sendBaasJson(res, 404, { error: 'Not Found' });
        return;
    }
    if (stat.isDirectory()) {
        sendBaasJson(res, 404, { error: 'Not Found' });
        return;
    }
    const ext = path.extname(resolved).toLowerCase();
    const headers = {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Content-Length': String(stat.size),
        'Cache-Control': cacheControl || ((ext === '.html' || ext === '.mjs') ? 'no-cache' : 'public, max-age=3600'),
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer'
    };
    if (!omitXFrameOptions) {
        headers['X-Frame-Options'] = 'SAMEORIGIN';
    }
    if (ext === '.html') {
        headers['Content-Security-Policy'] = csp || buildNonViewerHtmlCspHeader();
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

export function parsePublicGatewayCliArgs(argv = process.argv.slice(2), { defaultPort = 8450 } = {}) {
    const opts = {
        host: process.env.CLOUD_HOST || '127.0.0.1',
        port: Number(process.env.CLOUD_PORT || defaultPort),
        dataDir: process.env.CLOUD_DATA_DIR || '',
        noTls: false,
        tlsCertPath: process.env.CLOUD_TLS_CERT || '',
        tlsKeyPath: process.env.CLOUD_TLS_KEY || '',
        webDistDir: process.env.CLOUD_WEB_DIST_DIR || '',
        pluginDirs: [],
        novncDir: process.env.CLOUD_NOVNC_DIR || '',
        allowedFrameAncestors: process.env.CLOUD_ALLOWED_FRAME_ANCESTORS || '',
        help: false
    };

    const pushPluginDir = (raw) => {
        for (const part of String(raw || '').split(',').map((s) => s.trim()).filter(Boolean)) {
            opts.pluginDirs.push(path.resolve(part));
        }
    };

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            opts.help = true;
        } else if (arg === '--host' && argv[i + 1]) {
            opts.host = argv[++i];
        } else if (arg.startsWith('--host=')) {
            opts.host = arg.slice('--host='.length);
        } else if (arg === '--port' && argv[i + 1]) {
            opts.port = Number(argv[++i]);
        } else if (arg.startsWith('--port=')) {
            opts.port = Number(arg.slice('--port='.length));
        } else if (arg === '--data-dir' && argv[i + 1]) {
            opts.dataDir = argv[++i];
        } else if (arg.startsWith('--data-dir=')) {
            opts.dataDir = arg.slice('--data-dir='.length);
        } else if (arg === '--no-tls') {
            opts.noTls = true;
        } else if (arg === '--tls-cert' && argv[i + 1]) {
            opts.tlsCertPath = argv[++i];
        } else if (arg.startsWith('--tls-cert=')) {
            opts.tlsCertPath = arg.slice('--tls-cert='.length);
        } else if (arg === '--tls-key' && argv[i + 1]) {
            opts.tlsKeyPath = argv[++i];
        } else if (arg.startsWith('--tls-key=')) {
            opts.tlsKeyPath = arg.slice('--tls-key='.length);
        } else if (arg === '--web-dist' && argv[i + 1]) {
            opts.webDistDir = argv[++i];
        } else if (arg.startsWith('--web-dist=')) {
            opts.webDistDir = arg.slice('--web-dist='.length);
        } else if (arg === '--plugin-dir' && argv[i + 1]) {
            pushPluginDir(argv[++i]);
        } else if (arg.startsWith('--plugin-dir=')) {
            pushPluginDir(arg.slice('--plugin-dir='.length));
        } else if (arg === '--novnc-dir' && argv[i + 1]) {
            opts.novncDir = argv[++i];
        } else if (arg.startsWith('--novnc-dir=')) {
            opts.novncDir = arg.slice('--novnc-dir='.length);
        } else if (arg === '--allowed-frame-ancestors' && argv[i + 1]) {
            opts.allowedFrameAncestors = argv[++i];
        } else if (arg.startsWith('--allowed-frame-ancestors=')) {
            opts.allowedFrameAncestors = arg.slice('--allowed-frame-ancestors='.length);
        }
    }

    if (!Number.isInteger(opts.port) || opts.port < 0 || opts.port > 65535) {
        opts.port = defaultPort;
    }
    return opts;
}

export function createPublicBaasServer({
    productId = 'cloud-baas',
    serviceName = 'camoufox-cloud-baas-gateway',
    version = resolveReleaseVersion(CLOUD_SERVER_DIR),
    dataDir = process.env.CLOUD_DATA_DIR || '',
    webDistDir = process.env.CLOUD_WEB_DIST_DIR || '',
    publicDir = path.join(CLOUD_SERVER_DIR, 'public'),
    novncDir = process.env.CLOUD_NOVNC_DIR || '',
    useTls = false,
    tlsCertPath = process.env.CLOUD_TLS_CERT || '',
    tlsKeyPath = process.env.CLOUD_TLS_KEY || '',
    allowedFrameAncestors = process.env.CLOUD_ALLOWED_FRAME_ANCESTORS || '',
    s2sTokens = process.env.CLOUD_S2S_TOKENS_JSON || null,
    defaultMaxDurationSec = DEFAULT_MAX_DURATION_SEC,
    maxDurationCapSec = MAX_ALLOWED_DURATION_SEC,
    ticketTtlSec = DEFAULT_TICKET_TTL_SEC,
    idleTimeoutSec = 0,
    publicBaseUrl = process.env.CLOUD_PUBLIC_BASE_URL || '',
    webhookSecret = process.env.CLOUD_WEBHOOK_SECRET || '',
    allowPrivateWebhookHosts = false,
    dnsLookupImpl = null,
    callbackAutoCloseDelayMs = DEFAULT_CALLBACK_AUTO_CLOSE_DELAY_MS,
    trustProxy = process.env.CLOUD_TRUST_PROXY === '1',
    allowedExtensions = [],
    pluginDirs = null,
    cloudPlugins = null,
    disabledExtensions = process.env.CAMOUFOX_DISABLED_EXTENSIONS || '',
    store = null,
    profilesRootDir = null,
    streamNodeAdapter = null,
    sessionLauncher = null,
    usedDisplays = null,
    ephemeralLauncherOptions = null,
    fetchImpl = globalThis.fetch,
    nowImpl = () => Date.now(),
    onAudit = null
} = {}) {
    const effectiveDataDir = dataDir === ':memory:'
        ? null
        : (dataDir ? path.resolve(dataDir) : path.join(CLOUD_SERVER_DIR, 'data'));
    if (effectiveDataDir) {
        try {
            fs.mkdirSync(effectiveDataDir, { recursive: true, mode: 0o700 });
        } catch {
            // ignore if read-only dir and unused
        }
    }

    const resolvedWebDistDir = (() => {
        if (webDistDir && fs.existsSync(path.resolve(webDistDir))) {
            return path.resolve(webDistDir);
        }
        const bundledPublicApp = path.join(CLOUD_SERVER_DIR, 'public-app');
        if (fs.existsSync(bundledPublicApp)) {
            return bundledPublicApp;
        }
        return null;
    })();

    const resolvedNovncDir = (() => {
        const candidates = [
            novncDir ? path.resolve(novncDir) : '',
            path.join(publicDir, 'novnc'),
            '/usr/share/novnc'
        ].filter(Boolean);
        return candidates.find((d) => fs.existsSync(d)) || path.join(publicDir, 'novnc');
    })();

    const sessionManager = createCloudBaasSessionManager({
        productId,
        s2sTokens,
        store,
        dataDir: effectiveDataDir,
        profilesRootDir,
        streamNodeAdapter,
        sessionLauncher,
        usedDisplays,
        ephemeralLauncherOptions,
        allowedFrameAncestors,
        defaultMaxDurationSec,
        maxDurationCapSec,
        ticketTtlSec,
        idleTimeoutSec,
        publicBaseUrl,
        webhookSecret,
        allowPrivateWebhookHosts,
        dnsLookupImpl,
        callbackAutoCloseDelayMs,
        trustProxy,
        fetchImpl,
        nowImpl,
        onAudit
    });

    const disabledSet = new Set(
        (Array.isArray(disabledExtensions) ? disabledExtensions.join(',') : String(disabledExtensions || ''))
            .split(',')
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean)
    );
    const loadedPlugins = new Map();
    const pluginCapabilities = new Map();
    const pluginRoutes = [];

    const pluginCtx = {
        productId,
        executionPolicy: 'cloud_only',
        cloudMode: 'public_baas',
        dataDir: effectiveDataDir,
        sessionManager,
        fetchImpl,
        nowImpl,
        sendJson: sendBaasJson,
        readJsonBody: readBaasJsonBody,
        authenticateS2s: (req) => sessionManager.authenticateS2s(req),
        isOriginAllowed: (req, extraAllowedOrigins) => sessionManager.isOriginAllowed(req, extraAllowedOrigins),
        registerCapability(name, impl) {
            const key = String(name || '').trim();
            if (key && impl !== undefined && impl !== null) {
                pluginCapabilities.set(key, impl);
            }
        },
        getCapability(name) {
            return pluginCapabilities.get(String(name || '').trim()) || null;
        },
        registerPolicyHook(fn) {
            sessionManager.addPolicyHook(fn);
        }
    };

    function registerCloudPlugin(plugin) {
        if (!plugin || typeof plugin !== 'object' || !plugin.id) return false;
        const pid = String(plugin.id).trim();
        const pidLower = pid.toLowerCase();
        if (!pid || disabledSet.has(pidLower) || loadedPlugins.has(pidLower)) return false;
        if (Array.isArray(plugin.allowedModes) && plugin.allowedModes.length > 0 && !plugin.allowedModes.includes('public_baas')) {
            return false;
        }
        loadedPlugins.set(pidLower, plugin);
        if (plugin.capabilities && typeof plugin.capabilities === 'object') {
            for (const [k, v] of Object.entries(plugin.capabilities)) {
                pluginCtx.registerCapability(k, v);
            }
        }
        if (typeof plugin.register === 'function') {
            const scopedRouter = {
                add(method, pathOrRegex, handler, meta = {}) {
                    if (typeof handler !== 'function') return;
                    pluginRoutes.push({
                        method: String(method || 'GET').trim().toUpperCase(),
                        pathOrRegex,
                        handler,
                        pluginId: pid,
                        mountPrefix: plugin.mountPrefix || null,
                        ...meta
                    });
                }
            };
            plugin.register(pluginCtx, scopedRouter);
        }
        return true;
    }

    let pluginsInitPromise = null;
    if (Array.isArray(cloudPlugins)) {
        for (const p of cloudPlugins) registerCloudPlugin(p);
    } else {
        const roots = resolveDefaultPluginRoots(pluginDirs);
        pluginsInitPromise = discoverPublicBaasPlugins(roots, {
            allowedExtensions,
            disabledExtensions: disabledSet
        }).then((found) => {
            for (const p of found) registerCloudPlugin(p);
        }).catch(() => {});
    }

    async function ensurePluginsReady() {
        if (pluginsInitPromise) {
            await pluginsInitPromise;
            pluginsInitPromise = null;
        }
    }

    const requestHandler = async (req, res) => {
        try {
            await ensurePluginsReady();
            const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
            const pathname = reqUrl.pathname;

            if (pathname === '/api/health' && req.method === 'GET') {
                sendBaasJson(res, 200, {
                    ok: true,
                    service: serviceName,
                    product: productId,
                    mode: 'public_baas',
                    executionPolicy: 'cloud_only',
                    allowRawSecretReveal: false,
                    knockRequired: false,
                    version,
                    plugins: [...loadedPlugins.values()].map((p) => p.id),
                    activeSessions: sessionManager.getActiveSessionCount()
                });
                return;
            }

            if (pathname.startsWith('/api/cloud/v1/')) {
                await sessionManager.handleHttpRequest(req, res, reqUrl);
                return;
            }

            if (pathname.startsWith('/api/ext/') && pluginRoutes.length > 0) {
                const clientIp = extractRequestClientIp(req, { trustProxy });
                for (const route of pluginRoutes) {
                    if (route.method !== '*' && route.method !== req.method) continue;
                    const matched = typeof route.pathOrRegex === 'string'
                        ? pathname === route.pathOrRegex
                        : (route.pathOrRegex instanceof RegExp ? route.pathOrRegex.test(pathname) : false);
                    if (!matched) continue;
                    const handled = await route.handler({
                        req,
                        res,
                        reqUrl,
                        pathname,
                        clientIp,
                        ctx: pluginCtx,
                        sendJson: sendBaasJson,
                        readJsonBody: readBaasJsonBody
                    });
                    if (handled !== false) return;
                }
            }

            if (pathname.startsWith('/api/')) {
                req.resume?.();
                sendBaasJson(res, 404, {
                    error: 'Not Found',
                    code: 'route_disabled_in_public_baas',
                    product: productId,
                    mode: 'public_baas'
                });
                return;
            }

            if (pathname === '/viewer.html') {
                const ancestors = sessionManager.peekFrameAncestorsForRequest(reqUrl);
                const { csp, omitXFrameOptions } = buildViewerCspHeader(ancestors, { isPublicBaas: true });
                servePublicStaticFile(req, res, publicDir, 'viewer.html', {
                    csp,
                    omitXFrameOptions,
                    cacheControl: 'no-store'
                });
                return;
            }

            if (pathname.startsWith('/novnc/')) {
                servePublicStaticFile(req, res, resolvedNovncDir, pathname.slice('/novnc/'.length));
                return;
            }

            if (resolvedWebDistDir) {
                const rel = pathname === '/' ? 'index.html' : pathname.slice(1);
                const candidate = path.resolve(resolvedWebDistDir, rel);
                if (
                    (candidate === resolvedWebDistDir || candidate.startsWith(resolvedWebDistDir + path.sep))
                    && fs.existsSync(candidate)
                    && fs.statSync(candidate).isFile()
                ) {
                    servePublicStaticFile(req, res, resolvedWebDistDir, rel);
                    return;
                }
                const fallbackIndex = path.join(resolvedWebDistDir, 'index.html');
                if (!pathname.includes('.') && fs.existsSync(fallbackIndex)) {
                    servePublicStaticFile(req, res, resolvedWebDistDir, 'index.html');
                    return;
                }
            }

            if (pathname === '/' && (req.method === 'GET' || req.method === 'HEAD')) {
                const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${productId}</title></head><body style="margin:0;background:#0b0e14;color:#e6edf3;font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh"><main style="text-align:center;padding:24px"><h1 style="font-size:20px;margin:0 0 8px">${productId}</h1><p style="color:#8b949e;font-size:13px">Cloud-Only Pure Web Gateway · Open via one-time viewer ticket</p></main></body></html>`;
                res.writeHead(200, {
                    'Content-Type': 'text/html; charset=utf-8',
                    'Content-Length': String(Buffer.byteLength(html)),
                    'Cache-Control': 'no-cache',
                    'X-Content-Type-Options': 'nosniff',
                    'X-Frame-Options': 'SAMEORIGIN',
                    'Referrer-Policy': 'no-referrer',
                    'Content-Security-Policy': buildNonViewerHtmlCspHeader()
                });
                if (req.method === 'HEAD') res.end();
                else res.end(html);
                return;
            }

            sendBaasJson(res, 404, { error: 'Not Found' });
        } catch (err) {
            if (res.headersSent || res.writableEnded || res.destroyed) {
                try { res.destroy(); } catch {}
                return;
            }
            const status = typeof err?.status === 'number'
                ? err.status
                : (typeof err?.statusCode === 'number' ? err.statusCode : 500);
            sendBaasJson(res, status, {
                error: err?.message || 'Internal Server Error',
                code: err?.code || null
            });
        }
    };

    const effectiveUseTls = Boolean(
        useTls
        && tlsCertPath
        && tlsKeyPath
        && fs.existsSync(tlsCertPath)
        && fs.existsSync(tlsKeyPath)
    );

    const server = effectiveUseTls
        ? https.createServer({
            cert: fs.readFileSync(tlsCertPath),
            key: fs.readFileSync(tlsKeyPath)
        }, requestHandler)
        : http.createServer(requestHandler);
    server.requestTimeout = 120_000;
    server.headersTimeout = 15_000;
    server.keepAliveTimeout = 65_000;

    server.on('upgrade', async (req, socket, head) => {
        try {
            await ensurePluginsReady();
            const handled = await sessionManager.handleCloudVncUpgrade(req, socket, head);
            if (!handled) {
                socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
                socket.destroy();
            }
        } catch {
            try {
                socket.write('HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n');
                socket.destroy();
            } catch {}
        }
    });

    async function close() {
        await ensurePluginsReady();
        await sessionManager.close();
        for (const plugin of loadedPlugins.values()) {
            if (typeof plugin?.close === 'function') {
                try {
                    await plugin.close(pluginCtx);
                } catch {
                    // best-effort plugin shutdown
                }
            }
        }
        try { server.closeIdleConnections?.(); } catch {}
        try { server.closeAllConnections?.(); } catch {}
        await new Promise((resolve) => {
            if (!server.listening) {
                resolve();
                return;
            }
            server.close(() => resolve());
        });
    }

    return {
        server,
        sessionManager,
        store: sessionManager.store,
        product: productId,
        service: serviceName,
        mode: 'public_baas',
        executionPolicy: 'cloud_only',
        allowRawSecretReveal: false,
        version,
        dataDir: effectiveDataDir,
        webDistDir: resolvedWebDistDir,
        novncDir: resolvedNovncDir,
        registerCloudPlugin,
        ensurePluginsReady,
        getLoadedPlugins: () => [...loadedPlugins.values()].map((p) => p.id),
        close
    };
}
