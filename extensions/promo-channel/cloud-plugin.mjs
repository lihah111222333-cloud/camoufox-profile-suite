// SPDX-License-Identifier: AGPL-3.0-or-later
// Promo Channel CloudRoutePlugin (L1 optional business extension for promo-cloud).
// Provides standalone operator login, isolated persistent cloud browser launch/stop,
// one-way write-only Studio Account Vault submission/retry bridge, and S2S operator management.
//
// Strictly mounted under /api/ext/promo/*.
// Zero dependency on sibling extensions or internal admin modules.

import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import {
    DEFAULT_PROMO_PRODUCT_ID,
    DEFAULT_PROMO_TENANT_ID,
    PROMO_TOKEN_PREFIX,
    assertValidPromoEmail,
    assertValidPromoSubjectId,
    computeDeterministicAcctId,
    createPromoPortalStore,
    sanitizePromoNote,
    sanitizeVaultSyncError
} from './promo-portal-store.mjs';

export const CLOUD_PLUGIN_ID = 'promo-channel';
export const CLOUD_PLUGIN_MOUNT_PREFIX = '/api/ext/promo';
export const CLOUD_PLUGIN_ALLOWED_MODES = Object.freeze(['public_baas']);

const DEFAULT_VAULT_TIMEOUT_MS = 15_000;
const MAX_VAULT_RESPONSE_BYTES = 2 * 1024 * 1024;
const ALLOWED_PROXY_PROTOCOLS = new Set(['http:', 'https:', 'socks5:', 'socks5h:']);
const STOP_BROWSER_RE = /^\/api\/ext\/promo\/browsers\/([^/]+)\/stop$/;
const RETRY_SUBMISSION_RE = /^\/api\/ext\/promo\/submissions\/([^/]+)\/retry$/;
const S2S_OPERATOR_ID_RE = /^\/api\/ext\/promo\/s2s\/operators\/([^/]+)$/;

function makePluginError(message, status = 400, code = 'promo_plugin_error') {
    const err = new Error(message);
    err.status = status;
    err.code = code;
    return err;
}

function safeDecodeParam(raw) {
    try {
        return decodeURIComponent(String(raw || ''));
    } catch {
        throw makePluginError('路径参数编码非法', 400, 'invalid_path_param');
    }
}

function extractBearerToken(req) {
    const raw = String(req?.headers?.authorization || '').trim();
    if (!raw.toLowerCase().startsWith('bearer ')) return '';
    return raw.slice(7).trim();
}

function hasPrincipalScope(principal, requiredScope) {
    const scopes = principal?.scopes;
    if (scopes instanceof Set) return scopes.has(requiredScope);
    if (Array.isArray(scopes)) return scopes.includes(requiredScope);
    return false;
}

function normalizeFingerprintHex(raw) {
    const hex = String(raw || '').replace(/[^0-9a-f]/gi, '').toLowerCase();
    return /^[0-9a-f]{64}$/.test(hex) ? hex : '';
}

function normalizeHttpBaseUrl(rawUrl) {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) return '';
    try {
        const parsed = new URL(trimmed);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
        return trimmed.replace(/\/+$/, '');
    } catch {
        return '';
    }
}

function isPrivateOrBlockedIpv4(ip) {
    const parts = String(ip || '').split('.').map((n) => Number.parseInt(n, 10));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
        return true;
    }
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 169 && b === 254) return true; // Link-local / cloud metadata 169.254.0.0/16
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918 172.16.0.0/12
    if (a === 192 && b === 168) return true; // RFC1918 192.168.0.0/16
    if (a >= 224) return true; // Multicast & reserved
    return false;
}

function expandIpv6Groups(rawIp) {
    let ip = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
    const zoneIdx = ip.indexOf('%');
    if (zoneIdx >= 0) ip = ip.slice(0, zoneIdx);
    if (!ip) return null;

    // Convert embedded trailing IPv4 dotted-quad (e.g. ::ffff:127.0.0.1) into two 16-bit hex groups
    const lastColon = ip.lastIndexOf(':');
    if (lastColon >= 0 && ip.slice(lastColon + 1).includes('.')) {
        const v4Part = ip.slice(lastColon + 1);
        const octets = v4Part.split('.').map((n) => Number.parseInt(n, 10));
        if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
            return null;
        }
        const hi = ((octets[0] << 8) | octets[1]).toString(16);
        const lo = ((octets[2] << 8) | octets[3]).toString(16);
        ip = `${ip.slice(0, lastColon)}:${hi}:${lo}`;
    }

    const halves = ip.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
    const missing = 8 - (left.length + right.length);
    if (halves.length === 1 && missing !== 0) return null;
    if (missing < 0) return null;

    const full = [...left, ...new Array(missing).fill('0'), ...right];
    if (full.length !== 8) return null;
    const groups = [];
    for (const seg of full) {
        if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
        groups.push(Number.parseInt(seg, 16));
    }
    return groups;
}

function isPrivateOrBlockedIpv6(rawIp) {
    const groups = expandIpv6Groups(rawIp);
    if (!groups) return true;
    const isAllZeroPrefix = groups[0] === 0 && groups[1] === 0 && groups[2] === 0
        && groups[3] === 0 && groups[4] === 0;
    // :: (unspecified) and ::1 (loopback)
    if (isAllZeroPrefix && groups[5] === 0 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
        return true;
    }
    // ::ffff:0:0/96 (IPv4-mapped) and ::ffff:0:0:0/96 (SIIT)
    if (isAllZeroPrefix && groups[5] === 0xffff) return true;
    if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0xffff && groups[5] === 0) {
        return true;
    }
    // fc00::/7 (ULA), fe80::/10 (link-local), fec0::/10 (site-local), ff00::/8 (multicast)
    if ((groups[0] & 0xfe00) === 0xfc00) return true;
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    if ((groups[0] & 0xffc0) === 0xfec0) return true;
    if ((groups[0] & 0xff00) === 0xff00) return true;
    // 2002::/16 (6to4), 2001:0000::/32 (Teredo)
    if (groups[0] === 0x2002) return true;
    if (groups[0] === 0x2001 && groups[1] === 0x0000) return true;
    return false;
}

function isBlockedPrivateHost(rawHost) {
    const cleaned = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    if (!cleaned) return true;
    if (
        cleaned === 'localhost'
        || cleaned.endsWith('.localhost')
        || cleaned.endsWith('.local')
        || cleaned.endsWith('.internal')
        || cleaned === 'metadata'
        || cleaned === 'metadata.google.internal'
    ) {
        return true;
    }
    const ipType = net.isIP(cleaned);
    if (ipType === 4) return isPrivateOrBlockedIpv4(cleaned);
    if (ipType === 6) return isPrivateOrBlockedIpv6(cleaned);
    // Reject single-integer or octal/hex IPv4 encodings that bypassed net.isIP
    if (/^(?:0x[0-9a-f]+|\d+)$/i.test(cleaned)) return true;
    return false;
}

function assertValidOptionalStartUrl(rawUrl, { allowPrivate = false } = {}) {
    if (rawUrl === undefined || rawUrl === null || String(rawUrl).trim() === '') {
        return '';
    }
    const trimmed = String(rawUrl).trim();
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw makePluginError('startUrl 必须是合法的 http(s) 链接', 400, 'invalid_start_url');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw makePluginError('startUrl 仅支持 http: 或 https: 协议', 400, 'invalid_start_url');
    }
    if (!allowPrivate && isBlockedPrivateHost(parsed.hostname)) {
        throw makePluginError('startUrl 禁止指向回环或内网地址', 400, 'blocked_private_start_url');
    }
    return parsed.href;
}

function assertValidOptionalProxy(rawProxy, { allowPrivate = false } = {}) {
    if (rawProxy === undefined || rawProxy === null || rawProxy === '') {
        return undefined;
    }
    if (typeof rawProxy === 'string') {
        const trimmed = rawProxy.trim();
        if (!trimmed) return undefined;
        let parsed;
        try {
            parsed = new URL(trimmed);
        } catch {
            throw makePluginError('proxy 必须是合法的代理 URL', 400, 'invalid_proxy');
        }
        if (!ALLOWED_PROXY_PROTOCOLS.has(parsed.protocol.toLowerCase())) {
            throw makePluginError('proxy 仅支持 http/https/socks5/socks5h 协议', 400, 'invalid_proxy');
        }
        if (!parsed.hostname) {
            throw makePluginError('proxy 缺少主机地址', 400, 'invalid_proxy');
        }
        if (!allowPrivate && isBlockedPrivateHost(parsed.hostname)) {
            throw makePluginError('proxy 禁止指向回环或内网地址', 400, 'blocked_private_proxy_host');
        }
        return trimmed;
    }
    if (typeof rawProxy === 'object' && !Array.isArray(rawProxy)) {
        if (typeof rawProxy.server === 'string' && rawProxy.server.trim()) {
            assertValidOptionalProxy(rawProxy.server.trim(), { allowPrivate });
            return { ...rawProxy, server: rawProxy.server.trim() };
        }
        const scheme = String(rawProxy.type || rawProxy.kind || 'socks5').trim().toLowerCase();
        if (!ALLOWED_PROXY_PROTOCOLS.has(`${scheme}:`)) {
            throw makePluginError('proxy 仅支持 http/https/socks5/socks5h 协议', 400, 'invalid_proxy');
        }
        const host = String(rawProxy.host || '').trim();
        const port = Number(rawProxy.port);
        if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
            throw makePluginError('proxy 缺少有效的 host/port', 400, 'invalid_proxy');
        }
        if (!allowPrivate && isBlockedPrivateHost(host)) {
            throw makePluginError('proxy 禁止指向回环或内网地址', 400, 'blocked_private_proxy_host');
        }
        return { ...rawProxy, host, port };
    }
    throw makePluginError('proxy 参数格式非法', 400, 'invalid_proxy');
}

function resolveVaultBridgeConfig(pluginOptions = {}, ctx = {}) {
    const explicit = pluginOptions?.vaultBridge && typeof pluginOptions.vaultBridge === 'object'
        ? pluginOptions.vaultBridge
        : {};
    const url = normalizeHttpBaseUrl(
        explicit.url
        ?? pluginOptions?.vaultUrl
        ?? process.env.CAMOUFOX_PROMO_VAULT_URL
        ?? ''
    );
    const token = String(
        explicit.token
        ?? pluginOptions?.vaultToken
        ?? process.env.CAMOUFOX_PROMO_VAULT_TOKEN
        ?? ''
    ).trim();
    const rawTlsPin = String(
        explicit.tlsSha256
        ?? process.env.CAMOUFOX_PROMO_VAULT_TLS_SHA256
        ?? ''
    ).trim();
    const tlsSha256 = rawTlsPin ? normalizeFingerprintHex(rawTlsPin) : '';
    const invalidTlsPin = Boolean(rawTlsPin && !tlsSha256);
    const rawInsecure = explicit.insecure ?? process.env.CAMOUFOX_PROMO_VAULT_INSECURE;
    const insecure = rawInsecure === true || ['1', 'true', 'yes'].includes(String(rawInsecure || '').trim().toLowerCase());
    const machineId = String(
        explicit.machineId
        ?? process.env.CAMOUFOX_PROMO_VAULT_MACHINE_ID
        ?? 'promo-portal'
    ).trim() || 'promo-portal';
    const timeoutMs = Math.max(1000, Number(explicit.timeoutMs || DEFAULT_VAULT_TIMEOUT_MS));
    const explicitFetch = typeof explicit.fetchImpl === 'function'
        ? explicit.fetchImpl
        : (typeof pluginOptions?.fetchImpl === 'function' ? pluginOptions.fetchImpl : null);
    const fallbackFetch = typeof ctx?.fetchImpl === 'function' ? ctx.fetchImpl : globalThis.fetch;

    return {
        configured: Boolean(url && token),
        url,
        token,
        tlsSha256,
        invalidTlsPin,
        insecure,
        machineId,
        timeoutMs,
        explicitFetch,
        fetchImpl: explicitFetch || fallbackFetch
    };
}

function verifyPeerCertFingerprint(cert, expectedHex) {
    const actualHex = normalizeFingerprintHex(cert?.fingerprint256 || '');
    if (!actualHex) {
        return makePluginError('Vault TLS peer certificate fingerprint missing', 502, 'vault_tls_pin_mismatch');
    }
    const a = Buffer.from(actualHex, 'hex');
    const b = Buffer.from(expectedHex, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return makePluginError('Vault TLS SHA-256 fingerprint mismatch', 502, 'vault_tls_pin_mismatch');
    }
    return null;
}

function createPinnedVaultHttpsAgent(hostname, port, tlsSha256, timeoutMs) {
    const agent = new https.Agent({ keepAlive: false });
    agent.createConnection = (connOpts = {}, oncreate) => {
        const targetHost = String(connOpts.host || connOpts.hostname || hostname).replace(/^\[|\]$/g, '');
        const targetPort = Number(connOpts.port || port || 443);
        let settled = false;
        let timer = null;
        const clearTimer = () => {
            if (timer) {
                clearTimeout(timer);
                timer = null;
            }
        };

        const sock = tls.connect({
            host: targetHost,
            port: targetPort,
            servername: net.isIP(targetHost) ? undefined : targetHost,
            rejectUnauthorized: false
        });

        const failPreConnect = (err) => {
            if (settled) return;
            settled = true;
            clearTimer();
            sock.setTimeout(0);
            if (!sock.destroyed) sock.destroy();
            if (typeof oncreate === 'function') oncreate(err);
        };

        if (timeoutMs > 0) {
            const onTimeout = () => {
                failPreConnect(makePluginError('Vault TLS handshake timed out', 504, 'vault_bridge_timeout'));
            };
            sock.setTimeout(timeoutMs, onTimeout);
            timer = setTimeout(onTimeout, timeoutMs);
            timer.unref?.();
        }

        const onPreClose = () => {
            if (!settled) {
                failPreConnect(makePluginError('Vault TLS socket closed before handshake completed', 502, 'vault_tls_closed'));
            }
        };

        sock.once('error', failPreConnect);
        sock.once('close', onPreClose);
        sock.once('secureConnect', () => {
            if (settled) return;
            clearTimer();
            sock.setTimeout(0);
            const pinErr = verifyPeerCertFingerprint(sock.getPeerCertificate(false), tlsSha256);
            if (pinErr) {
                failPreConnect(pinErr);
                return;
            }
            settled = true;
            sock.off('error', failPreConnect);
            sock.off('close', onPreClose);
            if (typeof oncreate === 'function') oncreate(null, sock);
        });

        // Return undefined so Node's Agent holds the ClientRequest until secureConnect + SHA-256
        // fingerprint verification succeeds — ZERO HTTP request bytes leave before pin match.
        return typeof oncreate === 'function' ? undefined : sock;
    };
    return agent;
}

function sendNodeHttpsJson(fullUrl, { headers, bodyStr, tlsSha256, insecure, timeoutMs }) {
    return new Promise((resolve, reject) => {
        const parsed = new URL(fullUrl);
        const isHttps = parsed.protocol === 'https:';
        const transport = isHttps ? https : http;
        const targetPort = Number(parsed.port || (isHttps ? 443 : 80));
        let settled = false;
        const finishResolve = (val) => {
            if (settled) return;
            settled = true;
            resolve(val);
        };
        const finishReject = (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        };

        const reqOpts = {
            method: 'POST',
            hostname: parsed.hostname.replace(/^\[|\]$/g, ''),
            port: targetPort,
            path: `${parsed.pathname}${parsed.search}`,
            headers: {
                ...headers,
                'Content-Length': String(Buffer.byteLength(bodyStr, 'utf8'))
            },
            timeout: timeoutMs,
            agent: false
        };
        if (isHttps) {
            if (tlsSha256) {
                reqOpts.rejectUnauthorized = false;
                reqOpts.agent = createPinnedVaultHttpsAgent(reqOpts.hostname, targetPort, tlsSha256, timeoutMs);
            } else {
                reqOpts.rejectUnauthorized = !insecure;
            }
        }

        const req = transport.request(reqOpts, (res) => {
            if (isHttps && tlsSha256 && res.socket && typeof res.socket.getPeerCertificate === 'function') {
                const pinErr = verifyPeerCertFingerprint(res.socket.getPeerCertificate(false), tlsSha256);
                if (pinErr) {
                    res.resume();
                    req.destroy(pinErr);
                    finishReject(pinErr);
                    return;
                }
            }
            const chunks = [];
            let totalBytes = 0;
            res.on('data', (c) => {
                totalBytes += c.length;
                if (totalBytes > MAX_VAULT_RESPONSE_BYTES) {
                    const sizeErr = makePluginError('Vault bridge response exceeded size limit', 502, 'vault_response_too_large');
                    res.destroy(sizeErr);
                    req.destroy(sizeErr);
                    finishReject(sizeErr);
                    return;
                }
                chunks.push(c);
            });
            res.on('error', (err) => finishReject(err));
            res.on('end', () => {
                if (settled) return;
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                if (text) {
                    try { json = JSON.parse(text); } catch {}
                }
                const status = Number(res.statusCode || 0);
                if (status >= 200 && status < 300) {
                    finishResolve({ ok: true, status, json, text });
                } else {
                    const errMsg = json?.error || json?.message || `Vault HTTP ${status}`;
                    finishReject(makePluginError(errMsg, status || 502, json?.code || 'vault_bridge_http_error'));
                }
            });
        });
        req.on('timeout', () => {
            const toErr = makePluginError('Vault bridge request timed out', 504, 'vault_bridge_timeout');
            req.destroy(toErr);
            finishReject(toErr);
        });
        req.on('error', (err) => finishReject(err));
        req.write(bodyStr);
        req.end();
    });
}

async function postVaultBridgeJson(cfg, apiPath, payload) {
    if (!cfg.configured) {
        throw makePluginError('Vault bridge is not configured', 503, 'vault_bridge_unconfigured');
    }
    if (cfg.invalidTlsPin) {
        throw makePluginError('Invalid CAMOUFOX_PROMO_VAULT_TLS_SHA256 (must be 64 hex chars)', 500, 'invalid_vault_tls_pin');
    }
    const cleanPath = apiPath.startsWith('/') ? apiPath : `/${apiPath}`;
    const fullUrl = `${cfg.url}${cleanPath}`;
    const bodyStr = JSON.stringify(payload);
    const headers = {
        Accept: 'application/json',
        'Content-Type': 'application/json; charset=utf-8',
        Authorization: `Bearer ${cfg.token}`,
        'X-Camoufox-Machine-Id': cfg.machineId
    };

    const parsed = new URL(fullUrl);
    const needsCustomNodeTls = parsed.protocol === 'https:' && (Boolean(cfg.tlsSha256) || cfg.insecure) && !cfg.explicitFetch;
    if (needsCustomNodeTls || typeof cfg.fetchImpl !== 'function') {
        return sendNodeHttpsJson(fullUrl, {
            headers,
            bodyStr,
            tlsSha256: cfg.tlsSha256,
            insecure: cfg.insecure,
            timeoutMs: cfg.timeoutMs
        });
    }

    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    let timer = null;
    if (controller) {
        timer = setTimeout(() => controller.abort(), cfg.timeoutMs);
        timer.unref?.();
    }
    try {
        const res = await cfg.fetchImpl(fullUrl, {
            method: 'POST',
            headers,
            body: bodyStr,
            redirect: 'error',
            ...(controller ? { signal: controller.signal } : {})
        });
        const text = typeof res.text === 'function' ? await res.text() : '';
        if (Buffer.byteLength(text, 'utf8') > MAX_VAULT_RESPONSE_BYTES) {
            throw makePluginError('Vault bridge response exceeded size limit', 502, 'vault_response_too_large');
        }
        let json = null;
        if (text) {
            try { json = JSON.parse(text); } catch {}
        }
        if (!res.ok) {
            const errMsg = json?.error || json?.message || `Vault HTTP ${res.status}`;
            throw makePluginError(errMsg, res.status || 502, json?.code || 'vault_bridge_http_error');
        }
        return { ok: true, status: res.status, json, text };
    } finally {
        if (timer) clearTimeout(timer);
    }
}

function isEnvironmentOwnedByOperator(env, operator) {
    if (!env || !operator) return false;
    if (env.tenantId && String(env.tenantId) !== String(operator.tenantId)) {
        return false;
    }
    const meta = env.metadata && typeof env.metadata === 'object' ? env.metadata : {};
    if (meta.promoUserId) {
        return String(meta.promoUserId) === String(operator.id);
    }
    if (meta.operatorId) {
        return String(meta.operatorId).toLowerCase() === String(operator.username).toLowerCase();
    }
    if (env.lastOperatorId) {
        return String(env.lastOperatorId).toLowerCase() === String(operator.username).toLowerCase();
    }
    return false;
}

function isSessionOwnedByOperator(session, operator) {
    if (!session || !operator) return false;
    if (session.tenantId && String(session.tenantId) !== String(operator.tenantId)) {
        return false;
    }
    const meta = session.metadata && typeof session.metadata === 'object' ? session.metadata : {};
    if (meta.promoUserId) {
        return String(meta.promoUserId) === String(operator.id);
    }
    if (meta.operatorId) {
        return String(meta.operatorId).toLowerCase() === String(operator.username).toLowerCase();
    }
    if (session.operatorId) {
        return String(session.operatorId).toLowerCase() === String(operator.username).toLowerCase();
    }
    return false;
}

function generateOperatorSubjectId(username) {
    const slug = String(username || 'op')
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, '')
        .slice(0, 20) || 'op';
    const rand = crypto.randomBytes(4).toString('hex');
    return `promo-${slug}-${rand}`;
}

function mapProfileSpecForVaultAccount(rawProfileSpec, acctId) {
    if (!rawProfileSpec || typeof rawProfileSpec !== 'object' || Array.isArray(rawProfileSpec)) {
        return null;
    }
    const cloned = JSON.parse(JSON.stringify(rawProfileSpec));
    // Rewrite routing identifiers to deterministic Vault acctId without touching identitySha256 or immutable fingerprint fields
    cloned.id = acctId;
    cloned.profileId = acctId;
    delete cloned.profileDir;
    delete cloned.storageStatePath;
    delete cloned.userDataDir;
    return cloned;
}

function fallbackIsOriginAllowed(req) {
    const origin = String(req?.headers?.origin || '').trim();
    if (!origin) return true;
    const host = String(req?.headers?.host || '').trim().toLowerCase();
    if (!host) return false;
    try {
        const parsed = new URL(origin);
        return parsed.host.toLowerCase() === host;
    } catch {
        return false;
    }
}

/**
 * Factory conforming to the CloudRoutePlugin contract:
 *   { id, mountPrefix, allowedModes, register(ctx, router), close() }
 */
export function createPromoChannelCloudPlugin(options = {}) {
    const allowedModes = Array.isArray(options?.allowedModes) && options.allowedModes.length > 0
        ? Object.freeze([...options.allowedModes])
        : CLOUD_PLUGIN_ALLOWED_MODES;

    // Track per-server portal store instances so reusing default `cloudPlugin` across
    // sequential or concurrent servers stays cleanly isolated and closes deterministically.
    const activeInstances = new Set();

    return {
        id: CLOUD_PLUGIN_ID,
        mountPrefix: CLOUD_PLUGIN_MOUNT_PREFIX,
        allowedModes,
        register(ctx, router) {
            if (!router || typeof router.add !== 'function') return;

            const nowImpl = typeof options?.nowImpl === 'function'
                ? options.nowImpl
                : (typeof ctx?.nowImpl === 'function' ? ctx.nowImpl : () => Date.now());

            const ownsPortalStore = !options?.portalStore;
            const portalStore = options?.portalStore || createPromoPortalStore({
                dataDir: options?.dataDir !== undefined ? options.dataDir : (ctx?.dataDir ?? null),
                dbPath: options?.dbPath ?? null,
                sessionTtlMs: options?.sessionTtlMs,
                rateLimitWindowMs: options?.rateLimitWindowMs,
                rateLimitMaxFailures: options?.rateLimitMaxFailures,
                bootstrapOperatorsJson: options?.bootstrapOperatorsJson !== undefined
                    ? options.bootstrapOperatorsJson
                    : process.env.PROMO_OPERATORS_JSON,
                nowImpl
            });

            const instanceRecord = {
                ctx,
                portalStore,
                ownsPortalStore,
                closed: false
            };
            activeInstances.add(instanceRecord);

            const checkOrigin = (req) => {
                if (typeof ctx?.isOriginAllowed === 'function') {
                    return Boolean(ctx.isOriginAllowed(req));
                }
                return fallbackIsOriginAllowed(req);
            };

            const getSessionManager = () => ctx?.sessionManager || null;

            const findActiveEnvSession = (tenantId, subjectId) => {
                const sm = getSessionManager();
                if (!sm) return null;
                if (typeof sm.findActiveSessionForEnvironment === 'function') {
                    return sm.findActiveSessionForEnvironment(tenantId, subjectId);
                }
                if (typeof sm.getActiveSessionForEnvironment === 'function') {
                    return sm.getActiveSessionForEnvironment(tenantId, subjectId);
                }
                return null;
            };

            const allowPrivateProxyHosts = Boolean(options?.allowPrivateProxyHosts);

            const listAllOwnedEnvironments = (operator) => {
                const sm = getSessionManager();
                const baasStore = sm?.store;
                if (!baasStore || typeof baasStore.listEnvironments !== 'function') {
                    return [];
                }
                const owned = [];
                const pageSize = 200;
                let offset = 0;
                for (;;) {
                    const res = baasStore.listEnvironments({
                        tenantId: operator.tenantId,
                        operatorId: operator.username,
                        includeDeleted: false,
                        limit: pageSize,
                        offset
                    });
                    const batch = Array.isArray(res?.items) ? res.items : [];
                    if (batch.length === 0) break;
                    for (const env of batch) {
                        if (isEnvironmentOwnedByOperator(env, operator)) {
                            owned.push(env);
                        }
                    }
                    offset += batch.length;
                    if (batch.length < pageSize || offset >= Number(res?.total || 0)) break;
                }
                return owned;
            };

            const authenticateOperator = (req, res, sendJson) => {
                if (!checkOrigin(req)) {
                    sendJson(res, 403, { error: '请求来源不被允许', code: 'origin_not_allowed' });
                    return null;
                }
                const rawToken = extractBearerToken(req);
                if (!rawToken || !rawToken.startsWith(PROMO_TOKEN_PREFIX)) {
                    sendJson(res, 401, { error: '请先登录地推操作员账号', code: 'promo_auth_required' });
                    return null;
                }
                const verified = portalStore.verifyWebSession(rawToken);
                if (!verified || !verified.operator) {
                    sendJson(res, 401, { error: '登录会话已失效，请重新登录', code: 'promo_session_invalid' });
                    return null;
                }
                return { token: rawToken, ...verified };
            };

            const authenticateS2sManager = (req, res, sendJson) => {
                const principal = typeof ctx?.authenticateS2s === 'function'
                    ? ctx.authenticateS2s(req)
                    : null;
                if (!principal) {
                    sendJson(res, 401, { error: '需要有效的 S2S Bearer 令牌', code: 's2s_unauthorized' });
                    return null;
                }
                if (!hasPrincipalScope(principal, 'sessions:write')) {
                    sendJson(res, 403, { error: 'S2S 令牌缺少 sessions:write 权限', code: 's2s_scope_denied' });
                    return null;
                }
                return principal;
            };

            const syncSubmissionToVault = async ({
                submission,
                operator,
                credentials = null,
                recoveryEmail = '',
                recoveryPhone = ''
            }) => {
                const bridgeCfg = resolveVaultBridgeConfig(options, ctx);
                if (!bridgeCfg.configured) {
                    const updated = portalStore.updateSubmissionSync(submission.id, {
                        vaultSyncStatus: 'unconfigured',
                        vaultBundleSynced: false,
                        vaultSyncError: null
                    });
                    return { submission: updated, originConflict: false };
                }

                const acctId = submission.acctId;
                const ingestPayload = {
                    email: submission.email,
                    acctId,
                    tenantId: operator.tenantId,
                    productId: submission.productId || DEFAULT_PROMO_PRODUCT_ID,
                    platformType: submission.platformType || 'google',
                    expectedSourceOperator: operator.username,
                    expectedPromoUserId: operator.id,
                    payload: {
                        source: 'promo-cloud',
                        operatorId: operator.username,
                        operatorDisplayName: operator.displayName,
                        promoUserId: operator.id,
                        environmentSubjectId: submission.environmentSubjectId,
                        ...(submission.sessionId ? { sessionId: submission.sessionId } : {}),
                        ...(submission.note ? { note: submission.note } : {})
                    },
                    ...(credentials ? { credentials } : {}),
                    accountPatch: {
                        stage: 'promo_submitted',
                        lastEvent: 'promo_submitted',
                        ...(recoveryEmail ? { recoveryEmail } : {}),
                        ...(recoveryPhone ? { recoveryPhone } : {})
                    },
                    event: {
                        clientEventId: `promo-submit-${submission.id}`,
                        eventType: 'promo_account_submitted',
                        stage: 'promo_submitted',
                        payload: {
                            source: 'promo-cloud',
                            operatorId: operator.username,
                            environmentSubjectId: submission.environmentSubjectId
                        }
                    }
                };

                let vaultAccountId = submission.vaultAccountId || null;
                let vaultDeviceId = submission.vaultDeviceId || acctId;
                try {
                    const ingestRes = await postVaultBridgeJson(bridgeCfg, '/api/v1/accounts/ingest', ingestPayload);
                    vaultAccountId = ingestRes?.json?.accountId || ingestRes?.json?.account?.id || vaultAccountId || acctId;
                    vaultDeviceId = ingestRes?.json?.deviceId || vaultDeviceId || acctId;
                } catch (err) {
                    const isOriginConflict = Number(err?.status) === 409 || err?.code === 'account_origin_conflict';
                    const updated = portalStore.updateSubmissionSync(submission.id, {
                        vaultSyncStatus: 'failed',
                        vaultAccountId: isOriginConflict ? null : vaultAccountId,
                        vaultDeviceId: isOriginConflict ? null : vaultDeviceId,
                        vaultBundleSynced: false,
                        vaultSyncError: isOriginConflict
                            ? 'account_origin_conflict'
                            : (sanitizeVaultSyncError(err) || 'vault_ingest_failed')
                    });
                    return { submission: updated, originConflict: isOriginConflict };
                }

                // Best-effort browser snapshot push to Studio Vault (storageMode='snapshot').
                // Pass baseRevision: 0 only on initial push; omit on subsequent updates/retries to avoid 409 version_conflict.
                const priorForEmail = portalStore.listSubmissions({
                    operatorId: operator.id,
                    tenantId: operator.tenantId,
                    email: submission.email,
                    limit: 20,
                    offset: 0
                });
                const hasPriorSyncedBundle = Boolean(submission.vaultBundleSynced)
                    || (Array.isArray(priorForEmail?.items) && priorForEmail.items.some((item) => item.vaultBundleSynced));
                let bundleSynced = Boolean(submission.vaultBundleSynced);
                let bundleErr = null;
                const sm = getSessionManager();
                if (sm?.store && typeof sm.store.readEnvironmentProfileBundle === 'function') {
                    try {
                        const envBundle = await sm.store.readEnvironmentProfileBundle(
                            operator.tenantId,
                            submission.environmentSubjectId
                        );
                        if (envBundle?.exists && envBundle.profileSpec) {
                            const mappedSpec = mapProfileSpecForVaultAccount(envBundle.profileSpec, acctId);
                            if (mappedSpec) {
                                const bundleBody = {
                                    accountIdOrEmail: submission.email,
                                    ...(vaultAccountId ? { accountId: vaultAccountId } : {}),
                                    profileSpec: mappedSpec,
                                    ...(envBundle.storageState !== null && envBundle.storageState !== undefined
                                        ? { storageState: envBundle.storageState }
                                        : {}),
                                    storageMode: 'snapshot',
                                    ...(!hasPriorSyncedBundle ? { baseRevision: 0 } : {})
                                };
                                const bundleRes = await postVaultBridgeJson(
                                    bridgeCfg,
                                    `/api/v1/devices/${encodeURIComponent(acctId)}/bundle`,
                                    bundleBody
                                );
                                bundleSynced = true;
                                if (bundleRes?.json?.deviceId) {
                                    vaultDeviceId = String(bundleRes.json.deviceId);
                                }
                            }
                        }
                    } catch (err) {
                        bundleSynced = false;
                        bundleErr = `bundle_sync: ${sanitizeVaultSyncError(err) || 'failed'}`;
                    }
                }

                const updated = portalStore.updateSubmissionSync(submission.id, {
                    vaultSyncStatus: 'synced',
                    vaultAccountId,
                    vaultDeviceId,
                    vaultBundleSynced: bundleSynced,
                    vaultSyncError: bundleErr
                });
                return { submission: updated, originConflict: false };
            };

            // ---------------------------------------------------------------
            // 1. GET /api/ext/promo/health
            // ---------------------------------------------------------------
            router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/health`, ({ res, sendJson }) => {
                const bridgeCfg = resolveVaultBridgeConfig(options, ctx);
                sendJson(res, 200, {
                    ok: true,
                    plugin: CLOUD_PLUGIN_ID,
                    portalEnabled: true,
                    vaultBridgeConfigured: bridgeCfg.configured
                });
                return true;
            });

            // ---------------------------------------------------------------
            // 2. POST /api/ext/promo/auth/login
            // ---------------------------------------------------------------
            router.add('POST', `${CLOUD_PLUGIN_MOUNT_PREFIX}/auth/login`, async ({ req, res, clientIp, sendJson, readJsonBody }) => {
                if (!checkOrigin(req)) {
                    sendJson(res, 403, { error: '请求来源不被允许', code: 'origin_not_allowed' });
                    return true;
                }
                const body = await readJsonBody(req);
                try {
                    const result = portalStore.login({
                        username: body?.username,
                        password: body?.password,
                        ip: clientIp || req.socket?.remoteAddress || '',
                        userAgent: String(req.headers['user-agent'] || '')
                    });
                    sendJson(res, 200, {
                        ok: true,
                        token: result.token,
                        operator: {
                            id: result.operator.id,
                            username: result.operator.username,
                            displayName: result.operator.displayName,
                            tenantId: result.operator.tenantId
                        },
                        expiresAt: result.expiresAt
                    }, {
                        'Cache-Control': 'no-store',
                        Pragma: 'no-cache'
                    });
                } catch (err) {
                    const status = Number(err?.status) || 401;
                    const extraHeaders = err?.retryAfterSec ? { 'Retry-After': String(err.retryAfterSec) } : {};
                    sendJson(res, status, {
                        error: err?.message || '登录失败',
                        code: err?.code || 'login_failed',
                        ...(err?.retryAfterSec ? { retryAfterSec: err.retryAfterSec } : {})
                    }, extraHeaders);
                }
                return true;
            });

            // ---------------------------------------------------------------
            // 3. POST /api/ext/promo/auth/logout
            // ---------------------------------------------------------------
            router.add('POST', `${CLOUD_PLUGIN_MOUNT_PREFIX}/auth/logout`, ({ req, res, sendJson }) => {
                const auth = authenticateOperator(req, res, sendJson);
                if (!auth) return true;
                portalStore.revokeWebSession(auth.token);
                sendJson(res, 200, { ok: true, loggedOut: true });
                return true;
            });

            // ---------------------------------------------------------------
            // 4. GET /api/ext/promo/auth/me
            // ---------------------------------------------------------------
            router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/auth/me`, ({ req, res, sendJson }) => {
                const auth = authenticateOperator(req, res, sendJson);
                if (!auth) return true;
                const { operator } = auth;
                const ownedEnvs = listAllOwnedEnvironments(operator);
                let runningSessions = 0;
                for (const env of ownedEnvs) {
                    const active = findActiveEnvSession(operator.tenantId, env.subjectId);
                    if (active?.sessionId) runningSessions += 1;
                }
                const subStats = portalStore.getOperatorSubmissionStats(operator.id);
                const bridgeCfg = resolveVaultBridgeConfig(options, ctx);
                sendJson(res, 200, {
                    ok: true,
                    operator: {
                        id: operator.id,
                        username: operator.username,
                        displayName: operator.displayName,
                        tenantId: operator.tenantId
                    },
                    stats: {
                        environmentsTotal: ownedEnvs.length,
                        runningSessions,
                        ...subStats
                    },
                    vaultBridgeConfigured: bridgeCfg.configured
                }, {
                    'Cache-Control': 'no-store'
                });
                return true;
            });

            // ---------------------------------------------------------------
            // 5. POST /api/ext/promo/browsers/launch
            // ---------------------------------------------------------------
            router.add('POST', `${CLOUD_PLUGIN_MOUNT_PREFIX}/browsers/launch`, async ({ req, res, sendJson, readJsonBody }) => {
                const auth = authenticateOperator(req, res, sendJson);
                if (!auth) return true;
                const sm = getSessionManager();
                if (!sm || typeof sm.createSessionInternal !== 'function') {
                    sendJson(res, 503, { error: '云端浏览器会话服务未就绪', code: 'session_manager_unavailable' });
                    return true;
                }
                const { operator } = auth;
                const body = await readJsonBody(req);

                const rawSubjectId = body?.subjectId !== undefined && body?.subjectId !== null
                    ? String(body.subjectId).trim()
                    : '';
                let subjectId;
                if (rawSubjectId) {
                    subjectId = assertValidPromoSubjectId(rawSubjectId, 'subjectId');
                    const existingEnv = sm.store?.getEnvironment?.(operator.tenantId, subjectId) || null;
                    if (existingEnv && !isEnvironmentOwnedByOperator(existingEnv, operator)) {
                        sendJson(res, 403, {
                            error: '无权访问他人云端浏览器环境',
                            code: 'operator_environment_forbidden'
                        });
                        return true;
                    }
                    const activeSess = findActiveEnvSession(operator.tenantId, subjectId);
                    if (activeSess && !activeSess.pending && !isSessionOwnedByOperator(activeSess, operator)) {
                        sendJson(res, 403, {
                            error: '无权访问他人云端浏览器环境',
                            code: 'operator_environment_forbidden'
                        });
                        return true;
                    }
                    if (activeSess?.pending) {
                        sendJson(res, 409, {
                            error: '该云端浏览器环境正在启动中，请稍候重试',
                            code: 'environment_starting'
                        });
                        return true;
                    }
                } else {
                    subjectId = generateOperatorSubjectId(operator.username);
                }

                const cleanStartUrl = assertValidOptionalStartUrl(body?.startUrl, {
                    allowPrivate: allowPrivateProxyHosts
                });
                const cleanProxy = assertValidOptionalProxy(body?.proxy, {
                    allowPrivate: allowPrivateProxyHosts
                });
                const cleanLabel = String(body?.subjectLabel || '').replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 120)
                    || subjectId;

                const virtualPrincipal = {
                    id: `promo-op:${operator.id}`,
                    tenantId: operator.tenantId,
                    productId: DEFAULT_PROMO_PRODUCT_ID,
                    scopes: ['sessions:write', 'sessions:read', 'sessions:delete']
                };

                const launched = await sm.createSessionInternal({
                    tenantId: operator.tenantId,
                    sessionMode: 'persistent',
                    executionPolicy: 'cloud_only',
                    subjectId,
                    subjectLabel: cleanLabel,
                    operatorId: operator.username,
                    embed: body?.embed !== undefined ? Boolean(body.embed) : true,
                    ...(cleanStartUrl ? { startUrl: cleanStartUrl } : {}),
                    ...(cleanProxy !== undefined ? { proxy: cleanProxy } : {}),
                    ...(body?.fingerprintPreset !== undefined && body?.fingerprintPreset !== null
                        ? { fingerprintPreset: body.fingerprintPreset }
                        : {}),
                    metadata: {
                        source: 'promo-cloud',
                        promoUserId: operator.id,
                        operatorId: operator.username,
                        operatorDisplayName: operator.displayName
                    }
                }, virtualPrincipal);

                sendJson(res, 200, {
                    ok: true,
                    sessionId: launched.sessionId,
                    subjectId: launched.subjectId || subjectId,
                    subjectLabel: launched.subjectLabel || cleanLabel,
                    viewerUrl: launched.viewerUrl,
                    launchTicket: launched.launchTicket,
                    ticketExpiresAt: launched.ticketExpiresAt,
                    expiresAt: launched.expiresAt,
                    reused: Boolean(launched.reused)
                }, {
                    'Cache-Control': 'no-store'
                });
                return true;
            });

            // ---------------------------------------------------------------
            // 6. POST /api/ext/promo/browsers/:sessionId/stop
            // ---------------------------------------------------------------
            router.add('POST', STOP_BROWSER_RE, async ({ req, res, pathname, sendJson, readJsonBody }) => {
                const auth = authenticateOperator(req, res, sendJson);
                if (!auth) return true;
                const sm = getSessionManager();
                if (!sm || typeof sm.stopSession !== 'function') {
                    sendJson(res, 503, { error: '云端浏览器会话服务未就绪', code: 'session_manager_unavailable' });
                    return true;
                }
                const match = STOP_BROWSER_RE.exec(pathname);
                const sessionId = safeDecodeParam(match?.[1] || '');
                if (!sessionId) {
                    sendJson(res, 400, { error: 'sessionId 必填', code: 'invalid_session_id' });
                    return true;
                }

                const { operator } = auth;
                const liveSummary = sm.getSessionSummary?.(sessionId) || null;
                const storedRec = !liveSummary ? (sm.store?.getSessionRecord?.(sessionId) || null) : null;
                const target = liveSummary || storedRec;
                if (!target) {
                    sendJson(res, 404, { error: '会话不存在', code: 'session_not_found' });
                    return true;
                }
                if (!isSessionOwnedByOperator(target, operator)) {
                    sendJson(res, 403, {
                        error: '无权停止他人云端浏览器会话',
                        code: 'operator_environment_forbidden'
                    });
                    return true;
                }

                let reason = 'operator_stopped';
                try {
                    const body = await readJsonBody(req);
                    if (body?.reason && String(body.reason).trim()) {
                        reason = String(body.reason).trim().slice(0, 64);
                    }
                } catch {
                    // allow empty body on POST stop
                }

                if (!liveSummary) {
                    sendJson(res, 200, { ok: true, sessionId, stopped: true, alreadyStopped: true });
                    return true;
                }

                const stopRes = await sm.stopSession(sessionId, { reason });
                sendJson(res, 200, {
                    ok: true,
                    sessionId,
                    stopped: Boolean(stopRes?.stopped ?? true),
                    reason
                });
                return true;
            });

            // ---------------------------------------------------------------
            // 7. GET /api/ext/promo/my/environments
            // ---------------------------------------------------------------
            router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/my/environments`, ({ req, res, sendJson }) => {
                const auth = authenticateOperator(req, res, sendJson);
                if (!auth) return true;
                const { operator } = auth;
                const ownedEnvs = listAllOwnedEnvironments(operator);
                const latestSubMap = portalStore.getLatestSubmissionsByEnvironment(operator.id, operator.tenantId);

                const items = ownedEnvs.map((env) => {
                    const active = findActiveEnvSession(operator.tenantId, env.subjectId);
                    return {
                        subjectId: env.subjectId,
                        subjectLabel: env.subjectLabel || env.subjectId,
                        profileId: env.profileId,
                        status: env.status,
                        isRunning: Boolean(active?.sessionId),
                        activeSessionId: active?.sessionId || null,
                        sessionCount: Number(env.sessionCount || 0),
                        totalDurationSec: Number(env.totalDurationSec || 0),
                        lastUsedAt: env.lastUsedAt || null,
                        createdAt: env.createdAt || null,
                        latestSubmission: latestSubMap.get(env.subjectId) || null
                    };
                });

                sendJson(res, 200, {
                    ok: true,
                    items,
                    total: items.length
                }, {
                    'Cache-Control': 'no-store'
                });
                return true;
            });

            // ---------------------------------------------------------------
            // 8. GET /api/ext/promo/my/submissions
            // ---------------------------------------------------------------
            router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/my/submissions`, ({ req, res, reqUrl, sendJson }) => {
                const auth = authenticateOperator(req, res, sendJson);
                if (!auth) return true;
                const { operator } = auth;
                const sp = reqUrl.searchParams;
                const listed = portalStore.listSubmissions({
                    operatorId: operator.id,
                    tenantId: operator.tenantId,
                    vaultSyncStatus: sp.get('vaultSyncStatus') || null,
                    limit: sp.get('limit'),
                    offset: sp.get('offset')
                });
                sendJson(res, 200, {
                    ok: true,
                    ...listed
                }, {
                    'Cache-Control': 'no-store'
                });
                return true;
            });

            // ---------------------------------------------------------------
            // 9. POST /api/ext/promo/accounts/submit
            // ---------------------------------------------------------------
            router.add('POST', `${CLOUD_PLUGIN_MOUNT_PREFIX}/accounts/submit`, async ({ req, res, sendJson, readJsonBody }) => {
                const auth = authenticateOperator(req, res, sendJson);
                if (!auth) return true;
                const sm = getSessionManager();
                const { operator } = auth;
                const body = await readJsonBody(req);

                const normEmail = assertValidPromoEmail(body?.email);
                const subjectId = assertValidPromoSubjectId(body?.subjectId ?? body?.environmentSubjectId, 'subjectId');
                const env = sm?.store?.getEnvironment?.(operator.tenantId, subjectId) || null;
                const activeSess = findActiveEnvSession(operator.tenantId, subjectId);

                if (!env && !activeSess) {
                    sendJson(res, 404, { error: '对应的云端浏览器环境不存在', code: 'environment_not_found' });
                    return true;
                }
                if (env && !isEnvironmentOwnedByOperator(env, operator)) {
                    sendJson(res, 403, { error: '无权提交他人云端环境的账号', code: 'operator_environment_forbidden' });
                    return true;
                }
                if (activeSess && !activeSess.pending && !isSessionOwnedByOperator(activeSess, operator)) {
                    sendJson(res, 403, { error: '无权提交他人云端环境的账号', code: 'operator_environment_forbidden' });
                    return true;
                }
                if (activeSess?.pending) {
                    sendJson(res, 409, { error: '该云端环境正在启动中，请稍后再提交', code: 'environment_starting' });
                    return true;
                }

                const requestedSessionId = body?.sessionId ? String(body.sessionId).trim() : null;
                if (requestedSessionId) {
                    const reqSess = sm?.getSessionSummary?.(requestedSessionId)
                        || sm?.store?.getSessionRecord?.(requestedSessionId)
                        || null;
                    if (reqSess && !isSessionOwnedByOperator(reqSess, operator)) {
                        sendJson(res, 403, { error: '无权关联他人会话 ID', code: 'operator_environment_forbidden' });
                        return true;
                    }
                }

                const stopSessionFirst = body?.stopSessionFirst !== false;
                const effectiveSessionId = activeSess?.sessionId || requestedSessionId || env?.lastSessionId || null;
                if (activeSess?.pending && !activeSess?.sessionId) {
                    sendJson(res, 409, { error: '该云端环境正在启动中，请稍后再提交', code: 'environment_starting' });
                    return true;
                }
                if (activeSess?.sessionId && stopSessionFirst && typeof sm?.stopSession === 'function') {
                    // Strictly graceful stop before reading profile/storage snapshot (AGENTS.md §5)
                    await sm.stopSession(activeSess.sessionId, { reason: 'promo_account_submitted' });
                }

                const acctId = computeDeterministicAcctId(normEmail);
                const platformType = String(body?.platformType || 'google').replace(/[^A-Za-z0-9._-]/g, '').slice(0, 40) || 'google';
                const note = sanitizePromoNote(body?.note);

                // Extract sensitive credentials ONLY into ephemeral local variables — NEVER persisted to promo-portal.sqlite
                const rawPassword = typeof body?.password === 'string' && body.password ? body.password : '';
                const rawTotpSecret = typeof body?.totpSecret === 'string' && body.totpSecret.trim() ? body.totpSecret.trim() : '';
                const rawOtpauthUri = typeof body?.otpauthUri === 'string' && body.otpauthUri.trim() ? body.otpauthUri.trim() : '';
                const rawRecoveryEmail = typeof body?.recoveryEmail === 'string' && body.recoveryEmail.trim()
                    ? body.recoveryEmail.trim().slice(0, 254)
                    : '';
                const rawRecoveryPhone = typeof body?.recoveryPhone === 'string' && body.recoveryPhone.trim()
                    ? body.recoveryPhone.trim().slice(0, 64)
                    : '';

                const credentials = (rawPassword || rawTotpSecret || rawOtpauthUri)
                    ? {
                        ...(rawPassword ? { password: rawPassword } : {}),
                        ...(rawTotpSecret ? { totpSecret: rawTotpSecret } : {}),
                        ...(rawOtpauthUri ? { otpauthUri: rawOtpauthUri } : {}),
                        sourceVia: 'promo-cloud'
                    }
                    : null;

                const bridgeCfg = resolveVaultBridgeConfig(options, ctx);
                const initialRecord = portalStore.createSubmission({
                    operatorId: operator.id,
                    operatorUsername: operator.username,
                    tenantId: operator.tenantId,
                    productId: DEFAULT_PROMO_PRODUCT_ID,
                    email: normEmail,
                    acctId,
                    environmentSubjectId: subjectId,
                    sessionId: effectiveSessionId,
                    platformType,
                    note,
                    vaultSyncStatus: bridgeCfg.configured ? 'pending' : 'unconfigured'
                });

                const syncResult = await syncSubmissionToVault({
                    submission: initialRecord,
                    operator,
                    credentials,
                    recoveryEmail: rawRecoveryEmail,
                    recoveryPhone: rawRecoveryPhone
                });

                if (syncResult.originConflict) {
                    sendJson(res, 409, {
                        ok: false,
                        error: '该邮箱已归属其他来源或操作员，拒绝覆盖',
                        code: 'account_origin_conflict',
                        submission: syncResult.submission
                    }, {
                        'Cache-Control': 'no-store'
                    });
                    return true;
                }

                sendJson(res, 200, {
                    ok: true,
                    submission: syncResult.submission
                }, {
                    'Cache-Control': 'no-store'
                });
                return true;
            });

            // ---------------------------------------------------------------
            // 10. POST /api/ext/promo/submissions/:id/retry
            // ---------------------------------------------------------------
            router.add('POST', RETRY_SUBMISSION_RE, async ({ req, res, pathname, sendJson }) => {
                const auth = authenticateOperator(req, res, sendJson);
                if (!auth) return true;
                const { operator } = auth;
                const match = RETRY_SUBMISSION_RE.exec(pathname);
                const submissionId = safeDecodeParam(match?.[1] || '');
                const existing = portalStore.getSubmissionById(submissionId);
                if (!existing) {
                    sendJson(res, 404, { error: '提交记录不存在', code: 'submission_not_found' });
                    return true;
                }
                if (existing.operatorId !== operator.id || existing.tenantId !== operator.tenantId) {
                    sendJson(res, 403, { error: '无权重试他人提交记录', code: 'operator_submission_forbidden' });
                    return true;
                }

                const bridgeCfg = resolveVaultBridgeConfig(options, ctx);
                if (!bridgeCfg.configured) {
                    sendJson(res, 503, { error: '管理端同步桥未配置', code: 'vault_bridge_unconfigured' });
                    return true;
                }

                // Gracefully stop running browser on this environment if active so snapshot is fresh & consistent
                const sm = getSessionManager();
                const activeSess = findActiveEnvSession(operator.tenantId, existing.environmentSubjectId);
                if (activeSess?.sessionId && isSessionOwnedByOperator(activeSess, operator) && typeof sm?.stopSession === 'function') {
                    await sm.stopSession(activeSess.sessionId, { reason: 'promo_submission_retry' });
                }

                const syncResult = await syncSubmissionToVault({
                    submission: existing,
                    operator,
                    credentials: null
                });
                if (syncResult.originConflict) {
                    sendJson(res, 409, {
                        ok: false,
                        error: '该邮箱已归属其他来源或操作员，拒绝覆盖',
                        code: 'account_origin_conflict',
                        submission: syncResult.submission
                    }, {
                        'Cache-Control': 'no-store'
                    });
                    return true;
                }
                sendJson(res, 200, {
                    ok: true,
                    submission: syncResult.submission
                }, {
                    'Cache-Control': 'no-store'
                });
                return true;
            });

            // ---------------------------------------------------------------
            // 11. S2S Operator Management APIs (/api/ext/promo/s2s/*)
            // ---------------------------------------------------------------
            router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/s2s/operators`, ({ req, res, reqUrl, sendJson }) => {
                const principal = authenticateS2sManager(req, res, sendJson);
                if (!principal) return true;
                const sp = reqUrl.searchParams;
                const reqTenant = String(sp.get('tenantId') || '').trim();
                let effectiveTenant = reqTenant || null;
                if (principal.tenantId && principal.tenantId !== '*') {
                    if (reqTenant && reqTenant !== principal.tenantId) {
                        sendJson(res, 403, { error: '跨租户查询被拒绝', code: 'tenant_mismatch' });
                        return true;
                    }
                    effectiveTenant = principal.tenantId;
                }
                const listed = portalStore.listOperators({
                    status: sp.get('status') || null,
                    tenantId: effectiveTenant,
                    search: sp.get('search') || null,
                    limit: sp.get('limit'),
                    offset: sp.get('offset')
                });
                sendJson(res, 200, { ok: true, ...listed });
                return true;
            });

            router.add('POST', `${CLOUD_PLUGIN_MOUNT_PREFIX}/s2s/operators`, async ({ req, res, sendJson, readJsonBody }) => {
                const principal = authenticateS2sManager(req, res, sendJson);
                if (!principal) return true;
                const body = await readJsonBody(req);
                const reqTenant = body?.tenantId !== undefined && body?.tenantId !== null
                    ? String(body.tenantId).trim()
                    : '';
                let effectiveTenant = reqTenant || DEFAULT_PROMO_TENANT_ID;
                if (principal.tenantId && principal.tenantId !== '*') {
                    if (reqTenant && reqTenant !== principal.tenantId) {
                        sendJson(res, 403, { error: '跨租户创建操作员被拒绝', code: 'tenant_mismatch' });
                        return true;
                    }
                    effectiveTenant = principal.tenantId;
                }
                const created = portalStore.createOperator({
                    username: body?.username,
                    password: body?.password,
                    displayName: body?.displayName,
                    tenantId: effectiveTenant,
                    status: body?.status || 'active'
                });
                sendJson(res, 201, { ok: true, operator: created });
                return true;
            });

            router.add('PATCH', S2S_OPERATOR_ID_RE, async ({ req, res, pathname, sendJson, readJsonBody }) => {
                const principal = authenticateS2sManager(req, res, sendJson);
                if (!principal) return true;
                const match = S2S_OPERATOR_ID_RE.exec(pathname);
                const operatorId = safeDecodeParam(match?.[1] || '');
                const existing = portalStore.getOperatorById(operatorId);
                if (!existing) {
                    sendJson(res, 404, { error: '地推员账号不存在', code: 'operator_not_found' });
                    return true;
                }
                const body = await readJsonBody(req);
                if (principal.tenantId && principal.tenantId !== '*') {
                    if (existing.tenantId !== principal.tenantId) {
                        sendJson(res, 403, { error: '跨租户修改操作员被拒绝', code: 'tenant_mismatch' });
                        return true;
                    }
                    if (body?.tenantId && String(body.tenantId).trim() !== principal.tenantId) {
                        sendJson(res, 403, { error: '跨租户修改操作员被拒绝', code: 'tenant_mismatch' });
                        return true;
                    }
                }
                const prevTenantId = existing.tenantId;
                const updated = portalStore.updateOperator(operatorId, {
                    displayName: body?.displayName,
                    password: body?.password,
                    tenantId: body?.tenantId,
                    status: body?.status
                });
                const sm = getSessionManager();
                if (
                    updated
                    && (updated.status === 'disabled' || updated.tenantId !== prevTenantId)
                    && typeof sm?.stopSessionsByOperator === 'function'
                ) {
                    const kickReason = updated.status === 'disabled' ? 'operator_disabled' : 'operator_tenant_changed';
                    await sm.stopSessionsByOperator(prevTenantId, updated.username, kickReason);
                }
                sendJson(res, 200, { ok: true, operator: updated });
                return true;
            });

            router.add('GET', `${CLOUD_PLUGIN_MOUNT_PREFIX}/s2s/submissions`, ({ req, res, reqUrl, sendJson }) => {
                const principal = authenticateS2sManager(req, res, sendJson);
                if (!principal) return true;
                const sp = reqUrl.searchParams;
                const reqTenant = String(sp.get('tenantId') || '').trim();
                let effectiveTenant = reqTenant || null;
                if (principal.tenantId && principal.tenantId !== '*') {
                    if (reqTenant && reqTenant !== principal.tenantId) {
                        sendJson(res, 403, { error: '跨租户查询被拒绝', code: 'tenant_mismatch' });
                        return true;
                    }
                    effectiveTenant = principal.tenantId;
                }
                const listed = portalStore.listSubmissions({
                    operatorId: sp.get('operatorId') || null,
                    operatorUsername: sp.get('operatorUsername') || sp.get('username') || null,
                    tenantId: effectiveTenant,
                    email: sp.get('email') || null,
                    environmentSubjectId: sp.get('environmentSubjectId') || sp.get('subjectId') || null,
                    vaultSyncStatus: sp.get('vaultSyncStatus') || null,
                    limit: sp.get('limit'),
                    offset: sp.get('offset')
                });
                sendJson(res, 200, { ok: true, ...listed });
                return true;
            });
        },
        close(targetCtx = null) {
            if (targetCtx) {
                for (const inst of [...activeInstances]) {
                    if (inst.ctx === targetCtx) {
                        if (inst.ownsPortalStore && !inst.closed) {
                            inst.closed = true;
                            inst.portalStore.close();
                        }
                        activeInstances.delete(inst);
                    }
                }
                return;
            }
            if (activeInstances.size > 1) {
                // When singleton `cloudPlugin` is shared by multiple concurrent servers in tests,
                // close only instances whose paired sessionManager store has already closed.
                let closedAny = false;
                for (const inst of [...activeInstances]) {
                    let parentClosed = false;
                    const baasStore = inst.ctx?.sessionManager?.store;
                    if (baasStore && typeof baasStore.getEnvironment === 'function') {
                        try {
                            baasStore.getEnvironment('__close_probe__', '__close_probe__');
                        } catch {
                            parentClosed = true;
                        }
                    }
                    if (parentClosed) {
                        if (inst.ownsPortalStore && !inst.closed) {
                            inst.closed = true;
                            inst.portalStore.close();
                        }
                        activeInstances.delete(inst);
                        closedAny = true;
                    }
                }
                if (closedAny) return;
            }
            for (const inst of [...activeInstances]) {
                if (inst.ownsPortalStore && !inst.closed) {
                    inst.closed = true;
                    inst.portalStore.close();
                }
                activeInstances.delete(inst);
            }
        }
    };
}

export const cloudPlugin = createPromoChannelCloudPlugin();
export default cloudPlugin;
