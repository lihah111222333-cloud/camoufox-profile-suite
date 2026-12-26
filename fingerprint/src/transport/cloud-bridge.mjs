// SPDX-License-Identifier: AGPL-3.0-or-later
// Desktop Cloud Bridge: built-in 5-second cryptographic UDP port-knocking +
// TLS-pinned reverse proxy (HTTP + WebSocket) so Camoufox Studio Desktop App
// can directly knock, log in, manage sub-users/hot-updates, and view live
// zero-local-data cloud browser streams inside the app without TLS cert prompts.

import crypto from 'node:crypto';
import dgram from 'node:dgram';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import zlib from 'node:zlib';

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __bridgeFilename = fileURLToPath(import.meta.url);
const __bridgeDirname = path.dirname(__bridgeFilename);

function loadBundledCloudDefaults() {
    let queryDefaults = '';
    try {
        queryDefaults = new URL(import.meta.url).searchParams.get('defaults') || '';
    } catch {
        queryDefaults = '';
    }
    const explicitFile = queryDefaults || String(process.env.CAMOUFOX_CLOUD_DEFAULTS_FILE || '').trim();
    const candidates = explicitFile
        ? [path.resolve(explicitFile)]
        : [
            path.join(__bridgeDirname, 'cloud-defaults.json'),
            path.resolve(__bridgeDirname, '..', 'desktop', 'cloud-defaults.json'),
            path.resolve(__bridgeDirname, '..', '..', 'desktop', 'cloud-defaults.json'),
            path.resolve(__bridgeDirname, '..', '..', '..', 'desktop', 'cloud-defaults.json')
        ];
    for (const candidate of candidates) {
        try {
            if (!fs.existsSync(candidate)) continue;
            const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8'));
            if (parsed && typeof parsed === 'object') return parsed;
        } catch {
            // ignore unreadable defaults
        }
    }
    return {};
}

const BUNDLED_CLOUD_DEFAULTS = loadBundledCloudDefaults();

export const DEFAULT_CLOUD_CONFIG = Object.freeze({
    serverUrl: String(BUNDLED_CLOUD_DEFAULTS.serverUrl || 'https://156.240.236.16:8443').trim(),
    knockToken: String(BUNDLED_CLOUD_DEFAULTS.knockToken || '').trim(),
    tlsFingerprintSha256: String(
        BUNDLED_CLOUD_DEFAULTS.tlsFingerprintSha256
        || 'F9:52:BB:91:08:EC:B8:B4:09:AF:7E:F6:11:F7:47:8B:7A:E7:BE:AD:98:7B:3E:9A:DC:B4:DB:81:AC:88:8E:57'
    ).trim(),
    lastUsername: '',
    lastKnockedAt: null
});

export const OFFICIAL_CLOUD_GATEWAY_PINS = Object.freeze({
    'https://156.240.236.16:8443': 'F9:52:BB:91:08:EC:B8:B4:09:AF:7E:F6:11:F7:47:8B:7A:E7:BE:AD:98:7B:3E:9A:DC:B4:DB:81:AC:88:8E:57',
    'https://156.240.236.16:8444': 'F9:52:BB:91:08:EC:B8:B4:09:AF:7E:F6:11:F7:47:8B:7A:E7:BE:AD:98:7B:3E:9A:DC:B4:DB:81:AC:88:8E:57',
    'https://156.238.245.223:9443': '9A:00:7B:26:06:33:F6:DD:53:15:C7:E7:A8:3D:52:04:BA:C6:62:E9:95:59:F6:0F:16:BA:92:2C:52:C2:57:FD',
    'https://156.238.245.223:9444': '9A:00:7B:26:06:33:F6:DD:53:15:C7:E7:A8:3D:52:04:BA:C6:62:E9:95:59:F6:0F:16:BA:92:2C:52:C2:57:FD'
});

export function normalizeFingerprint(fp) {
    return String(fp || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase();
}

export function resolveCloudTlsPinForServer(
    serverUrl,
    candidatePin = '',
    { previousServerUrl = '', previousPin = '', bundledDefaults = DEFAULT_CLOUD_CONFIG } = {}
) {
    const targetKey = String(serverUrl || '').trim().replace(/\/+$/, '').toLowerCase();
    const prevKey = String(previousServerUrl || '').trim().replace(/\/+$/, '').toLowerCase();
    const bundledKey = String(bundledDefaults?.serverUrl || '').trim().replace(/\/+$/, '').toLowerCase();
    const bundledPin = String(bundledDefaults?.tlsFingerprintSha256 || '').trim();

    const knownTargetPin = (targetKey && targetKey === bundledKey && bundledPin)
        ? bundledPin
        : (OFFICIAL_CLOUD_GATEWAY_PINS[targetKey] || '');
    const knownTargetNorm = normalizeFingerprint(knownTargetPin);

    const foreignOfficialNorms = new Set();
    for (const [originKey, pin] of Object.entries(OFFICIAL_CLOUD_GATEWAY_PINS)) {
        if (originKey !== targetKey) {
            const n = normalizeFingerprint(pin);
            if (n && n !== knownTargetNorm) foreignOfficialNorms.add(n);
        }
    }
    if (bundledKey && bundledKey !== targetKey && bundledPin) {
        const n = normalizeFingerprint(bundledPin);
        if (n && n !== knownTargetNorm) foreignOfficialNorms.add(n);
    }

    const trimmedCandidate = String(candidatePin || '').trim();
    const candidateNorm = normalizeFingerprint(trimmedCandidate);
    const prevNorm = normalizeFingerprint(previousPin);
    const isStaleFromPrevServer = Boolean(
        prevKey && targetKey && prevKey !== targetKey && prevNorm && candidateNorm === prevNorm
    );
    const isForeignOfficialPin = Boolean(candidateNorm && foreignOfficialNorms.has(candidateNorm));

    if (knownTargetPin) {
        if (!trimmedCandidate || isForeignOfficialPin || isStaleFromPrevServer) {
            return knownTargetPin;
        }
        return trimmedCandidate;
    }
    if (isForeignOfficialPin || isStaleFromPrevServer) {
        return '';
    }
    return trimmedCandidate;
}

export function decodeKnockToken(rawToken) {
    const trimmed = String(rawToken || '').trim();
    if (!trimmed) return null;
    try {
        const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
        const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
        const decoded = JSON.parse(Buffer.from(normalized + pad, 'base64').toString('utf8'));
        if (!decoded || typeof decoded !== 'object') return null;
        const host = String(decoded.host || '').trim();
        const secret = String(decoded.secret || '').trim();
        const ports = Array.isArray(decoded.ports)
            ? decoded.ports.map((p) => Number(p)).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
            : [];
        const url = String(decoded.url || (host ? `https://${host}:8443` : '')).trim();
        if (!host || !secret || ports.length !== 3) return null;
        return { host, ports, secret, url };
    } catch {
        return null;
    }
}

export function selectVpn1Token(saved, bundled) {
    for (const cfg of [saved, bundled]) {
        const parsed = decodeKnockToken(cfg?.knockToken);
        if (parsed?.host === '156.238.245.223' && parsed.url === 'https://156.238.245.223:9443' &&
            parsed.ports.join(',') !== '43545,53182,49151') return cfg.knockToken;
    }
    return '';
}

export function normalizeCloudConfig(raw = {}) {
    const src = raw && typeof raw === 'object' ? raw : {};
    const explicitServerUrlRaw = typeof src.serverUrl === 'string' ? src.serverUrl.trim() : '';
    const hasExplicitToken = src.knockToken !== undefined;
    let token = String(hasExplicitToken ? src.knockToken : DEFAULT_CLOUD_CONFIG.knockToken).trim();
    let parsedToken = decodeKnockToken(token);
    let serverUrl = String(explicitServerUrlRaw || parsedToken?.url || DEFAULT_CLOUD_CONFIG.serverUrl).trim().replace(/\/+$/, '');
    if (serverUrl && !/^https?:\/\//i.test(serverUrl)) {
        serverUrl = `https://${serverUrl}`;
    }
    const finalServerUrl = serverUrl || DEFAULT_CLOUD_CONFIG.serverUrl;
    const isSameAsDefault = finalServerUrl.toLowerCase() === DEFAULT_CLOUD_CONFIG.serverUrl.toLowerCase();
    // Never silently bind tp5's bundled knock token or TLS pin onto a different custom host (e.g. vpn1)
    if (!isSameAsDefault && !hasExplicitToken) {
        token = '';
        parsedToken = null;
    }
    const tlsFingerprintSha256 = src.tlsFingerprintSha256 !== undefined
        ? String(src.tlsFingerprintSha256).trim()
        : (isSameAsDefault ? DEFAULT_CLOUD_CONFIG.tlsFingerprintSha256 : '');
    // Only migrate the retired VPN1 sequence when the installed bundle pins the same endpoint.
    const replacement = isSameAsDefault && finalServerUrl === 'https://156.238.245.223:9443'
        && parsedToken?.url === finalServerUrl && parsedToken.host === '156.238.245.223'
        && parsedToken.ports.join(',') === '43545,53182,49151'
        && normalizeFingerprint(tlsFingerprintSha256).length === 64
        && normalizeFingerprint(tlsFingerprintSha256) === normalizeFingerprint(DEFAULT_CLOUD_CONFIG.tlsFingerprintSha256)
        && selectVpn1Token(null, DEFAULT_CLOUD_CONFIG);
    return {
        serverUrl: finalServerUrl,
        serverUrlUserSet: Boolean(src.serverUrlUserSet),
        knockToken: replacement || token,
        tlsFingerprintSha256,
        lastUsername: String(src.lastUsername || '').trim(),
        lastKnockedAt: replacement ? null : src.lastKnockedAt || null
    };
}

export function buildKnockPacket({ step, port, secret, timestampMs = Date.now(), nonce = crypto.randomBytes(8).toString('hex') }) {
    const payloadToSign = `v1:${step}:${port}:${timestampMs}:${nonce}`;
    const hmac = crypto.createHmac('sha256', String(secret)).update(payloadToSign).digest('hex');
    return Buffer.from(`v1:${step}:${timestampMs}:${nonce}:${hmac}`, 'utf8');
}

function sendTcpKnockPacket(host, port, packetBuf, timeoutMs = 8000) {
    return new Promise((resolve, reject) => {
        const ipVersion = net.isIP(host);
        const connOpts = { host, port };
        if (ipVersion === 4 || ipVersion === 6) {
            connOpts.family = ipVersion;
        }
        const sock = net.createConnection(connOpts);
        sock.setNoDelay(true);
        let connected = false;
        let written = false;
        let settled = false;
        let lastErr = null;

        const finishOk = () => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try { sock.destroy(); } catch {}
            resolve();
        };

        const finishErr = (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try { sock.destroy(); } catch {}
            reject(err);
        };

        const timer = setTimeout(() => {
            // If payload was already written over a slow TUN/proxy that didn't relay FIN promptly,
            // don't abort prematurely on step delivery unless it never even connected/wrote.
            if (connected && written) {
                finishOk();
                return;
            }
            finishErr(new Error(`TCP knock timeout (${host}:${port})`));
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();

        sock.once('connect', () => {
            connected = true;
            const payload = Buffer.concat([
                Buffer.isBuffer(packetBuf) ? packetBuf : Buffer.from(String(packetBuf), 'utf8'),
                Buffer.from('\n', 'utf8')
            ]);
            sock.write(payload, (writeErr) => {
                if (writeErr) {
                    lastErr = writeErr;
                    finishErr(writeErr);
                    return;
                }
                written = true;
                // Keep write side open and wait for knockd's zero-byte FIN after reading '\n':
                // calling sock.end() immediately causes TUN proxies (fake-SYN) to tear down before dialing upstream.
            });
        });

        sock.on('end', () => {
            if (connected && written) {
                finishOk();
            }
        });

        sock.on('error', (err) => {
            // Immediate RST after payload delivery is expected from stealth knockd
            if (connected && written) {
                finishOk();
                return;
            }
            lastErr = err;
            finishErr(err);
        });

        sock.on('close', () => {
            if (connected && written) {
                finishOk();
            } else if (!settled) {
                finishErr(lastErr || new Error(`TCP knock closed before delivery (${host}:${port})`));
            }
        });
    });
}

async function sendUdpKnockSequenceInternal({ host, ports, secret, delayMs }) {
    const family = net.isIP(host) === 6 ? 'udp6' : 'udp4';
    const sock = dgram.createSocket(family);
    try {
        for (let i = 0; i < ports.length; i++) {
            const port = Number(ports[i]);
            const packet = buildKnockPacket({ step: i + 1, port, secret });
            await new Promise((resolve, reject) => {
                sock.send(packet, port, host, (err) => (err ? reject(err) : resolve()));
            });
            if (i < ports.length - 1 && delayMs > 0) {
                await new Promise((r) => setTimeout(r, delayMs));
            }
        }
    } finally {
        try { sock.close(); } catch {}
    }
}

export async function sendCloudKnockSequence({
    host,
    ports,
    secret,
    delayMs = 120,
    protocol = 'auto',
    tcpTimeoutMs = 3500
}) {
    if (!host || !secret || !Array.isArray(ports) || ports.length !== 3) {
        throw new Error('敲门配置不完整：需要 host、3 个有序端口与 secret（或粘贴完整 Knock Token）。');
    }
    const startedAt = Date.now();
    const mode = String(protocol || 'auto').trim().toLowerCase();

    if (mode === 'tcp' || mode === 'auto') {
        const tcpSpacingMs = Math.min(Math.max(0, Number(delayMs) || 0), 60);
        try {
            for (let i = 0; i < ports.length; i++) {
                const port = Number(ports[i]);
                const packet = buildKnockPacket({ step: i + 1, port, secret });
                await sendTcpKnockPacket(host, port, packet, tcpTimeoutMs);
                if (i < ports.length - 1 && tcpSpacingMs > 0) {
                    await new Promise((r) => setTimeout(r, tcpSpacingMs));
                }
            }
            return {
                ok: true,
                host,
                ports,
                protocol: 'tcp',
                elapsedMs: Date.now() - startedAt
            };
        } catch (tcpErr) {
            if (mode === 'tcp') {
                throw tcpErr;
            }
            // Fallback to UDP for legacy UDP-only servers/tests
            await sendUdpKnockSequenceInternal({ host, ports, secret, delayMs });
            return {
                ok: true,
                host,
                ports,
                protocol: 'udp',
                tcpFallbackError: tcpErr?.message || String(tcpErr),
                elapsedMs: Date.now() - startedAt
            };
        }
    }

    await sendUdpKnockSequenceInternal({ host, ports, secret, delayMs });
    return {
        ok: true,
        host,
        ports,
        protocol: 'udp',
        elapsedMs: Date.now() - startedAt
    };
}

export function checkCloudPeerCertificate(cert, expectedFingerprintSha256) {
    const expected = normalizeFingerprint(expectedFingerprintSha256);
    if (!expected) return null; // No pin configured -> allow standard or self-signed when rejectUnauthorized=false
    const actual = normalizeFingerprint(cert?.fingerprint256 || '');
    if (!actual || actual !== expected) {
        const err = new Error(`TLS 证书指纹不匹配（期望 ${expected.slice(0, 16)}…，实际 ${actual ? actual.slice(0, 16) + '…' : '无'}）`);
        err.code = 'ERR_TLS_PIN_MISMATCH';
        return err;
    }
    return null;
}

export function createPinnedHttpsAgent(hostname, port, expectedFingerprintSha256, { timeoutMs = 0, requirePin = false } = {}) {
    const pinnedFp = normalizeFingerprint(expectedFingerprintSha256);
    if ((requirePin || pinnedFp) && !/^[0-9a-fA-F]{64}$/.test(pinnedFp)) {
        const err = new Error('无效的 TLS 证书 SHA-256 指纹（必须是 64 位十六进制字符）');
        err.code = 'ERR_INVALID_TLS_FINGERPRINT';
        throw err;
    }
    const defaultTimeoutMs = Number(timeoutMs) > 0 ? Number(timeoutMs) : 0;
    const agent = new https.Agent({ keepAlive: false });
    agent.createConnection = (connOpts = {}, oncreate) => {
        const targetHost = connOpts.host || connOpts.hostname || hostname;
        const targetPort = Number(connOpts.port || port || 443);
        const effectiveTimeoutMs = Number(connOpts.timeout) > 0
            ? Number(connOpts.timeout)
            : defaultTimeoutMs;
        let settled = false;
        let handshakeTimer = null;
        const clearHandshakeTimer = () => {
            if (handshakeTimer) {
                clearTimeout(handshakeTimer);
                handshakeTimer = null;
            }
        };
        const sock = tls.connect({
            host: targetHost,
            port: targetPort,
            servername: net.isIP(targetHost) ? undefined : targetHost,
            rejectUnauthorized: false
        });
        const onPreConnectError = (err) => {
            if (settled) return;
            settled = true;
            clearHandshakeTimer();
            sock.setTimeout(0);
            if (err && typeof err === 'object' && !err.stage) {
                err.stage = 'tls-handshake';
            }
            if (!sock.destroyed) sock.destroy();
            if (typeof oncreate === 'function') {
                oncreate(err);
            }
        };
        if (effectiveTimeoutMs > 0) {
            const onHandshakeTimeout = () => {
                const toErr = Object.assign(
                    new Error(`TLS handshake timed out after ${effectiveTimeoutMs}ms`),
                    {
                        code: 'ETIMEDOUT',
                        stage: 'tls-handshake',
                        timeoutMs: effectiveTimeoutMs
                    }
                );
                onPreConnectError(toErr);
            };
            sock.setTimeout(effectiveTimeoutMs, onHandshakeTimeout);
            handshakeTimer = setTimeout(onHandshakeTimeout, effectiveTimeoutMs);
            handshakeTimer.unref?.();
        }
        const onPreConnectClose = () => {
            clearHandshakeTimer();
            if (!settled) {
                const closeErr = Object.assign(
                    new Error('TLS socket closed before handshake completed'),
                    { code: 'ECONNRESET', stage: 'tls-handshake' }
                );
                onPreConnectError(closeErr);
            }
        };
        sock.once('error', onPreConnectError);
        sock.once('close', onPreConnectClose);
        sock.once('secureConnect', () => {
            if (settled) return;
            clearHandshakeTimer();
            sock.setTimeout(0);
            const pinErr = checkCloudPeerCertificate(sock.getPeerCertificate(false), pinnedFp);
            if (pinErr) {
                pinErr.stage = 'tls-pin';
                onPreConnectError(pinErr);
                return;
            }
            settled = true;
            sock.off('error', onPreConnectError);
            sock.off('close', onPreConnectClose);
            if (typeof oncreate === 'function') {
                oncreate(null, sock);
            }
        });
        // Return undefined so Node's Agent waits for async oncreate(err, sock) AFTER
        // secureConnect + SHA-256 certificate pin verification succeeds (zero HTTP bytes
        // are ever sent to an unpinned/mismatched server).
        return typeof oncreate === 'function' ? undefined : sock;
    };
    return agent;
}

export async function probeCloudHealth(serverUrl, { tlsFingerprintSha256 = '', timeoutMs = 12_000 } = {}) {
    const parsed = new URL(serverUrl);
    const isHttps = parsed.protocol === 'https:';
    const mod = isHttps ? https : http;
    const pinnedFp = normalizeFingerprint(tlsFingerprintSha256);
    const effectiveTimeoutMs = Math.max(100, Number(timeoutMs) || 12_000);

    return new Promise((resolve) => {
        const startedAt = Date.now();
        let settled = false;
        let hardTimer = null;
        let stage = isHttps ? 'tls-handshake' : 'connect';
        const finish = (payload) => {
            if (settled) return;
            settled = true;
            if (hardTimer) {
                clearTimeout(hardTimer);
                hardTimer = null;
            }
            resolve(payload);
        };
        const opts = {
            protocol: parsed.protocol,
            hostname: parsed.hostname,
            port: parsed.port || (isHttps ? 443 : 80),
            path: '/api/health',
            method: 'GET',
            timeout: effectiveTimeoutMs,
            // Send Connection: keep-alive so the server does not send an immediate FIN
            // right after the response (which macOS TUN proxies like Shadowrocket can
            // turn into premature EOF / socket hang up before delivering the last TLS record).
            // The local per-request agent (keepAlive: false) still closes cleanly from the
            // client side once the full response has been read.
            headers: { Accept: 'application/json', Connection: 'keep-alive' }
        };
        if (isHttps) {
            opts.rejectUnauthorized = false;
            opts.agent = createPinnedHttpsAgent(parsed.hostname, opts.port, pinnedFp, {
                timeoutMs: effectiveTimeoutMs
            });
        } else {
            opts.agent = new http.Agent({ keepAlive: false });
        }

        const req = mod.request(opts, (res) => {
            stage = 'http-response';
            if (isHttps && pinnedFp) {
                const pinErr = checkCloudPeerCertificate(res.socket?.getPeerCertificate?.(false), pinnedFp);
                if (pinErr) {
                    res.resume();
                    req.destroy(pinErr);
                    finish({
                        ok: false,
                        reachable: false,
                        status: 0,
                        latencyMs: Date.now() - startedAt,
                        timeoutMs: effectiveTimeoutMs,
                        timedOut: false,
                        stage: 'tls-pin',
                        code: pinErr.code || 'ERR_TLS_PIN_MISMATCH',
                        health: null,
                        error: pinErr.message
                    });
                    return;
                }
            }
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const raw = Buffer.concat(chunks).toString('utf8');
                let data = null;
                try { data = JSON.parse(raw); } catch {}
                finish({
                    ok: res.statusCode === 200 && Boolean(data?.ok),
                    reachable: true,
                    status: res.statusCode,
                    latencyMs: Date.now() - startedAt,
                    timeoutMs: effectiveTimeoutMs,
                    timedOut: false,
                    stage: 'http-response',
                    code: null,
                    health: data,
                    error: res.statusCode === 200 ? null : `HTTP ${res.statusCode}`
                });
            });
        });
        const finishTimeout = (timeoutStage = stage) => {
            try { req.destroy(); } catch {}
            finish({
                ok: false,
                reachable: false,
                status: 0,
                latencyMs: Date.now() - startedAt,
                timeoutMs: effectiveTimeoutMs,
                timedOut: true,
                stage: timeoutStage,
                code: 'ETIMEDOUT',
                health: null,
                error: '连接超时（端口可能处于敲门隐身锁定状态，请先点击「30 秒敲门放行」）'
            });
        };
        hardTimer = setTimeout(() => finishTimeout(stage), effectiveTimeoutMs + 50);
        hardTimer.unref?.();
        req.on('timeout', () => finishTimeout(stage));
        req.on('error', (err) => {
            const errStage = err?.stage || stage;
            const isTimeout = err?.code === 'ETIMEDOUT';
            finish({
                ok: false,
                reachable: false,
                status: 0,
                latencyMs: Date.now() - startedAt,
                timeoutMs: effectiveTimeoutMs,
                timedOut: isTimeout,
                stage: errStage,
                code: err?.code || null,
                health: null,
                error: isTimeout
                    ? '连接超时（端口可能处于敲门隐身锁定状态，请先点击「5 秒敲门放行」）'
                    : (err?.message || String(err))
            });
        });
        req.end();
    });
}

export function extractCloudSessionCookieFromHeaders(headers, cookieName = 'cfx_cloud_token') {
    if (!headers || typeof headers !== 'object') return undefined;
    let rawSetCookie = headers['set-cookie'];
    if (rawSetCookie === undefined) {
        for (const k of Object.keys(headers)) {
            if (k.toLowerCase() === 'set-cookie') {
                rawSetCookie = headers[k];
                break;
            }
        }
    }
    if (!rawSetCookie) return undefined;
    const list = Array.isArray(rawSetCookie) ? rawSetCookie : [rawSetCookie];
    const prefix = `${cookieName}=`;
    let found = undefined;
    const nowMs = Date.now();
    for (const rawItem of list) {
        const str = String(rawItem || '').trim();
        if (!str.startsWith(prefix)) continue;
        const firstPart = str.split(';')[0].trim();
        const val = firstPart.slice(prefix.length).trim();
        const maxAgeMatch = /;\s*Max-Age\s*=\s*(-?\d+)(?:\s*;|\s*$)/i.exec(str);
        const maxAgeCleared = maxAgeMatch !== null && Number(maxAgeMatch[1]) <= 0;
        const expiresMatch = /;\s*Expires\s*=\s*([^;]+)/i.exec(str);
        let expiresCleared = false;
        if (expiresMatch) {
            const expRaw = expiresMatch[1].trim();
            if (/^Thu,\s*01[\s-]+Jan[\s-]+1970/i.test(expRaw)) {
                expiresCleared = true;
            } else {
                const expMs = Date.parse(expRaw);
                if (Number.isFinite(expMs) && expMs <= nowMs) {
                    expiresCleared = true;
                }
            }
        }
        const isCleared = !val || maxAgeCleared || expiresCleared;
        found = isCleared ? '' : `${cookieName}=${val}`;
    }
    return found;
}

export function extractCookiePairFromCookieHeader(cookieHeader, cookieName = 'cfx_cloud_token') {
    if (!cookieHeader || typeof cookieHeader !== 'string') return '';
    const prefix = `${cookieName}=`;
    for (const part of cookieHeader.split(';')) {
        const trimmed = part.trim();
        if (trimmed.startsWith(prefix)) {
            const val = trimmed.slice(prefix.length).trim();
            return val ? `${cookieName}=${val}` : '';
        }
    }
    return '';
}

function decodeCloudResponseBody(rawBuf, headers = {}, duplex = null) {
    const enc = String(headers?.['content-encoding'] || 'identity').trim().toLowerCase() || 'identity';
    if (enc === 'identity' || rawBuf.length === 0) {
        return { body: rawBuf, encoding: 'identity' };
    }
    if ((enc === 'zstd' || enc === 'zstd-dict') && duplex && typeof duplex.decompressPayload === 'function') {
        const dictSha256 = String(headers?.['x-zstd-dict-sha256'] || '').trim().toLowerCase() || null;
        const dec = duplex.decompressPayload(rawBuf, { encoding: enc, dictSha256 });
        return { body: dec.body, encoding: dec.encoding };
    }
    if (enc === 'zstd') {
        return { body: zlib.zstdDecompressSync(rawBuf), encoding: 'zstd' };
    }
    if (enc === 'gzip') {
        return { body: zlib.gunzipSync(rawBuf), encoding: 'gzip' };
    }
    return { body: rawBuf, encoding: enc };
}

export async function requestCloudGatewayBinary(
    serverUrl,
    {
        path: reqPath = '/',
        method = 'POST',
        tlsFingerprintSha256 = '',
        cookie = '',
        body = null,
        contentType = 'application/octet-stream',
        accept = 'application/x-camoufox-sync, application/json',
        headers: extraHeaders = {},
        duplex = null,
        timeoutMs = 180_000,
        signal = null,
        maxBytesPerSec = 0
    } = {}
) {
    const parsed = new URL(serverUrl);
    const isHttps = parsed.protocol === 'https:';
    const mod = isHttps ? https : http;
    const pinnedFp = normalizeFingerprint(tlsFingerprintSha256);

    const normalizedPath = String(reqPath || '/').startsWith('/')
        ? String(reqPath || '/')
        : `/${String(reqPath || '')}`;

    const headers = {
        Accept: accept,
        Host: parsed.host,
        Origin: parsed.origin,
        Connection: 'keep-alive',
        ...extraHeaders
    };
    if (cookie) {
        headers.Cookie = String(cookie);
    }

    let payloadBuf = null;
    if (body !== null && body !== undefined) {
        payloadBuf = Buffer.isBuffer(body)
            ? body
            : (body instanceof Uint8Array
                ? Buffer.from(body.buffer, body.byteOffset, body.byteLength)
                : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8'));
        if (!headers['Content-Type'] && !headers['content-type']) {
            headers['Content-Type'] = contentType;
        }
        headers['Content-Length'] = String(payloadBuf.length);
    }

    return new Promise((resolve, reject) => {
        if (signal?.aborted) {
            const abortErr = Object.assign(new Error(String(signal.reason || '同步请求已取消')), {
                name: 'AbortError',
                code: 'ABORT_ERR'
            });
            reject(abortErr);
            return;
        }
        const opts = {
            protocol: parsed.protocol,
            hostname: parsed.hostname,
            port: parsed.port || (isHttps ? 443 : 80),
            path: normalizedPath,
            method: String(method || 'POST').toUpperCase(),
            headers,
            timeout: Number(timeoutMs) > 0 ? Number(timeoutMs) : 180_000
        };
        if (isHttps) {
            opts.rejectUnauthorized = false;
            opts.agent = createPinnedHttpsAgent(parsed.hostname, opts.port, pinnedFp, {
                timeoutMs: opts.timeout
            });
        }

        let settled = false;
        let onAbort = null;
        const cleanupSignal = () => {
            if (signal && onAbort) {
                try { signal.removeEventListener('abort', onAbort); } catch {}
                onAbort = null;
            }
        };
        const finishResolve = (val) => {
            if (settled) return;
            settled = true;
            cleanupSignal();
            resolve(val);
        };
        const finishReject = (err) => {
            if (settled) return;
            settled = true;
            cleanupSignal();
            reject(err);
        };

        const req = mod.request(opts, (res) => {
            if (isHttps && pinnedFp) {
                const pinErr = checkCloudPeerCertificate(res.socket?.getPeerCertificate?.(false), pinnedFp);
                if (pinErr) {
                    res.resume();
                    req.destroy(pinErr);
                    finishReject(pinErr);
                    return;
                }
            }
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const rawBody = Buffer.concat(chunks);
                let decoded;
                try {
                    decoded = decodeCloudResponseBody(rawBody, res.headers, duplex);
                } catch (err) {
                    finishReject(err);
                    return;
                }
                const resContentType = String(res.headers['content-type'] || '').toLowerCase();
                const isBinaryFrame = resContentType.includes('application/x-camoufox-sync')
                    || resContentType.includes('application/octet-stream');
                let text = null;
                let json = null;
                if (!isBinaryFrame) {
                    text = decoded.body.toString('utf8');
                    try {
                        json = text ? JSON.parse(text) : null;
                    } catch {
                        json = null;
                    }
                }
                finishResolve({
                    status: res.statusCode || 0,
                    headers: res.headers,
                    contentType: resContentType,
                    encoding: decoded.encoding,
                    rawBody,
                    body: decoded.body,
                    wireBytes: rawBody.length,
                    json,
                    text
                });
            });
            res.on('error', finishReject);
        });

        req.on('timeout', () => {
            req.destroy(new Error('云服务器响应超时（若尚未敲门，请先执行 30 秒敲门放行）'));
        });
        req.on('error', finishReject);

        if (signal && typeof signal.addEventListener === 'function') {
            onAbort = () => {
                const abortErr = Object.assign(new Error(String(signal.reason || '同步请求已取消')), {
                    name: 'AbortError',
                    code: 'ABORT_ERR'
                });
                try { req.destroy(abortErr); } catch {}
                finishReject(abortErr);
            };
            signal.addEventListener('abort', onAbort, { once: true });
        }

        if (payloadBuf) {
            const resolveRateBps = () => {
                const raw = typeof maxBytesPerSec === 'function' ? Number(maxBytesPerSec()) : Number(maxBytesPerSec);
                return Number.isFinite(raw) && raw > 0 ? raw : 0;
            };
            const initialRate = resolveRateBps();
            const chunkSize = 16 * 1024;
            if (initialRate > 0 && payloadBuf.length > chunkSize * 2) {
                void (async () => {
                    let windowStartMs = Date.now();
                    let windowBytes = 0;
                    for (let offset = 0; offset < payloadBuf.length; offset += chunkSize) {
                        if (settled || signal?.aborted || req.destroyed) return;
                        const slice = payloadBuf.subarray(offset, Math.min(payloadBuf.length, offset + chunkSize));
                        const ok = req.write(slice);
                        if (!ok && !settled && !req.destroyed) {
                            await new Promise((r) => {
                                const done = () => {
                                    req.removeListener('drain', done);
                                    req.removeListener('close', done);
                                    req.removeListener('error', done);
                                    r();
                                };
                                req.once('drain', done);
                                req.once('close', done);
                                req.once('error', done);
                            });
                        }
                        if (settled || signal?.aborted || req.destroyed) return;
                        const rateBps = resolveRateBps() || initialRate;
                        const now = Date.now();
                        if (now - windowStartMs > 2000) {
                            windowStartMs = now;
                            windowBytes = 0;
                        }
                        windowBytes += slice.length;
                        if (rateBps > 0 && offset + slice.length < payloadBuf.length) {
                            const expectedMs = (windowBytes * 1000) / rateBps;
                            const elapsedMs = now - windowStartMs;
                            const waitMs = Math.min(1000, Math.max(0, Math.round(expectedMs - elapsedMs)));
                            if (waitMs >= 10) {
                                await new Promise((r) => {
                                    let onAbortWait = null;
                                    const t = setTimeout(() => {
                                        if (signal && onAbortWait) {
                                            try { signal.removeEventListener('abort', onAbortWait); } catch {}
                                        }
                                        r();
                                    }, waitMs);
                                    if (signal && typeof signal.addEventListener === 'function') {
                                        onAbortWait = () => {
                                            clearTimeout(t);
                                            r();
                                        };
                                        signal.addEventListener('abort', onAbortWait, { once: true });
                                    }
                                });
                            }
                        }
                    }
                    if (!settled && !signal?.aborted && !req.destroyed) {
                        req.end();
                    }
                })().catch(finishReject);
            } else {
                req.write(payloadBuf);
                req.end();
            }
        } else {
            req.end();
        }
    });
}

/**
 * Full-duplex streaming HTTP/HTTPS request to the Cloud Gateway with TLS SHA-256 certificate pinning:
 * - Upload (`bodyStream`): streams chunks directly over HTTP chunked encoding with backpressure and
 *   optional token-bucket bandwidth pacing (`maxBytesPerSec`) — zero whole-payload RAM buffering.
 * - Download (`streamResponse = true`): when HTTP 200 returns a binary sync/dict stream, resolves
 *   immediately with `{ status, headers, contentType, stream: res }` without `Buffer.concat`.
 */
export async function streamCloudGatewayRequest(
    serverUrl,
    {
        path: reqPath = '/',
        method = 'POST',
        tlsFingerprintSha256 = '',
        cookie = '',
        body = null,
        bodyStream = null,
        contentType = 'application/x-camoufox-sync-stream',
        accept = 'application/x-camoufox-sync-stream, application/x-camoufox-sync, application/json',
        headers: extraHeaders = {},
        duplex = null,
        streamResponse = true,
        timeoutMs = 300_000,
        signal = null,
        maxBytesPerSec = 0
    } = {}
) {
    const parsed = new URL(serverUrl);
    const isHttps = parsed.protocol === 'https:';
    const mod = isHttps ? https : http;
    const pinnedFp = normalizeFingerprint(tlsFingerprintSha256);

    const normalizedPath = String(reqPath || '/').startsWith('/')
        ? String(reqPath || '/')
        : `/${String(reqPath || '')}`;

    const headers = {
        Accept: accept,
        Host: parsed.host,
        Origin: parsed.origin,
        Connection: 'keep-alive',
        ...extraHeaders
    };
    if (cookie) {
        headers.Cookie = String(cookie);
    }

    let payloadBuf = null;
    if (bodyStream) {
        if (!headers['Content-Type'] && !headers['content-type']) {
            headers['Content-Type'] = contentType;
        }
        headers['Transfer-Encoding'] = 'chunked';
    } else if (body !== null && body !== undefined) {
        payloadBuf = Buffer.isBuffer(body)
            ? body
            : (body instanceof Uint8Array
                ? Buffer.from(body.buffer, body.byteOffset, body.byteLength)
                : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8'));
        if (!headers['Content-Type'] && !headers['content-type']) {
            headers['Content-Type'] = contentType;
        }
        headers['Content-Length'] = String(payloadBuf.length);
    }

    return new Promise((resolve, reject) => {
        if (signal?.aborted) {
            if (bodyStream && !bodyStream.destroyed) {
                try { bodyStream.destroy(); } catch {}
            }
            const abortErr = Object.assign(new Error(String(signal.reason || '同步请求已取消')), {
                name: 'AbortError',
                code: 'ABORT_ERR'
            });
            reject(abortErr);
            return;
        }

        const opts = {
            protocol: parsed.protocol,
            hostname: parsed.hostname,
            port: parsed.port || (isHttps ? 443 : 80),
            path: normalizedPath,
            method: String(method || 'POST').toUpperCase(),
            headers,
            timeout: Number(timeoutMs) > 0 ? Number(timeoutMs) : 300_000
        };
        if (isHttps) {
            opts.rejectUnauthorized = false;
            opts.agent = createPinnedHttpsAgent(parsed.hostname, opts.port, pinnedFp, {
                timeoutMs: opts.timeout
            });
        }

        let settled = false;
        let earlyRejected = false;
        let onAbort = null;
        let txWireBytes = payloadBuf ? payloadBuf.length : 0;

        const cleanupSignal = () => {
            if (signal && onAbort) {
                try { signal.removeEventListener('abort', onAbort); } catch {}
                onAbort = null;
            }
        };
        const finishResolve = (val) => {
            if (settled) return;
            settled = true;
            cleanupSignal();
            resolve(val);
        };
        const finishReject = (err) => {
            if (settled) return;
            settled = true;
            cleanupSignal();
            if (bodyStream && !bodyStream.destroyed) {
                try { bodyStream.destroy(err); } catch {}
            }
            reject(err);
        };

        const req = mod.request(opts, (res) => {
            if (isHttps && pinnedFp) {
                const pinErr = checkCloudPeerCertificate(res.socket?.getPeerCertificate?.(false), pinnedFp);
                if (pinErr) {
                    res.resume();
                    req.destroy(pinErr);
                    finishReject(pinErr);
                    return;
                }
            }

            const status = res.statusCode || 0;
            const resContentType = String(res.headers['content-type'] || '').toLowerCase();
            const isLiveStream = streamResponse
                && status === 200
                && (
                    resContentType.includes('application/x-camoufox-sync-stream')
                    || resContentType.includes('application/zstd')
                    || resContentType.includes('application/octet-stream')
                );

            if (isLiveStream) {
                if (signal && typeof signal.addEventListener === 'function') {
                    const onResAbort = () => {
                        try { res.destroy(new Error('同步下载流已取消')); } catch {}
                    };
                    signal.addEventListener('abort', onResAbort, { once: true });
                    res.once('close', () => {
                        try { signal.removeEventListener('abort', onResAbort); } catch {}
                    });
                }
                finishResolve({
                    status,
                    headers: res.headers,
                    contentType: resContentType,
                    stream: res,
                    rawBody: null,
                    body: null,
                    wireBytes: 0,
                    txWireBytes,
                    getTxWireBytes: () => txWireBytes,
                    json: null,
                    text: null
                });
                return;
            }

            // If server rejected early (401/403/409/428/503) while bodyStream is still uploading, stop bodyStream cleanly
            if (status >= 400) {
                earlyRejected = true;
                if (bodyStream && !bodyStream.destroyed) {
                    try { bodyStream.destroy(); } catch {}
                }
            }

            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const rawBody = Buffer.concat(chunks);
                let decoded;
                try {
                    decoded = decodeCloudResponseBody(rawBody, res.headers, duplex);
                } catch (err) {
                    finishReject(err);
                    return;
                }
                const isLegacyBinaryFrame = resContentType.includes('application/x-camoufox-sync')
                    && !resContentType.includes('application/x-camoufox-sync-stream');
                let text = null;
                let json = null;
                if (!isLegacyBinaryFrame) {
                    text = decoded.body.toString('utf8');
                    try {
                        json = text ? JSON.parse(text) : null;
                    } catch {
                        json = null;
                    }
                }
                finishResolve({
                    status,
                    headers: res.headers,
                    contentType: resContentType,
                    encoding: decoded.encoding,
                    stream: null,
                    rawBody,
                    body: decoded.body,
                    wireBytes: rawBody.length,
                    txWireBytes,
                    getTxWireBytes: () => txWireBytes,
                    json,
                    text
                });
            });
            res.on('error', finishReject);
        });

        req.on('timeout', () => {
            req.destroy(new Error('云服务器流式同步超时（若尚未敲门，请先执行 30 秒敲门放行）'));
        });
        req.on('error', (err) => {
            // If server sent an early HTTP error response and closed socket, let res handler resolve it
            if (settled || earlyRejected) return;
            finishReject(err);
        });

        if (signal && typeof signal.addEventListener === 'function') {
            onAbort = () => {
                const abortErr = Object.assign(new Error(String(signal.reason || '同步请求已取消')), {
                    name: 'AbortError',
                    code: 'ABORT_ERR'
                });
                try { req.destroy(abortErr); } catch {}
                finishReject(abortErr);
            };
            signal.addEventListener('abort', onAbort, { once: true });
        }

        if (bodyStream) {
            const resolveRateBps = () => {
                const raw = typeof maxBytesPerSec === 'function' ? Number(maxBytesPerSec()) : Number(maxBytesPerSec);
                return Number.isFinite(raw) && raw > 0 ? raw : 0;
            };
            const sliceBytes = 32 * 1024;
            void (async () => {
                let windowStartMs = Date.now();
                let windowBytes = 0;
                for await (const chunk of bodyStream) {
                    if (settled || earlyRejected || signal?.aborted || req.destroyed) return;
                    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
                    for (let offset = 0; offset < buf.length; offset += sliceBytes) {
                        if (settled || earlyRejected || signal?.aborted || req.destroyed) return;
                        const slice = buf.subarray(offset, Math.min(buf.length, offset + sliceBytes));
                        txWireBytes += slice.length;
                        const ok = req.write(slice);
                        if (!ok && !settled && !req.destroyed) {
                            await new Promise((r) => {
                                const done = () => {
                                    req.removeListener('drain', done);
                                    req.removeListener('close', done);
                                    req.removeListener('error', done);
                                    r();
                                };
                                req.once('drain', done);
                                req.once('close', done);
                                req.once('error', done);
                            });
                        }
                        const rateBps = resolveRateBps();
                        if (rateBps > 0) {
                            const now = Date.now();
                            if (now - windowStartMs > 2000) {
                                windowStartMs = now;
                                windowBytes = 0;
                            }
                            windowBytes += slice.length;
                            const expectedMs = (windowBytes * 1000) / rateBps;
                            const waitMs = Math.min(500, Math.max(0, Math.round(expectedMs - (now - windowStartMs))));
                            if (waitMs >= 10) {
                                await new Promise((r) => setTimeout(r, waitMs));
                            }
                        }
                    }
                }
                if (!settled && !earlyRejected && !signal?.aborted && !req.destroyed) {
                    req.end();
                }
            })().catch((streamErr) => {
                if (!settled && !earlyRejected) {
                    try { req.destroy(streamErr); } catch {}
                    finishReject(streamErr);
                }
            });
        } else if (payloadBuf) {
            req.write(payloadBuf);
            req.end();
        } else {
            req.end();
        }
    });
}

export async function requestCloudGatewayJson(
    serverUrl,
    {
        path: reqPath = '/',
        method = 'GET',
        tlsFingerprintSha256 = '',
        cookie = '',
        body = null,
        contentType = 'application/json; charset=utf-8',
        accept = 'application/json',
        headers: extraHeaders = {},
        rawResponse = false,
        duplex = null,
        timeoutMs = 120_000
    } = {}
) {
    const res = await requestCloudGatewayBinary(serverUrl, {
        path: reqPath,
        method,
        tlsFingerprintSha256,
        cookie,
        body,
        contentType,
        accept,
        headers: extraHeaders,
        duplex,
        timeoutMs
    });
    const out = {
        status: res.status,
        headers: res.headers,
        json: res.json,
        text: res.text ?? ''
    };
    if (rawResponse) {
        out.contentType = res.contentType;
        out.encoding = res.encoding;
        out.rawBody = res.rawBody;
        out.body = res.body;
        out.wireBytes = res.wireBytes;
    }
    return out;
}

function rewriteLocationHeader(location, upstreamOrigin, proxyPrefix) {
    if (!location || typeof location !== 'string') return location;
    if (location.startsWith(upstreamOrigin)) {
        return proxyPrefix + location.slice(upstreamOrigin.length);
    }
    if (location.startsWith('/') && !location.startsWith(proxyPrefix)) {
        return proxyPrefix + location;
    }
    return location;
}

function rewriteSetCookieForLocalLoopback(setCookieHeader, proxyPrefix) {
    const list = Array.isArray(setCookieHeader) ? setCookieHeader : (setCookieHeader ? [setCookieHeader] : []);
    return list.map((cookie) =>
        String(cookie)
            .replace(/;\s*Secure\b/gi, '')
            .replace(/;\s*Path=\/([^;]*)/i, `; Path=${proxyPrefix}/$1`)
            .replace(/;\s*Path=\/(?=;|$)/i, `; Path=${proxyPrefix}`)
    );
}

function rewriteCloudHtmlForProxy(html, proxyPrefix) {
    // Rewrite root-relative API, WS, noVNC, and viewer paths inside cloud-server HTML
    // so the embedded console & noVNC viewer work seamlessly under /cloud-proxy/* on localhost.
    return html
        .replace(/(['"`])\/api\//g, `$1${proxyPrefix}/api/`)
        .replace(/(['"`])\/novnc\//g, `$1${proxyPrefix}/novnc/`)
        .replace(/(['"`])\/ws\/vnc\//g, `$1${proxyPrefix}/ws/vnc/`)
        .replace(/(['"`])\/viewer\.html/g, `$1${proxyPrefix}/viewer.html`)
        .replace(/location\.href\s*=\s*['"]\/['"]/g, `location.href='${proxyPrefix}/'`)
        .replace(/`\$\{proto\}\/\/\$\{location\.host\}\/ws\/vnc\//g, '`${proto}//${location.host}' + proxyPrefix + '/ws/vnc/')
        .replace(
            /res(\?)?\.stream(\?)?\.viewerUrl/g,
            `(typeof res?.stream?.viewerUrl === 'string' && res.stream.viewerUrl.startsWith('/') && !res.stream.viewerUrl.startsWith('${proxyPrefix}/') ? '${proxyPrefix}' + res.stream.viewerUrl : res?.stream?.viewerUrl)`
        );
}

export function proxyCloudHttpRequest(
    req,
    res,
    {
        serverUrl,
        tlsFingerprintSha256 = '',
        proxyPrefix = '/cloud-proxy',
        onCloudSessionCookie = null,
        blockedCookiePairs = null
    }
) {
    let parsedTarget;
    try {
        parsedTarget = new URL(serverUrl);
    } catch {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: '无效的云服务器地址' }));
        return;
    }

    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    let upstreamPath = reqUrl.pathname.startsWith(proxyPrefix)
        ? reqUrl.pathname.slice(proxyPrefix.length) || '/'
        : reqUrl.pathname;
    if (!upstreamPath.startsWith('/')) upstreamPath = '/' + upstreamPath;
    upstreamPath += reqUrl.search;

    const isHttps = parsedTarget.protocol === 'https:';
    const mod = isHttps ? https : http;
    const pinnedFp = normalizeFingerprint(tlsFingerprintSha256);

    const outHeaders = { ...req.headers };
    delete outHeaders['host'];
    delete outHeaders['accept-encoding']; // Keep uncompressed for safe HTML path rewriting
    outHeaders['host'] = parsedTarget.host;
    outHeaders['origin'] = parsedTarget.origin;
    if (!outHeaders['upgrade']) {
        outHeaders['connection'] = 'keep-alive';
    }
    if (outHeaders['referer']) {
        outHeaders['referer'] = `${parsedTarget.origin}${upstreamPath}`;
    }
    let strippedStaleCookie = false;
    if (blockedCookiePairs && typeof blockedCookiePairs.has === 'function' && outHeaders['cookie']) {
        const incomingPair = extractCookiePairFromCookieHeader(String(outHeaders['cookie']));
        if (incomingPair && blockedCookiePairs.has(incomingPair)) {
            strippedStaleCookie = true;
            const remainingCookies = String(outHeaders['cookie'])
                .split(';')
                .map((part) => part.trim())
                .filter((part) => part && !part.startsWith('cfx_cloud_token='))
                .join('; ');
            if (remainingCookies) {
                outHeaders['cookie'] = remainingCookies;
            } else {
                delete outHeaders['cookie'];
            }
        }
    }

    const opts = {
        protocol: parsedTarget.protocol,
        hostname: parsedTarget.hostname,
        port: parsedTarget.port || (isHttps ? 443 : 80),
        path: upstreamPath,
        method: req.method,
        headers: outHeaders,
        timeout: 120_000
    };
    if (isHttps) {
        opts.rejectUnauthorized = false;
        opts.agent = createPinnedHttpsAgent(parsedTarget.hostname, opts.port, pinnedFp, {
            timeoutMs: opts.timeout
        });
    }

    const upstreamReq = mod.request(opts, (upstreamRes) => {
        if (isHttps && pinnedFp) {
            const pinErr = checkCloudPeerCertificate(upstreamRes.socket?.getPeerCertificate?.(false), pinnedFp);
            if (pinErr) {
                upstreamRes.resume();
                upstreamReq.destroy(pinErr);
                return;
            }
        }
        const resHeaders = { ...upstreamRes.headers };
        delete resHeaders['x-frame-options'];
        // Allow framing inside our own same-origin desktop Studio UI while keeping strict script/connect policy
        if (resHeaders['content-security-policy']) {
            resHeaders['content-security-policy'] = String(resHeaders['content-security-policy'])
                .replace(/frame-ancestors\s+[^;]+/i, "frame-ancestors 'self'");
        }
        if (resHeaders['location']) {
            resHeaders['location'] = rewriteLocationHeader(resHeaders['location'], parsedTarget.origin, proxyPrefix);
        }
        if (typeof onCloudSessionCookie === 'function') {
            const setCookieCaptured = extractCloudSessionCookieFromHeaders(upstreamRes.headers);
            if (setCookieCaptured !== undefined) {
                try { onCloudSessionCookie(setCookieCaptured); } catch {}
            } else if (!strippedStaleCookie && (upstreamRes.statusCode || 0) >= 200 && (upstreamRes.statusCode || 0) < 400) {
                const reqCookiePair = extractCookiePairFromCookieHeader(outHeaders['cookie']);
                if (reqCookiePair) {
                    try { onCloudSessionCookie(reqCookiePair); } catch {}
                }
            }
        }
        if (resHeaders['set-cookie']) {
            resHeaders['set-cookie'] = rewriteSetCookieForLocalLoopback(resHeaders['set-cookie'], proxyPrefix);
        } else if (strippedStaleCookie) {
            resHeaders['set-cookie'] = [`cfx_cloud_token=; Path=${proxyPrefix}; HttpOnly; SameSite=Lax; Max-Age=0`];
        }

        const contentType = String(resHeaders['content-type'] || '').toLowerCase();
        const isHtml = contentType.includes('text/html');
        if (isHtml) {
            delete resHeaders['content-length'];
            delete resHeaders['transfer-encoding'];
            const chunks = [];
            upstreamRes.on('data', (c) => chunks.push(c));
            upstreamRes.on('end', () => {
                const body = rewriteCloudHtmlForProxy(Buffer.concat(chunks).toString('utf8'), proxyPrefix);
                resHeaders['content-length'] = String(Buffer.byteLength(body, 'utf8'));
                res.writeHead(upstreamRes.statusCode || 502, resHeaders);
                res.end(body);
            });
            return;
        }

        res.writeHead(upstreamRes.statusCode || 502, resHeaders);
        upstreamRes.pipe(res);
    });

    upstreamReq.on('timeout', () => {
        upstreamReq.destroy(new Error('云服务器响应超时（若尚未敲门，请先执行 30 秒敲门放行）'));
    });

    upstreamReq.on('error', (err) => {
        if (!res.headersSent) {
            res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({
                error: `无法连接云服务器（${parsedTarget.origin}）：${err?.message || err}`
            }));
        } else {
            try { res.end(); } catch {}
        }
    });

    req.pipe(upstreamReq);
}

export function proxyCloudWebSocketUpgrade(req, clientSocket, head, { serverUrl, tlsFingerprintSha256 = '', proxyPrefix = '/cloud-proxy' }) {
    let parsedTarget;
    try {
        parsedTarget = new URL(serverUrl);
    } catch {
        clientSocket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
        clientSocket.destroy();
        return;
    }

    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    let upstreamPath = reqUrl.pathname.startsWith(proxyPrefix)
        ? reqUrl.pathname.slice(proxyPrefix.length) || '/'
        : reqUrl.pathname;
    if (!upstreamPath.startsWith('/')) upstreamPath = '/' + upstreamPath;
    upstreamPath += reqUrl.search;

    const isHttps = parsedTarget.protocol === 'https:';
    const targetPort = Number(parsedTarget.port || (isHttps ? 443 : 80));
    const pinnedFp = normalizeFingerprint(tlsFingerprintSha256);

    const onConnected = (upstreamSocket) => {
        upstreamSocket.setNoDelay?.(true);
        clientSocket.setNoDelay?.(true);

        const headerLines = [`${req.method || 'GET'} ${upstreamPath} HTTP/1.1`];
        for (const [rawKey, rawVal] of Object.entries(req.headers)) {
            if (rawVal === undefined) continue;
            const k = rawKey.toLowerCase();
            if (k === 'host' || k === 'origin') continue;
            if (Array.isArray(rawVal)) {
                for (const v of rawVal) headerLines.push(`${rawKey}: ${v}`);
            } else {
                headerLines.push(`${rawKey}: ${rawVal}`);
            }
        }
        headerLines.push(`Host: ${parsedTarget.host}`);
        headerLines.push(`Origin: ${parsedTarget.origin}`);
        headerLines.push('', '');

        upstreamSocket.write(headerLines.join('\r\n'));
        if (head && head.length > 0) {
            upstreamSocket.write(head);
        }

        clientSocket.pipe(upstreamSocket);
        upstreamSocket.pipe(clientSocket);

        const teardown = () => {
            if (!clientSocket.destroyed) clientSocket.destroy();
            if (!upstreamSocket.destroyed) upstreamSocket.destroy();
        };
        clientSocket.on('error', teardown);
        clientSocket.on('close', teardown);
        upstreamSocket.on('error', teardown);
        upstreamSocket.on('close', teardown);
    };

    if (isHttps) {
        const tlsOpts = {
            host: parsedTarget.hostname,
            port: targetPort,
            servername: net.isIP(parsedTarget.hostname) ? undefined : parsedTarget.hostname,
            rejectUnauthorized: false
        };
        const upstreamSocket = tls.connect(tlsOpts, () => {
            if (pinnedFp) {
                const pinErr = checkCloudPeerCertificate(upstreamSocket.getPeerCertificate(false), pinnedFp);
                if (pinErr) {
                    upstreamSocket.destroy(pinErr);
                    return;
                }
            }
            onConnected(upstreamSocket);
        });
        upstreamSocket.on('error', () => {
            try { clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch {}
            clientSocket.destroy();
        });
    } else {
        const upstreamSocket = net.createConnection({ host: parsedTarget.hostname, port: targetPort }, () => onConnected(upstreamSocket));
        upstreamSocket.on('error', () => {
            try { clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch {}
            clientSocket.destroy();
        });
    }
}
