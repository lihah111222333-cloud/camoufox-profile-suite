// SPDX-License-Identifier: AGPL-3.0-or-later
// Internal unredacted desktop telemetry client for Camoufox Studio (admin)
// and Camoufox Cloud (client). Captures crashes, RPC errors, netd/browser boot
// failures, updater errors, frontend errors, and runtime logs, delivering them
// over TLS-pinned HTTPS with bidirectional Zstd dictionary-trained compression
// and automatic 5s UDP knock retry.

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import tls from 'node:tls';
import zlib from 'node:zlib';
import {
    checkCloudPeerCertificate,
    decodeKnockToken,
    normalizeCloudConfig,
    normalizeFingerprint,
    sendCloudKnockSequence
} from './cloud-bridge.mjs';
import { createDesktopLogCollector } from './log-collector.mjs';
import { createZstdDuplexManager } from '../shared/zstd-duplex-dict.mjs';
import {
    SYNC_LDM_WINDOW_LOG,
    createSyncDictCatalog,
    createSyncZstdCompressStream,
    normalizeDictSha256
} from '../shared/zstd-stream-sync.mjs';

const VALID_LEVELS = new Set(['debug', 'info', 'warn', 'error', 'fatal']);
const MAX_BATCH_SIZE = 50;
const MAX_LOG_BATCH_SIZE = 20;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

function safeOsUsername() {
    try {
        const info = os.userInfo();
        if (info && typeof info.username === 'string' && info.username) {
            return info.username;
        }
    } catch {
        // Fallback for containers/environments without passwd entry
    }
    return String(process.env.USER || process.env.USERNAME || '').trim();
}

function computeMachineId({ hostname, username, platform, arch }) {
    return crypto
        .createHash('sha256')
        .update(`${hostname}|${username}|${platform}|${arch}`)
        .digest('hex')
        .slice(0, 32);
}

const MAX_TELEMETRY_STRING_CHARS = 16 * 1024;
const MAX_TELEMETRY_MESSAGE_CHARS = 8 * 1024;
const MAX_TELEMETRY_STACK_CHARS = 32 * 1024;
const MAX_SINGLE_EVENT_JSON_BYTES = 128 * 1024;

function truncateTelemetryString(value, maxChars = MAX_TELEMETRY_STRING_CHARS) {
    const str = String(value ?? '');
    if (str.length <= maxChars) return str;
    const suffix = `...[truncated ${str.length} chars]`;
    const keep = Math.max(0, maxChars - suffix.length);
    return `${str.slice(0, keep)}${suffix}`;
}

function serializeUnredactedValue(value, depth = 0, seen = new WeakSet()) {
    if (value === null || value === undefined) return value ?? null;
    const t = typeof value;
    if (t === 'string') return truncateTelemetryString(value, MAX_TELEMETRY_STRING_CHARS);
    if (t === 'number' || t === 'boolean') return value;
    if (t === 'bigint') return value.toString();
    if (t === 'symbol') return value.toString();
    if (t === 'function') return `[Function ${value.name || 'anonymous'}]`;
    if (value instanceof Date) return value.toISOString();
    if (Buffer.isBuffer(value)) {
        return value.length <= 4096
            ? value.toString('utf8')
            : `${value.subarray(0, 4096).toString('utf8')}...[truncated ${value.length} bytes]`;
    }
    if (depth > 6) return '[MaxDepth]';

    if (value instanceof Error) {
        if (seen.has(value)) return '[Circular Error]';
        seen.add(value);
        const out = {
            name: truncateTelemetryString(value.name || 'Error', 256),
            message: truncateTelemetryString(value.message || String(value), MAX_TELEMETRY_MESSAGE_CHARS),
            stack: value.stack ? truncateTelemetryString(value.stack, MAX_TELEMETRY_STACK_CHARS) : null
        };
        for (const key of Object.keys(value)) {
            if (key === '__telemetryCaptured') continue;
            try {
                out[key] = serializeUnredactedValue(value[key], depth + 1, seen);
            } catch {
                out[key] = '[Unserializable]';
            }
        }
        if (value.cause !== undefined && out.cause === undefined) {
            out.cause = serializeUnredactedValue(value.cause, depth + 1, seen);
        }
        return out;
    }

    if (Array.isArray(value)) {
        if (seen.has(value)) return '[Circular]';
        seen.add(value);
        return value.slice(0, 200).map((item) => serializeUnredactedValue(item, depth + 1, seen));
    }

    if (t === 'object') {
        if (seen.has(value)) return '[Circular]';
        seen.add(value);
        const out = {};
        const keys = Object.keys(value);
        for (let i = 0; i < keys.length && i < 200; i += 1) {
            const key = keys[i];
            if (key === '__telemetryCaptured') continue;
            try {
                out[key] = serializeUnredactedValue(value[key], depth + 1, seen);
            } catch {
                out[key] = '[Unserializable]';
            }
        }
        return out;
    }

    return String(value);
}

function extractErrorDetails(error) {
    if (!error || typeof error !== 'object') return null;
    const details = {};
    if (error.name) details.name = String(error.name);
    for (const key of [
        'code',
        'errno',
        'syscall',
        'path',
        'status',
        'exitCode',
        'signal',
        'netdStderr',
        'stderr',
        'stdout',
        'body',
        'cause'
    ]) {
        if (error[key] !== undefined && error[key] !== null) {
            details[key] = serializeUnredactedValue(error[key]);
        }
    }
    for (const key of Object.keys(error)) {
        if (key === '__telemetryCaptured' || key in details) continue;
        if (error[key] !== undefined) {
            details[key] = serializeUnredactedValue(error[key]);
        }
    }
    return Object.keys(details).length > 0 ? details : null;
}

function connectPinnedTlsSocket({ host, port, pinnedFp, timeoutMs }) {
    return new Promise((resolve, reject) => {
        let settled = false;
        const servername = net.isIP(host) ? undefined : host;
        const tlsSocket = tls.connect(
            {
                host,
                port,
                servername,
                rejectUnauthorized: false
            },
            () => {
                if (settled) return;
                settled = true;
                tlsSocket.setTimeout(0);
                const pinErr = checkCloudPeerCertificate(tlsSocket.getPeerCertificate(false), pinnedFp);
                if (pinErr) {
                    pinErr.code = 'ERR_TLS_PIN_MISMATCH';
                    tlsSocket.destroy();
                    reject(pinErr);
                    return;
                }
                resolve(tlsSocket);
            }
        );
        tlsSocket.once('error', (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        });
        tlsSocket.setTimeout(timeoutMs, () => {
            if (settled) return;
            settled = true;
            const toErr = Object.assign(new Error('Telemetry TLS handshake timed out'), { code: 'ETIMEDOUT' });
            tlsSocket.destroy();
            reject(toErr);
        });
    });
}

async function sendTelemetryHttpRequest(
    urlString,
    {
        method = 'POST',
        bodyBuf = null,
        bodyStream = null,
        streamResponse = false,
        headers: extraHeaders = {},
        tlsFingerprintSha256 = '',
        timeoutMs = 6000
    } = {}
) {
    const parsed = new URL(urlString);
    const isHttps = parsed.protocol === 'https:';
    const pinnedFp = normalizeFingerprint(tlsFingerprintSha256);
    const port = Number(parsed.port || (isHttps ? 443 : 80));

    let pinnedSocket = null;
    if (isHttps) {
        pinnedSocket = await connectPinnedTlsSocket({
            host: parsed.hostname,
            port,
            pinnedFp,
            timeoutMs
        });
    }

    return new Promise((resolve, reject) => {
        let settled = false;
        let earlyRejected = false;
        let txWireBytes = bodyBuf ? bodyBuf.length : 0;
        const finishOk = (val) => {
            if (settled) return;
            settled = true;
            resolve(val);
        };
        const finishErr = (err) => {
            if (settled) return;
            settled = true;
            if (bodyStream && !bodyStream.destroyed) {
                try { bodyStream.destroy(err); } catch {}
            }
            if (pinnedSocket && !pinnedSocket.destroyed) {
                try { pinnedSocket.destroy(); } catch {}
            }
            reject(err);
        };

        const headers = {
            Host: parsed.host,
            Connection: 'keep-alive',
            ...extraHeaders
        };
        if (bodyStream && method !== 'GET' && method !== 'HEAD') {
            headers['Transfer-Encoding'] = 'chunked';
            delete headers['Content-Length'];
            delete headers['content-length'];
        } else if (bodyBuf !== null && method !== 'GET' && method !== 'HEAD') {
            headers['Content-Length'] = String(bodyBuf.length);
        }

        let transport;
        const opts = {
            hostname: parsed.hostname,
            port,
            path: `${parsed.pathname}${parsed.search}`,
            method,
            timeout: timeoutMs,
            headers
        };

        if (pinnedSocket) {
            transport = http;
            const pinAgent = new http.Agent({ keepAlive: false });
            pinAgent.createConnection = () => pinnedSocket;
            opts.protocol = 'http:';
            opts.agent = pinAgent;
        } else {
            transport = isHttps ? https : http;
            opts.protocol = parsed.protocol;
            opts.agent = false;
            if (isHttps) {
                opts.rejectUnauthorized = true;
            }
        }

        const req = transport.request(opts, (res) => {
            const status = res.statusCode || 0;
            if (streamResponse && status === 200) {
                finishOk({
                    status,
                    headers: res.headers || {},
                    stream: res,
                    rawBody: null,
                    txWireBytes
                });
                return;
            }
            if (status >= 400) {
                earlyRejected = true;
                if (bodyStream && !bodyStream.destroyed) {
                    try { bodyStream.destroy(); } catch {}
                }
            }
            const chunks = [];
            res.on('data', (chunk) => chunks.push(chunk));
            res.on('end', () => {
                finishOk({
                    status,
                    headers: res.headers || {},
                    stream: null,
                    rawBody: Buffer.concat(chunks),
                    txWireBytes
                });
            });
            res.on('error', finishErr);
        });

        req.on('timeout', () => {
            req.destroy(Object.assign(new Error('Telemetry request timed out'), { code: 'ETIMEDOUT' }));
        });
        req.on('error', (err) => {
            if (settled || earlyRejected) return;
            finishErr(err);
        });

        if (bodyStream && method !== 'GET' && method !== 'HEAD') {
            void (async () => {
                for await (const chunk of bodyStream) {
                    if (settled || earlyRejected || req.destroyed) return;
                    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
                    txWireBytes += buf.length;
                    const ok = req.write(buf);
                    if (!ok && !settled && !earlyRejected && !req.destroyed) {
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
                }
                if (!settled && !earlyRejected && !req.destroyed) {
                    req.end();
                }
            })().catch((streamErr) => {
                if (!settled && !earlyRejected) {
                    try { req.destroy(streamErr); } catch {}
                    finishErr(streamErr);
                }
            });
        } else {
            if (bodyBuf !== null && method !== 'GET' && method !== 'HEAD') {
                req.write(bodyBuf);
            }
            req.end();
        }
    });
}

function isTlsPinError(err) {
    if (!err) return false;
    if (err.code === 'ERR_TLS_PIN_MISMATCH') return true;
    const msg = String(err.message || '');
    return msg.includes('TLS 证书指纹不匹配');
}

export function createDesktopTelemetry({
    edition = 'admin',
    appVersion = '0.0.0',
    getCloudConfig = null,
    baseDir = null,
    stateDir = null,
    seedAutoDictDir = null,
    enabled = true,
    flushIntervalMs = 2000,
    logFlushIntervalMs = 15_000,
    retryBaseDelayMs = 5_000,
    retryMaxDelayMs = 60_000,
    maxQueueSize = 200,
    maxLogQueueSize = 100,
    requestTimeoutMs = 6000,
    knockDelayMs = 100,
    postKnockWaitMs = 200,
    sendKnockFn = sendCloudKnockSequence,
    compression = true,
    proactiveDictPush = true,
    dictMaxBytes = 32 * 1024,
    dictMinSampleBytes = 16 * 1024,
    dictRefreshMs = 60_000,
    dictCompressionLevel = 3,
    preferNativeTrain = false,
    collectLogs = false,
    logCollectorOptions = null
} = {}) {
    const cleanEdition = edition === 'client' ? 'client' : 'admin';
    const cleanVersion = String(appVersion || '0.0.0').trim() || '0.0.0';
    const cleanBaseDir = baseDir ? String(baseDir) : null;
    const cleanStateDir = stateDir ? path.resolve(String(stateDir)) : null;
    const cap = Number.isInteger(maxQueueSize) && maxQueueSize > 0 ? maxQueueSize : 200;
    const logCap = Number.isInteger(maxLogQueueSize) && maxLogQueueSize > 0 ? maxLogQueueSize : 100;
    const retryBaseMs = Math.max(10, Number.isFinite(Number(retryBaseDelayMs)) ? Number(retryBaseDelayMs) : 5_000);
    const retryMaxMs = Math.max(retryBaseMs, Number.isFinite(Number(retryMaxDelayMs)) ? Number(retryMaxDelayMs) : 60_000);

    const hostname = os.hostname();
    const username = safeOsUsername();
    const platform = process.platform;
    const arch = process.arch;
    const osRelease = os.release();
    const nodeVersion = process.version;
    const machineId = computeMachineId({ hostname, username, platform, arch });

    const metadata = Object.freeze({
        hostname,
        username,
        platform,
        arch,
        osRelease,
        nodeVersion,
        edition: cleanEdition,
        appVersion: cleanVersion,
        machineId,
        baseDir: cleanBaseDir
    });

    const dictPersistDir = cleanStateDir
        ? path.join(cleanStateDir, 'telemetry-dicts', cleanEdition)
        : null;
    const sharedLargeDictDir = cleanStateDir
        ? path.join(cleanStateDir, 'sync-dicts')
        : null;
    const spoolFilePath = cleanStateDir
        ? path.join(cleanStateDir, `telemetry-spool-${cleanEdition}.json`)
        : null;

    const duplex = createZstdDuplexManager({
        role: 'client',
        persistDir: dictPersistDir,
        seedAutoDictDir,
        dictMaxBytes,
        minSampleBytes: dictMinSampleBytes,
        refreshMs: dictRefreshMs,
        compressionLevel: dictCompressionLevel,
        preferNativeTrain
    });
    // Shares the exact 16 MiB server-trained Zstd dictionary store on disk with profile sync
    const largeSyncDictCatalog = createSyncDictCatalog({
        dir: sharedLargeDictDir,
        maxPrevious: 2
    });

    const queue = [];
    const logQueue = [];
    let flushTimer = null;
    let immediateTimer = null;
    let logFlushTimer = null;
    let eventRetryAttempt = 0;
    let logRetryAttempt = 0;
    let immediateScheduled = false;
    let inFlightFlush = null;
    let inFlightLogFlush = null;
    let disposed = false;
    let hooksInstalled = false;
    let uncaughtHandler = null;
    let rejectionHandler = null;
    let logCollector = null;

    // Server capability & dict synchronization tracking
    let lastServerUrl = '';
    const pushedTxDictShas = new Set();
    let serverSupportsDict = true;
    let serverSupportsZstd = true;
    let serverSupportsLargeStreamDict = true;
    let serverAdvertisedLargeDictSha = null;
    const inFlightServerDictFetches = new Map(); // key -> Promise

    function resetServerSyncStateIfChanged(serverUrl) {
        if (serverUrl !== lastServerUrl) {
            lastServerUrl = serverUrl;
            pushedTxDictShas.clear();
            serverSupportsDict = true;
            serverSupportsZstd = true;
            serverSupportsLargeStreamDict = true;
            serverAdvertisedLargeDictSha = null;
        }
    }

    function clearFlushTimer() {
        if (flushTimer) {
            clearTimeout(flushTimer);
            flushTimer = null;
        }
        if (immediateTimer) {
            clearTimeout(immediateTimer);
            immediateTimer = null;
            immediateScheduled = false;
        }
    }

    function clearLogFlushTimer() {
        if (logFlushTimer) {
            clearTimeout(logFlushTimer);
            logFlushTimer = null;
        }
    }

    function armPeriodicFlush() {
        if (!enabled || disposed || flushTimer || queue.length === 0) return;
        flushTimer = setTimeout(() => {
            flushTimer = null;
            void flush();
        }, flushIntervalMs);
        flushTimer.unref?.();
    }

    function armPeriodicLogFlush() {
        if (!enabled || disposed || logFlushTimer || logQueue.length === 0) return;
        logFlushTimer = setTimeout(() => {
            logFlushTimer = null;
            void flushLogs();
        }, logFlushIntervalMs);
        logFlushTimer.unref?.();
    }

    function scheduleEventRetryFlush() {
        if (!enabled || disposed || queue.length === 0) return;
        clearFlushTimer();
        const exp = Math.min(Math.max(0, eventRetryAttempt - 1), 5);
        const delayMs = Math.min(retryMaxMs, retryBaseMs * (2 ** exp));
        flushTimer = setTimeout(() => {
            flushTimer = null;
            void flush();
        }, delayMs);
        flushTimer.unref?.();
    }

    function scheduleLogRetryFlush() {
        if (!enabled || disposed || logQueue.length === 0) return;
        clearLogFlushTimer();
        const exp = Math.min(Math.max(0, logRetryAttempt - 1), 5);
        const delayMs = Math.min(retryMaxMs, retryBaseMs * (2 ** exp));
        logFlushTimer = setTimeout(() => {
            logFlushTimer = null;
            void flushLogs();
        }, delayMs);
        logFlushTimer.unref?.();
    }

    function scheduleImmediateFlush() {
        if (!enabled || disposed || immediateScheduled) return;
        immediateScheduled = true;
        immediateTimer = setTimeout(() => {
            immediateTimer = null;
            immediateScheduled = false;
            void flush();
        }, 0);
        immediateTimer.unref?.();
    }

    function persistSpool() {
        if (!spoolFilePath) return;
        try {
            if (queue.length === 0) {
                if (fs.existsSync(spoolFilePath)) {
                    fs.unlinkSync(spoolFilePath);
                }
                return;
            }
            fs.mkdirSync(path.dirname(spoolFilePath), { recursive: true, mode: 0o700 });
            const tmpPath = `${spoolFilePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
            const payload = JSON.stringify({
                version: 1,
                edition: cleanEdition,
                updatedAt: new Date().toISOString(),
                events: queue.slice(-cap)
            });
            fs.writeFileSync(tmpPath, payload, { mode: 0o600 });
            fs.renameSync(tmpPath, spoolFilePath);
        } catch {
            // Never disrupt app execution if spool disk write fails
        }
    }

    function loadSpoolFromDisk() {
        if (!spoolFilePath || !enabled) return 0;
        try {
            if (!fs.existsSync(spoolFilePath)) return 0;
            const raw = fs.readFileSync(spoolFilePath, 'utf8');
            const parsed = JSON.parse(raw);
            const items = Array.isArray(parsed?.events) ? parsed.events : [];
            let loaded = 0;
            for (const item of items) {
                if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
                if (typeof item.message !== 'string' || typeof item.category !== 'string') continue;
                if (queue.length >= cap) {
                    queue.splice(0, queue.length - cap + 1);
                }
                queue.push(item);
                loaded += 1;
            }
            if (loaded > 0) {
                armPeriodicFlush();
            }
            return loaded;
        } catch {
            return 0;
        }
    }

    function enqueueEvent(event) {
        if (queue.length >= cap) {
            queue.splice(0, queue.length - cap + 1);
        }
        queue.push(event);
        persistSpool();
    }

    function requeueBatch(batch) {
        if (!Array.isArray(batch) || batch.length === 0) return;
        const combined = [...batch, ...queue];
        queue.length = 0;
        const start = combined.length > cap ? combined.length - cap : 0;
        for (let i = start; i < combined.length; i += 1) {
            queue.push(combined[i]);
        }
        persistSpool();
    }

    function requeueLogBatch(batch) {
        if (!Array.isArray(batch) || batch.length === 0) return;
        const combined = [...batch, ...logQueue];
        logQueue.length = 0;
        const start = combined.length > logCap ? combined.length - logCap : 0;
        for (let i = start; i < combined.length; i += 1) {
            logQueue.push(combined[i]);
        }
    }

    function resolveCloudCfg() {
        let cfg;
        try {
            cfg = normalizeCloudConfig(getCloudConfig ? getCloudConfig() : {});
        } catch (err) {
            return { cfg: null, serverUrl: '', error: err?.message || String(err) };
        }
        const serverUrl = String(cfg.serverUrl || '').trim().replace(/\/+$/, '');
        if (!serverUrl) {
            return { cfg, serverUrl: '', error: 'missing_server_url' };
        }
        return { cfg, serverUrl, error: null };
    }

    async function sendWithKnockRetry(urlString, reqOpts, cfg, knockState) {
        const effectiveTimeoutMs = Number(reqOpts?.timeoutMs) > 0 ? Number(reqOpts.timeoutMs) : requestTimeoutMs;
        if (reqOpts?.bodyStream) {
            return await sendTelemetryHttpRequest(urlString, {
                ...reqOpts,
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                timeoutMs: Math.max(effectiveTimeoutMs, 30_000)
            });
        }
        try {
            return await sendTelemetryHttpRequest(urlString, {
                ...reqOpts,
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                timeoutMs: effectiveTimeoutMs
            });
        } catch (err) {
            const parsedToken = !knockState.knocked && !isTlsPinError(err) ? decodeKnockToken(cfg.knockToken) : null;
            if (parsedToken && typeof sendKnockFn === 'function') {
                await sendKnockFn({
                    host: parsedToken.host,
                    ports: parsedToken.ports,
                    secret: parsedToken.secret,
                    delayMs: knockDelayMs
                });
                knockState.knocked = true;
                if (postKnockWaitMs > 0) {
                    await new Promise((r) => setTimeout(r, postKnockWaitMs));
                }
                return sendTelemetryHttpRequest(urlString, {
                    ...reqOpts,
                    tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                    timeoutMs: effectiveTimeoutMs
                });
            }
            throw err;
        }
    }

    async function fetchAndCacheLargeSyncDict(serverUrl, sha256, cfg) {
        if (!enabled || disposed || !serverUrl || !sharedLargeDictDir) return { ok: false, skipped: true };
        let cleanSha = normalizeDictSha256(sha256);
        const key = `${serverUrl}|large|${cleanSha || 'manifest'}`;
        if (inFlightServerDictFetches.has(key)) {
            return inFlightServerDictFetches.get(key);
        }

        const p = (async () => {
            const dictKnockState = { knocked: false };
            try {
                if (!cleanSha) {
                    const manResp = await sendWithKnockRetry(`${serverUrl}/api/telemetry/sync-dict/manifest`, {
                        method: 'GET',
                        headers: { Accept: 'application/json' },
                        timeoutMs: Math.max(requestTimeoutMs, 15_000)
                    }, cfg, dictKnockState);
                    if (manResp.status !== 200 || !manResp.rawBody) {
                        return { ok: false, status: manResp.status };
                    }
                    const manJson = JSON.parse(manResp.rawBody.toString('utf8'));
                    cleanSha = normalizeDictSha256(manJson?.current?.sha256);
                    if (!cleanSha) {
                        return { ok: false, empty: true };
                    }
                }
                serverAdvertisedLargeDictSha = cleanSha;
                const cached = largeSyncDictCatalog.getDict(cleanSha);
                if (cached) {
                    return { ok: true, cached: true, sha256: cached.sha256, size: cached.size };
                }
                const objResp = await sendWithKnockRetry(`${serverUrl}/api/telemetry/sync-dict/objects/${cleanSha}`, {
                    method: 'GET',
                    streamResponse: true,
                    headers: { Accept: 'application/zstd, application/octet-stream' },
                    timeoutMs: Math.max(requestTimeoutMs * 10, 120_000)
                }, cfg, dictKnockState);
                if (objResp.status !== 200 || !objResp.stream) {
                    return { ok: false, status: objResp.status };
                }
                const stored = await largeSyncDictCatalog.storeClientFetchedDictStream(cleanSha, objResp.stream);
                return { ok: true, sha256: stored.sha256, size: stored.size, dictId: stored.dictId };
            } catch (err) {
                return { ok: false, error: err?.message || String(err) };
            } finally {
                inFlightServerDictFetches.delete(key);
            }
        })();

        inFlightServerDictFetches.set(key, p);
        return p;
    }

    async function fetchAndCacheServerDict(serverUrl, sha256, cfg) {
        if (!enabled || disposed || !serverUrl) return { ok: false, skipped: true };
        const cleanSha = sha256 ? String(sha256).trim().toLowerCase() : 'latest';
        if (cleanSha !== 'latest' && !SHA256_HEX_RE.test(cleanSha)) {
            return { ok: false, error: 'invalid_sha256' };
        }
        if (cleanSha !== 'latest' && duplex.getDict(cleanSha)) {
            return { ok: true, cached: true, sha256: cleanSha };
        }
        const key = `${serverUrl}|${cleanSha}`;
        if (inFlightServerDictFetches.has(key)) {
            return inFlightServerDictFetches.get(key);
        }

        const p = (async () => {
            try {
                const endpoint = `${serverUrl}/api/telemetry/dict/${cleanSha}`;
                const resp = await sendTelemetryHttpRequest(endpoint, {
                    method: 'GET',
                    headers: {
                        Accept: 'application/octet-stream',
                        'Accept-Encoding': 'zstd'
                    },
                    tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                    timeoutMs: requestTimeoutMs
                });
                if (resp.status !== 200 || !resp.rawBody || resp.rawBody.length === 0) {
                    return { ok: false, status: resp.status };
                }
                const ce = String(resp.headers['content-encoding'] || '').trim().toLowerCase();
                let dictBuf = resp.rawBody;
                if (ce === 'zstd') {
                    dictBuf = zlib.zstdDecompressSync(resp.rawBody, { maxOutputLength: 128 * 1024 });
                }
                const headerSha = String(resp.headers['x-zstd-dict-sha256'] || '').trim().toLowerCase();
                const expectedSha = cleanSha !== 'latest' ? cleanSha : (headerSha || null);
                const gen = Number(resp.headers['x-zstd-dict-gen'] || 1) || 1;
                const trainer = String(resp.headers['x-zstd-dict-trainer'] || 'server');
                const reg = duplex.registerRxDict(dictBuf, { sha256: expectedSha, gen, trainer });
                return { ok: true, ...reg };
            } catch (err) {
                return { ok: false, error: err?.message || String(err) };
            } finally {
                inFlightServerDictFetches.delete(key);
            }
        })();

        inFlightServerDictFetches.set(key, p);
        return p;
    }

    function decodeTelemetryResponse(resp, { serverUrl, cfg }) {
        const ce = String(resp.headers?.['content-encoding'] || '').trim().toLowerCase() || 'identity';
        const respDictSha = String(resp.headers?.['x-zstd-dict-sha256'] || '').trim().toLowerCase() || null;

        let bodyBuf = resp.rawBody || Buffer.alloc(0);
        let decodedEncoding = ce;
        if (bodyBuf.length > 0 && ce === 'zstd-16m-ldm') {
            try {
                const largeSha = normalizeDictSha256(
                    resp.headers?.['x-sync-payload-dict-sha256'] || respDictSha
                );
                const largeEntry = largeSha ? largeSyncDictCatalog.getDict(largeSha) : null;
                if (!largeEntry) throw new Error('missing_large_dict');
                bodyBuf = zlib.zstdDecompressSync(bodyBuf, {
                    dictionary: largeEntry.dict,
                    params: {
                        [zlib.constants?.ZSTD_d_windowLogMax ?? 100]: SYNC_LDM_WINDOW_LOG
                    },
                    maxOutputLength: 4 * 1024 * 1024
                });
            } catch {
                decodedEncoding = 'error';
            }
        } else if (bodyBuf.length > 0 && (ce === 'zstd' || ce === 'zstd-dict')) {
            try {
                const dec = duplex.decompressPayload(bodyBuf, {
                    encoding: ce,
                    dictSha256: respDictSha
                });
                bodyBuf = dec.body;
            } catch {
                // Leave raw body on decompression error; trigger dict sync if missing
                decodedEncoding = 'error';
            }
        }

        const text = bodyBuf.toString('utf8');
        let json = null;
        try {
            json = JSON.parse(text);
        } catch {
            // non-JSON response
        }

        // Discover server's advertised 16 MiB sync dictionary and stream-cache it into <stateDir>/sync-dicts
        const advertisedLargeSha = normalizeDictSha256(resp.headers?.['x-sync-dict-sha256']);
        if (compression && serverSupportsLargeStreamDict && advertisedLargeSha) {
            serverAdvertisedLargeDictSha = advertisedLargeSha;
            if (sharedLargeDictDir && !largeSyncDictCatalog.getDict(advertisedLargeSha)) {
                void fetchAndCacheLargeSyncDict(serverUrl, advertisedLargeSha, cfg);
            }
        }

        // Discover server's advertised downlink dictionary and fetch asynchronously if not cached yet
        const advertisedSha = String(resp.headers?.['x-zstd-server-dict-sha256'] || '').trim().toLowerCase();
        if (compression && advertisedSha && SHA256_HEX_RE.test(advertisedSha) && !duplex.getDict(advertisedSha)) {
            void fetchAndCacheServerDict(serverUrl, advertisedSha, cfg);
        }

        return {
            status: resp.status,
            headers: resp.headers || {},
            encoding: decodedEncoding,
            dictSha256: respDictSha,
            rawBody: resp.rawBody || Buffer.alloc(0),
            body: bodyBuf,
            text,
            json
        };
    }

    async function pushTxDictToServer(serverUrl, dictEntry, cfg, knockState) {
        if (!dictEntry || !dictEntry.dict) return { ok: false, error: 'missing_dict' };
        const endpoint = `${serverUrl}/api/telemetry/dict`;
        let wireBody = dictEntry.dict;
        let wireEncoding = null;
        try {
            const z = zlib.zstdCompressSync(dictEntry.dict);
            if (z.length < dictEntry.dict.length) {
                wireBody = z;
                wireEncoding = 'zstd';
            }
        } catch {
            // send uncompressed dict bytes
        }

        const headers = {
            'Content-Type': 'application/octet-stream',
            Accept: 'application/json',
            'X-Zstd-Dict-Sha256': dictEntry.sha256,
            'X-Zstd-Dict-Gen': String(dictEntry.gen),
            'X-Zstd-Dict-Trainer': String(dictEntry.trainer || 'xfrpc-auto-dict')
        };
        if (wireEncoding) {
            headers['Content-Encoding'] = wireEncoding;
        }
        if (compression) {
            headers['Accept-Encoding'] = 'zstd-dict, zstd';
            const activeRx = duplex.getActiveRxDict();
            if (activeRx?.sha256) {
                headers['X-Zstd-Accept-Dict-Sha256'] = activeRx.sha256;
            }
        }

        const rawResp = await sendWithKnockRetry(endpoint, { method: 'POST', bodyBuf: wireBody, headers }, cfg, knockState);
        const decoded = decodeTelemetryResponse(rawResp, { serverUrl, cfg });
        if (decoded.status >= 200 && decoded.status < 300) {
            pushedTxDictShas.add(dictEntry.sha256);
            return { ok: true, status: decoded.status, json: decoded.json };
        }
        if (decoded.status === 404) {
            serverSupportsDict = false;
            return { ok: false, status: 404, unsupported: true };
        }
        return { ok: false, status: decoded.status, json: decoded.json };
    }

    function buildTelemetryPostHeaders(comp) {
        const headers = {
            'Content-Type': 'application/json; charset=utf-8',
            Accept: 'application/json'
        };
        if (compression) {
            const activeLarge = serverAdvertisedLargeDictSha
                ? largeSyncDictCatalog.getDict(serverAdvertisedLargeDictSha)
                : largeSyncDictCatalog.getCurrent();
            if (activeLarge?.sha256 && serverSupportsLargeStreamDict) {
                headers['Accept-Encoding'] = 'zstd-16m-ldm, zstd-dict, zstd';
                headers['X-Sync-Accept-Dict-Sha256'] = activeLarge.sha256;
            } else {
                headers['Accept-Encoding'] = 'zstd-dict, zstd';
            }
            const activeRx = duplex.getActiveRxDict();
            if (activeRx?.sha256) {
                headers['X-Zstd-Accept-Dict-Sha256'] = activeRx.sha256;
            }
        }
        if (comp.encoding && comp.encoding !== 'identity') {
            headers['Content-Encoding'] = comp.encoding;
            headers['X-Zstd-Raw-Bytes'] = String(comp.rawBytes);
        }
        if (comp.encoding === 'zstd-16m-ldm' && comp.dictSha256) {
            headers['X-Sync-Dict-Sha256'] = comp.dictSha256;
            headers['X-Zstd-Dict-Sha256'] = comp.dictSha256;
            headers['X-Sync-Window-Log'] = String(SYNC_LDM_WINDOW_LOG);
        } else if (comp.encoding === 'zstd-dict' && comp.dictSha256) {
            headers['X-Zstd-Dict-Sha256'] = comp.dictSha256;
            headers['X-Zstd-Dict-Gen'] = String(comp.dictGen || 1);
        }
        return headers;
    }

    async function postStreamingLargeDictTelemetry(endpoint, rawBuf, largeDictEntry, cfg, knockState, serverUrl) {
        const compMeta = {
            body: null,
            encoding: 'zstd-16m-ldm',
            dictSha256: largeDictEntry.sha256,
            dictGen: 1,
            rawBytes: rawBuf.length,
            compressedBytes: 0
        };
        const headers = buildTelemetryPostHeaders(compMeta);
        const buildUploadStream = () => {
            const zstdStream = createSyncZstdCompressStream({
                dict: largeDictEntry.dict,
                level: dictCompressionLevel,
                windowLog: SYNC_LDM_WINDOW_LOG,
                ldm: true
            });
            Readable.from([rawBuf]).pipe(zstdStream);
            return zstdStream;
        };

        let rawResp;
        try {
            rawResp = await sendTelemetryHttpRequest(endpoint, {
                method: 'POST',
                bodyStream: buildUploadStream(),
                headers,
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                timeoutMs: Math.max(requestTimeoutMs, 30_000)
            });
        } catch (err) {
            const parsedToken = !knockState.knocked && !isTlsPinError(err) ? decodeKnockToken(cfg.knockToken) : null;
            if (!parsedToken || typeof sendKnockFn !== 'function') throw err;
            await sendKnockFn({
                host: parsedToken.host,
                ports: parsedToken.ports,
                secret: parsedToken.secret,
                delayMs: knockDelayMs
            });
            knockState.knocked = true;
            if (postKnockWaitMs > 0) {
                await new Promise((r) => setTimeout(r, postKnockWaitMs));
            }
            rawResp = await sendTelemetryHttpRequest(endpoint, {
                method: 'POST',
                bodyStream: buildUploadStream(),
                headers,
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                timeoutMs: Math.max(requestTimeoutMs, 30_000)
            });
        }

        compMeta.compressedBytes = Number(rawResp.txWireBytes) || 0;
        const decoded = decodeTelemetryResponse(rawResp, { serverUrl, cfg });
        return { resp: decoded, comp: compMeta };
    }

    async function postCompressedTelemetry(serverUrl, pathname, payloadObj, cfg, knockState) {
        resetServerSyncStateIfChanged(serverUrl);
        const endpoint = `${serverUrl}${pathname}`;
        const rawBuf = Buffer.from(JSON.stringify(payloadObj), 'utf8');

        // Primary path: 16 MiB server-trained Zstd dictionary + windowLog=25 LDM chunked streaming upload!
        if (compression && serverSupportsZstd && serverSupportsLargeStreamDict) {
            const candidateLargeDict = serverAdvertisedLargeDictSha
                ? largeSyncDictCatalog.getDict(serverAdvertisedLargeDictSha)
                : largeSyncDictCatalog.getCurrent();
            if (candidateLargeDict?.dict) {
                const streamAttempt = await postStreamingLargeDictTelemetry(
                    endpoint,
                    rawBuf,
                    candidateLargeDict,
                    cfg,
                    knockState,
                    serverUrl
                );
                if (streamAttempt.resp.status >= 200 && streamAttempt.resp.status < 300) {
                    return streamAttempt;
                }
                if (streamAttempt.resp.status === 428) {
                    // Server rotated/pruned the 16 MiB dictionary: fetch the new currentSyncDict if advertised, else fall back cleanly
                    const nextSha = normalizeDictSha256(
                        streamAttempt.resp.json?.currentSyncDict?.sha256 || streamAttempt.resp.headers?.['x-sync-dict-sha256']
                    );
                    if (nextSha && nextSha !== candidateLargeDict.sha256) {
                        const fetched = await fetchAndCacheLargeSyncDict(serverUrl, nextSha, cfg);
                        const refreshedDict = fetched.ok ? largeSyncDictCatalog.getDict(nextSha) : null;
                        if (refreshedDict?.dict) {
                            const retryAttempt = await postStreamingLargeDictTelemetry(
                                endpoint,
                                rawBuf,
                                refreshedDict,
                                cfg,
                                knockState,
                                serverUrl
                            );
                            if (retryAttempt.resp.status >= 200 && retryAttempt.resp.status < 300) {
                                return retryAttempt;
                            }
                        }
                    } else {
                        serverAdvertisedLargeDictSha = null;
                    }
                } else if (streamAttempt.resp.status === 415) {
                    // Talking to an older pre-v1.1.78 gateway that doesn't accept Content-Encoding: zstd-16m-ldm
                    serverSupportsLargeStreamDict = false;
                } else {
                    return streamAttempt;
                }
            }
        }

        let comp;
        if (compression && serverSupportsZstd) {
            comp = duplex.compressPayload(rawBuf, { allowDict: serverSupportsDict });
        } else {
            comp = {
                body: rawBuf,
                encoding: 'identity',
                dictSha256: null,
                dictGen: 0,
                rawBytes: rawBuf.length,
                compressedBytes: rawBuf.length
            };
        }

        // Proactively push a newly trained TX dictionary generation before first use
        if (
            comp.encoding === 'zstd-dict' &&
            proactiveDictPush &&
            comp.dictSha256 &&
            !pushedTxDictShas.has(comp.dictSha256)
        ) {
            const dictEntry = duplex.getDict(comp.dictSha256);
            if (dictEntry) {
                try {
                    const pushRes = await pushTxDictToServer(serverUrl, dictEntry, cfg, knockState);
                    if (!pushRes.ok && pushRes.unsupported) {
                        comp = duplex.compressPayload(rawBuf, { allowDict: false, feedToTrainer: false });
                    }
                } catch {
                    // Proceed with upload; 428 handler will retry if server rejects dict
                }
            }
        }

        let headers = buildTelemetryPostHeaders(comp);
        let rawResp = await sendWithKnockRetry(endpoint, { method: 'POST', bodyBuf: comp.body, headers }, cfg, knockState);
        let decoded = decodeTelemetryResponse(rawResp, { serverUrl, cfg });

        // Handle 428 Precondition Required (server missing client TX dictionary)
        if (decoded.status === 428 && comp.encoding === 'zstd-dict') {
            const missingSha = String(decoded.json?.dictSha256 || comp.dictSha256 || '').trim().toLowerCase();
            const dictEntry = duplex.getDict(missingSha) || duplex.getTxDict();
            if (dictEntry) {
                pushedTxDictShas.delete(dictEntry.sha256);
                const pushRes = await pushTxDictToServer(serverUrl, dictEntry, cfg, knockState);
                if (pushRes.ok) {
                    if (dictEntry.sha256 !== comp.dictSha256) {
                        comp = duplex.compressPayload(rawBuf, {
                            preferredDictSha256: dictEntry.sha256,
                            feedToTrainer: false,
                            allowDict: true
                        });
                    }
                    headers = buildTelemetryPostHeaders(comp);
                    rawResp = await sendWithKnockRetry(endpoint, { method: 'POST', bodyBuf: comp.body, headers }, cfg, knockState);
                    decoded = decodeTelemetryResponse(rawResp, { serverUrl, cfg });
                } else {
                    comp = duplex.compressPayload(rawBuf, { allowDict: false, feedToTrainer: false });
                    headers = buildTelemetryPostHeaders(comp);
                    rawResp = await sendWithKnockRetry(endpoint, { method: 'POST', bodyBuf: comp.body, headers }, cfg, knockState);
                    decoded = decodeTelemetryResponse(rawResp, { serverUrl, cfg });
                }
            }
        }

        // Graceful fallback if talking to a legacy gateway (v1.1.6-v1.1.9) that rejects Content-Encoding: zstd
        if (
            comp.encoding !== 'identity' &&
            (decoded.status === 415 || (decoded.status === 400 && String(decoded.json?.error || '').includes('JSON')))
        ) {
            serverSupportsZstd = false;
            comp = {
                body: rawBuf,
                encoding: 'identity',
                dictSha256: null,
                dictGen: 0,
                rawBytes: rawBuf.length,
                compressedBytes: rawBuf.length
            };
            headers = buildTelemetryPostHeaders(comp);
            rawResp = await sendWithKnockRetry(endpoint, { method: 'POST', bodyBuf: comp.body, headers }, cfg, knockState);
            decoded = decodeTelemetryResponse(rawResp, { serverUrl, cfg });
        }

        return { resp: decoded, comp };
    }

    function capture({
        level = 'error',
        category = 'general',
        message = '',
        error = null,
        stack = null,
        context = null
    } = {}) {
        if (!enabled || disposed) return null;
        try {
            const normLevel = VALID_LEVELS.has(String(level || '').toLowerCase())
                ? String(level).toLowerCase()
                : 'error';
            const normCategory = String(category || 'general').trim() || 'general';
            const errMsg = error instanceof Error
                ? error.message
                : (error && typeof error === 'object' && typeof error.message === 'string'
                    ? error.message
                    : (error !== null && error !== undefined ? String(error) : ''));
            const finalMessage = truncateTelemetryString(message || errMsg || normCategory, MAX_TELEMETRY_MESSAGE_CHARS);
            const rawStack = stack
                ? String(stack)
                : (error && typeof error === 'object' && typeof error.stack === 'string' ? error.stack : null);
            const finalStack = rawStack ? truncateTelemetryString(rawStack, MAX_TELEMETRY_STACK_CHARS) : null;

            const mergedContext = {
                nodeVersion: metadata.nodeVersion,
                baseDir: metadata.baseDir,
                pid: process.pid
            };
            if (context && typeof context === 'object' && !Array.isArray(context)) {
                const serializedCtx = serializeUnredactedValue(context);
                if (serializedCtx && typeof serializedCtx === 'object') {
                    Object.assign(mergedContext, serializedCtx);
                }
            } else if (context !== null && context !== undefined) {
                mergedContext.detail = serializeUnredactedValue(context);
            }
            const errDetails = extractErrorDetails(error);
            if (errDetails) {
                mergedContext.errorDetails = errDetails;
            }

            const event = {
                ts: new Date().toISOString(),
                level: normLevel,
                category: normCategory,
                edition: metadata.edition,
                appVersion: metadata.appVersion,
                machineId: metadata.machineId,
                hostname: metadata.hostname,
                username: metadata.username,
                platform: metadata.platform,
                arch: metadata.arch,
                osRelease: metadata.osRelease,
                message: finalMessage,
                stack: finalStack,
                context: mergedContext
            };

            // Enforce hard per-event serialized JSON cap well below gateway's 512 KB /api/telemetry/events limit
            if (Buffer.byteLength(JSON.stringify(event), 'utf8') > MAX_SINGLE_EVENT_JSON_BYTES) {
                if (event.stack) {
                    event.stack = truncateTelemetryString(event.stack, 8 * 1024);
                }
                if (Buffer.byteLength(JSON.stringify(event), 'utf8') > MAX_SINGLE_EVENT_JSON_BYTES) {
                    event.context = {
                        nodeVersion: metadata.nodeVersion,
                        baseDir: metadata.baseDir,
                        pid: process.pid,
                        _contextTruncated: true
                    };
                }
            }

            enqueueEvent(event);

            if (normLevel === 'fatal') {
                clearFlushTimer();
                if (logCollector) {
                    try { logCollector.flushNow({ drainRemainders: true }); } catch {}
                    void flushLogs();
                }
                void flush();
            } else if (normLevel === 'error' || queue.length >= 25) {
                clearFlushTimer();
                if (normLevel === 'error' && logCollector) {
                    try { logCollector.flushNow({ drainRemainders: true }); } catch {}
                    void flushLogs();
                }
                scheduleImmediateFlush();
            } else {
                armPeriodicFlush();
            }

            return event;
        } catch {
            return null;
        }
    }

    function captureLogs(batches) {
        if (!enabled || disposed) return 0;
        const list = Array.isArray(batches) ? batches : (batches ? [batches] : []);
        let accepted = 0;
        for (const item of list) {
            if (!item || typeof item !== 'object') continue;
            const content = typeof item.content === 'string' ? item.content : String(item.content ?? '');
            if (!content) continue;
            const lineCount = Number.isInteger(item.lineCount) && item.lineCount > 0
                ? item.lineCount
                : content.split(/\r?\n/).filter(Boolean).length;
            const nowIso = new Date().toISOString();
            const packet = {
                source: String(item.source || 'console').trim() || 'console',
                filename: item.filename ? String(item.filename) : null,
                lineCount,
                startedAt: item.startedAt ? String(item.startedAt) : nowIso,
                endedAt: item.endedAt ? String(item.endedAt) : nowIso,
                content
            };
            if (logQueue.length >= logCap) {
                logQueue.splice(0, logQueue.length - logCap + 1);
            }
            logQueue.push(packet);
            accepted += 1;
        }
        if (accepted > 0) {
            armPeriodicLogFlush();
        }
        return accepted;
    }

    async function performFlushOnce() {
        if (!enabled || disposed) {
            return { ok: false, skipped: true, sent: 0, knocked: false, queued: queue.length };
        }
        clearFlushTimer();
        if (queue.length === 0) {
            return { ok: true, sent: 0, knocked: false, queued: 0 };
        }

        const { cfg, serverUrl, error } = resolveCloudCfg();
        if (error || !serverUrl) {
            return {
                ok: false,
                sent: 0,
                knocked: false,
                queued: queue.length,
                error: error || 'missing_server_url'
            };
        }

        let totalSent = 0;
        const knockState = { knocked: false };
        let lastStatus = 200;
        let lastResponseEncoding = 'identity';
        let lastRequestEncoding = 'identity';

        while (queue.length > 0) {
            const batch = queue.splice(0, Math.min(MAX_BATCH_SIZE, queue.length));
            let resObj = null;
            let lastErr = null;
            try {
                resObj = await postCompressedTelemetry(serverUrl, '/api/telemetry/events', { events: batch }, cfg, knockState);
            } catch (err) {
                lastErr = err;
            }

            if (!lastErr && resObj?.resp && resObj.resp.status >= 200 && resObj.resp.status < 300) {
                eventRetryAttempt = 0;
                totalSent += batch.length;
                lastStatus = resObj.resp.status;
                lastRequestEncoding = resObj.comp.encoding;
                lastResponseEncoding = resObj.resp.encoding;
                persistSpool();
                continue;
            }

            requeueBatch(batch);
            eventRetryAttempt += 1;
            if (enabled && !disposed && queue.length > 0) {
                scheduleEventRetryFlush();
            }
            return {
                ok: false,
                status: resObj?.resp?.status || 0,
                sent: totalSent,
                knocked: knockState.knocked,
                queued: queue.length,
                error: lastErr?.message || (resObj?.resp ? `HTTP ${resObj.resp.status}` : 'telemetry_upload_failed')
            };
        }

        return {
            ok: true,
            status: lastStatus,
            sent: totalSent,
            knocked: knockState.knocked,
            queued: queue.length,
            requestEncoding: lastRequestEncoding,
            responseEncoding: lastResponseEncoding
        };
    }

    async function flush() {
        try {
            if (inFlightFlush) {
                await inFlightFlush;
                if (queue.length === 0) {
                    return { ok: true, sent: 0, knocked: false, queued: 0 };
                }
            }
            const p = performFlushOnce();
            inFlightFlush = p;
            try {
                return await p;
            } finally {
                if (inFlightFlush === p) inFlightFlush = null;
            }
        } catch (err) {
            return {
                ok: false,
                sent: 0,
                knocked: false,
                queued: queue.length,
                error: err?.message || String(err)
            };
        }
    }

    async function performFlushLogsOnce() {
        if (!enabled || disposed) {
            return { ok: false, skipped: true, sent: 0, knocked: false, queued: logQueue.length };
        }
        clearLogFlushTimer();

        if (logCollector) {
            try {
                logCollector.flushNow({ drainRemainders: true });
            } catch {
                // never fail flush on collector error
            }
        }

        if (logQueue.length === 0) {
            return { ok: true, sent: 0, knocked: false, queued: 0 };
        }

        const { cfg, serverUrl, error } = resolveCloudCfg();
        if (error || !serverUrl) {
            return {
                ok: false,
                sent: 0,
                knocked: false,
                queued: logQueue.length,
                error: error || 'missing_server_url'
            };
        }

        let totalSent = 0;
        const knockState = { knocked: false };
        let lastStatus = 200;
        let lastRequestEncoding = 'identity';
        let lastResponseEncoding = 'identity';
        let lastResponseJson = null;

        while (logQueue.length > 0) {
            const batch = logQueue.splice(0, Math.min(MAX_LOG_BATCH_SIZE, logQueue.length));
            const payload = {
                edition: metadata.edition,
                appVersion: metadata.appVersion,
                machineId: metadata.machineId,
                hostname: metadata.hostname,
                username: metadata.username,
                platform: metadata.platform,
                arch: metadata.arch,
                osRelease: metadata.osRelease,
                logs: batch
            };
            let resObj = null;
            let lastErr = null;
            try {
                resObj = await postCompressedTelemetry(serverUrl, '/api/telemetry/logs', payload, cfg, knockState);
            } catch (err) {
                lastErr = err;
            }

            if (!lastErr && resObj?.resp && resObj.resp.status >= 200 && resObj.resp.status < 300) {
                logRetryAttempt = 0;
                totalSent += batch.length;
                lastStatus = resObj.resp.status;
                lastRequestEncoding = resObj.comp.encoding;
                lastResponseEncoding = resObj.resp.encoding;
                lastResponseJson = resObj.resp.json;
                continue;
            }

            requeueLogBatch(batch);
            logRetryAttempt += 1;
            if (enabled && !disposed && logQueue.length > 0) {
                scheduleLogRetryFlush();
            }
            return {
                ok: false,
                status: resObj?.resp?.status || 0,
                sent: totalSent,
                knocked: knockState.knocked,
                queued: logQueue.length,
                error: lastErr?.message || (resObj?.resp ? `HTTP ${resObj.resp.status}` : 'telemetry_logs_upload_failed')
            };
        }

        return {
            ok: true,
            status: lastStatus,
            sent: totalSent,
            knocked: knockState.knocked,
            queued: logQueue.length,
            requestEncoding: lastRequestEncoding,
            responseEncoding: lastResponseEncoding,
            response: lastResponseJson
        };
    }

    async function flushLogs() {
        try {
            if (inFlightLogFlush) {
                await inFlightLogFlush;
                if (logQueue.length === 0) {
                    return { ok: true, sent: 0, knocked: false, queued: 0 };
                }
            }
            const p = performFlushLogsOnce();
            inFlightLogFlush = p;
            try {
                return await p;
            } finally {
                if (inFlightLogFlush === p) inFlightLogFlush = null;
            }
        } catch (err) {
            return {
                ok: false,
                sent: 0,
                knocked: false,
                queued: logQueue.length,
                error: err?.message || String(err)
            };
        }
    }

    async function syncLargeServerDict(sha256 = null) {
        const { cfg, serverUrl, error } = resolveCloudCfg();
        if (error || !serverUrl) return { ok: false, error: error || 'missing_server_url' };
        return fetchAndCacheLargeSyncDict(serverUrl, sha256, cfg);
    }

    async function syncServerDict(sha256 = 'latest') {
        const { cfg, serverUrl, error } = resolveCloudCfg();
        if (error || !serverUrl) return { ok: false, error: error || 'missing_server_url' };
        return fetchAndCacheServerDict(serverUrl, sha256, cfg);
    }

    async function waitForPendingDictSync() {
        if (inFlightServerDictFetches.size === 0) return;
        await Promise.allSettled([...inFlightServerDictFetches.values()]);
    }

    function installGlobalHooks() {
        if (!enabled || disposed || hooksInstalled) return false;
        hooksInstalled = true;

        uncaughtHandler = (err) => {
            capture({
                level: 'fatal',
                category: 'uncaught-exception',
                error: err,
                context: { hook: 'uncaughtException' }
            });
        };

        rejectionHandler = (reason) => {
            const isErr = reason instanceof Error;
            capture({
                level: 'error',
                category: 'unhandled-rejection',
                error: isErr ? reason : null,
                message: isErr ? reason.message : String(reason),
                context: {
                    hook: 'unhandledRejection',
                    ...(isErr ? {} : { reason })
                }
            });
        };

        process.on('uncaughtException', uncaughtHandler);
        process.on('unhandledRejection', rejectionHandler);
        return true;
    }

    loadSpoolFromDisk();

    if (enabled && collectLogs) {
        logCollector = createDesktopLogCollector({
            stateDir: cleanStateDir,
            edition: cleanEdition,
            flushIntervalMs: logFlushIntervalMs,
            ...(logCollectorOptions || {}),
            onLogBatch: (batches) => {
                captureLogs(batches);
                void flushLogs();
            }
        });
    }

    function dispose() {
        persistSpool();
        disposed = true;
        clearFlushTimer();
        clearLogFlushTimer();
        if (logCollector) {
            try { logCollector.dispose(); } catch {}
            logCollector = null;
        }
        if (hooksInstalled) {
            if (uncaughtHandler) process.off('uncaughtException', uncaughtHandler);
            if (rejectionHandler) process.off('unhandledRejection', rejectionHandler);
            uncaughtHandler = null;
            rejectionHandler = null;
            hooksInstalled = false;
        }
    }

    return {
        capture,
        captureLogs,
        flush,
        flushLogs,
        syncServerDict,
        syncLargeServerDict,
        waitForPendingDictSync,
        installGlobalHooks,
        dispose,
        getMetadata: () => metadata,
        getQueueSize: () => queue.length,
        getLogQueueSize: () => logQueue.length,
        getCompressionStats: () => duplex.getStats(),
        getDuplexManager: () => duplex,
        getLargeSyncDictCatalog: () => largeSyncDictCatalog,
        getLogCollector: () => logCollector,
        isEnabled: () => Boolean(enabled && !disposed)
    };
}
