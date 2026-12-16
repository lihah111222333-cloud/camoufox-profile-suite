import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { Transform, pipeline } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import zlib from 'node:zlib';
import { WebSocketServer } from 'ws';
import {
    ALL_PERMS,
    ROLE_TEMPLATES,
    createCloudDb,
    generateAdminUsername,
    generateStrongPassword,
    normalizeClientIp
} from './auth-db.mjs';
import { createCloudStreamManager } from './stream-manager.mjs';
import { createVaultStreamRunner } from './vault-stream-runner.mjs';
import {
    DEFAULT_MAX_ARCHIVE_BYTES,
    DEFAULT_MAX_CLIENT_ASSET_BYTES,
    createCloudUpdater
} from './updater.mjs';
import { createAccountVaultRouteHandler } from './account-vault-routes.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function loadZstdDuplexModule() {
    const candidates = [
        path.resolve(__dirname, '..', 'shared', 'zstd-duplex-dict.mjs'),
        path.resolve(__dirname, '..', '..', 'shared', 'zstd-duplex-dict.mjs'),
        path.resolve(__dirname, '..', '..', 'fingerprint', 'shared', 'zstd-duplex-dict.mjs')
    ];
    for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
            return import(pathToFileURL(candidate).href);
        }
    }
    throw new Error(`Unable to locate shared/zstd-duplex-dict.mjs from ${__dirname}`);
}

const {
    AUTO_DICT_MAX_BYTES,
    SYNC_FRAME_CONTENT_TYPE,
    createZstdDuplexManager,
    decodeSyncBinaryFrame,
    encodeSyncBinaryFrame
} = await loadZstdDuplexModule();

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
const SHARED_DIR = [
    path.resolve(__dirname, '..', 'shared'),
    path.resolve(__dirname, '..', '..', 'shared'),
    path.resolve(__dirname, '..', '..', 'fingerprint', 'shared')
].find((d) => fs.existsSync(d)) || path.resolve(__dirname, '..', 'shared');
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
const VIEWER_HTML_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data: blob:; frame-ancestors 'self'";

const WS_HIGH_WATERMARK = 512 * 1024;
const WS_LOW_WATERMARK = 128 * 1024;
const WS_HEARTBEAT_INTERVAL_MS = 30_000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_MAP_KEYS = 5000;
const PROFILE_CACHE_TTL_MS = 10_000;
const HEALTH_CACHE_TTL_MS = 5_000;
const SYNC_MAX_BODY_BYTES = 192 * 1024 * 1024;
const SYNC_MAX_ARCHIVE_BYTES = 128 * 1024 * 1024;
const SYNC_RPC_TIMEOUT_MS = 120_000;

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

function parseClientIpHop(rawHop) {
    if (typeof rawHop !== 'string') return null;
    const token = rawHop.trim();
    if (!token || token.length > 80) return null;
    const direct = normalizeClientIp(token);
    if (direct) return direct;
    const bracketMatch = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(token);
    if (bracketMatch) {
        if (bracketMatch[2] !== undefined) {
            const p = Number(bracketMatch[2]);
            if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
        }
        return normalizeClientIp(bracketMatch[1]);
    }
    const v4PortMatch = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(token);
    if (v4PortMatch) {
        const p = Number(v4PortMatch[2]);
        if (!Number.isInteger(p) || p < 1 || p > 65535) return null;
        return normalizeClientIp(v4PortMatch[1]);
    }
    return null;
}

function getClientIp(req, trustProxy = TRUST_PROXY) {
    if (trustProxy) {
        const rawXff = req.headers['x-forwarded-for'];
        const xffStr = Array.isArray(rawXff) ? rawXff.join(',') : String(rawXff || '');
        if (xffStr) {
            const parts = xffStr.split(',');
            const maxHops = Math.min(parts.length, 16);
            for (let i = 0; i < maxHops; i++) {
                const parsedHop = parseClientIpHop(parts[i]);
                if (parsedHop) return parsedHop.ip;
            }
        }
    }
    const sockRaw = req.socket?.remoteAddress || '';
    const parsedSock = normalizeClientIp(sockRaw);
    return parsedSock ? parsedSock.ip : 'unknown';
}

function decodeRouteParam(raw, label = '路径参数') {
    try {
        return decodeURIComponent(raw);
    } catch {
        throw Object.assign(new Error(`无效的${label}编码`), { status: 400, code: 'INVALID_URI_ENCODING' });
    }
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

function hasSyncBinaryContentType(req) {
    const ct = String(req.headers['content-type'] || '').trim().toLowerCase();
    return ct === SYNC_FRAME_CONTENT_TYPE
        || ct.startsWith(`${SYNC_FRAME_CONTENT_TYPE};`)
        || ct === 'application/octet-stream'
        || ct.startsWith('application/octet-stream;');
}

function detectSyncArchiveCodecMagic(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 2) return null;
    if (buf.length >= 4 && buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd) {
        return 'tar.zst';
    }
    if (buf[0] === 0x1f && buf[1] === 0x8b) {
        return 'tar.gz';
    }
    return null;
}

const DEFAULT_BANDWIDTH_UP_MBPS = Math.max(1, Number(process.env.CAMOUFOX_BANDWIDTH_UP_MBPS) || 12);
const DEFAULT_BANDWIDTH_DOWN_MBPS = Math.max(1, Number(process.env.CAMOUFOX_BANDWIDTH_DOWN_MBPS) || 12);
const DEFAULT_BANDWIDTH_HIGH_WATERMARK = (() => {
    const raw = Number(process.env.CAMOUFOX_BANDWIDTH_HIGH_WATERMARK);
    if (Number.isFinite(raw) && raw > 0) {
        const frac = raw > 1 ? raw / 100 : raw;
        return Math.min(0.95, Math.max(0.4, frac));
    }
    return 0.80;
})();
const DEFAULT_BANDWIDTH_CRITICAL_WATERMARK = (() => {
    const raw = Number(process.env.CAMOUFOX_BANDWIDTH_CRITICAL_WATERMARK);
    if (Number.isFinite(raw) && raw > 0) {
        const frac = raw > 1 ? raw / 100 : raw;
        return Math.min(0.99, Math.max(DEFAULT_BANDWIDTH_HIGH_WATERMARK + 0.05, frac));
    }
    return Math.min(0.98, Math.max(0.92, DEFAULT_BANDWIDTH_HIGH_WATERMARK + 0.12));
})();
const WATERMARK_WINDOW_MS = 3_000;
const NIC_SAMPLE_MIN_INTERVAL_MS = 500;
const VIRTUAL_NIC_PREFIXES = ['lo', 'docker', 'veth', 'br-', 'virbr', 'tailscale', 'wg', 'tun', 'tap', 'cni', 'flannel', 'kube'];

/**
 * Pure watermark rate allocator for constrained VPS links (e.g. 12 Mbps up/down).
 * Always reserves >=20% headroom for control-plane API, auth, heartbeats, SSH and metadataOnly pulls.
 */
export function computeBandwidthWatermarkPolicy({
    upMbps = 12,
    downMbps = 12,
    txBps = 0,
    rxBps = 0,
    activeUploads = 0,
    activeDownloads = 0,
    activeStreams = 0,
    maxConcurrentUploads = 2,
    ewmaUploadMs = 0,
    highWatermark = DEFAULT_BANDWIDTH_HIGH_WATERMARK,
    criticalWatermark = DEFAULT_BANDWIDTH_CRITICAL_WATERMARK
} = {}) {
    const safeUpMbps = Math.max(1, Number(upMbps) || 12);
    const safeDownMbps = Math.max(1, Number(downMbps) || 12);
    const rawHigh = Number(highWatermark);
    const highWm = Number.isFinite(rawHigh) && rawHigh > 0
        ? Math.min(0.95, Math.max(0.4, rawHigh > 1 ? rawHigh / 100 : rawHigh))
        : 0.80;
    const rawCrit = Number(criticalWatermark);
    const critWm = Number.isFinite(rawCrit) && rawCrit > 0
        ? Math.min(0.99, Math.max(highWm + 0.05, rawCrit > 1 ? rawCrit / 100 : rawCrit))
        : Math.min(0.98, Math.max(0.92, highWm + 0.12));
    const upCapBps = Math.round((safeUpMbps * 1_000_000) / 8);
    const downCapBps = Math.round((safeDownMbps * 1_000_000) / 8);
    const curTx = Math.max(0, Number(txBps) || 0);
    const curRx = Math.max(0, Number(rxBps) || 0);
    const rxWatermark = downCapBps > 0 ? (curRx / downCapBps) : 0;
    const txWatermark = upCapBps > 0 ? (curTx / upCapBps) : 0;
    const watermark = Math.max(rxWatermark, txWatermark);

    const uploads = Math.max(0, Number(activeUploads) || 0);
    const downloads = Math.max(0, Number(activeDownloads) || 0);
    const streams = Math.max(0, Number(activeStreams) || 0);
    const maxUploads = Math.max(1, Number(maxConcurrentUploads) || 2);
    const avgMs = Math.max(0, Number(ewmaUploadMs) || 0);

    let level = 'idle';
    if (watermark >= critWm || uploads >= maxUploads + 1) {
        level = 'critical';
    } else if (
        watermark >= highWm ||
        uploads >= maxUploads ||
        downloads >= 3 ||
        streams >= 2 ||
        (avgMs > 12_000 && uploads >= 1)
    ) {
        level = 'high';
    } else if (
        watermark >= 0.35 ||
        uploads >= 1 ||
        downloads >= 1 ||
        streams >= 1 ||
        avgMs > 8_000
    ) {
        level = 'moderate';
    }

    // Per-direction dynamic ratios so a heavy upload doesn't starve downloads and vice versa,
    // while still respecting combined congestion when overall level is high/critical.
    const upRatio = level === 'critical'
        ? 0.12
        : (rxWatermark >= highWm || level === 'high'
            ? 0.22
            : (rxWatermark >= 0.35 || level === 'moderate' ? 0.42 : 0.65));
    const downRatio = level === 'critical'
        ? 0.20
        : (txWatermark >= highWm || level === 'high'
            ? 0.35
            : (txWatermark >= 0.35 || level === 'moderate' ? 0.55 : 0.75));

    const minUploadFloor = Math.min(Math.round(downCapBps * 0.10), 96 * 1024);
    const minDownloadFloor = Math.min(Math.round(upCapBps * 0.12), 128 * 1024);
    const recommendedUploadBps = Math.max(
        Math.max(32 * 1024, minUploadFloor),
        Math.round((downCapBps * upRatio) / Math.max(1, uploads))
    );
    const recommendedDownloadBps = Math.max(
        Math.max(48 * 1024, minDownloadFloor),
        Math.round((upCapBps * downRatio) / Math.max(1, downloads))
    );

    const busy = level === 'high' || level === 'critical';
    const recommendedDelayMs = level === 'critical'
        ? Math.min(15_000, 8_000 + uploads * 2_000 + streams * 1_500)
        : (level === 'high'
            ? Math.min(10_000, 4_500 + uploads * 1_500 + streams * 1_000)
            : (level === 'moderate'
                ? Math.min(4_000, 1_200 + uploads * 800 + streams * 600)
                : 0));

    return {
        level,
        busy,
        upMbps: safeUpMbps,
        downMbps: safeDownMbps,
        upCapBps,
        downCapBps,
        txBps: Math.round(curTx),
        rxBps: Math.round(curRx),
        txWatermarkPct: Math.round(txWatermark * 1000) / 10,
        rxWatermarkPct: Math.round(rxWatermark * 1000) / 10,
        watermarkPct: Math.round(watermark * 1000) / 10,
        highWatermarkPct: Math.round(highWm * 1000) / 10,
        criticalWatermarkPct: Math.round(critWm * 1000) / 10,
        recommendedUploadBps,
        recommendedDownloadBps,
        recommendedDelayMs
    };
}

function readLinuxHostNicTotals() {
    if (process.platform !== 'linux') return null;
    try {
        const text = fs.readFileSync('/proc/net/dev', 'utf8');
        let rxTotal = 0;
        let txTotal = 0;
        let matched = 0;
        for (const rawLine of text.split('\n')) {
            const colonIdx = rawLine.indexOf(':');
            if (colonIdx <= 0) continue;
            const iface = rawLine.slice(0, colonIdx).trim();
            if (!iface) continue;
            if (VIRTUAL_NIC_PREFIXES.some((p) => iface === p || iface.startsWith(p))) continue;
            const fields = rawLine.slice(colonIdx + 1).trim().split(/\s+/);
            if (fields.length < 9) continue;
            const rx = Number(fields[0]);
            const tx = Number(fields[8]);
            if (Number.isFinite(rx) && Number.isFinite(tx)) {
                rxTotal += rx;
                txTotal += tx;
                matched += 1;
            }
        }
        return matched > 0 ? { rxTotal, txTotal, at: Date.now() } : null;
    } catch {
        return null;
    }
}

function createAdaptiveRateThrottleTransform({ getRateBps, onBytes, chunkSize = 32 * 1024 } = {}) {
    let windowStartMs = Date.now();
    let windowBytes = 0;
    let delayTimer = null;

    const tr = new Transform({
        transform(chunk, _encoding, callback) {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            if (buf.length === 0) {
                callback();
                return;
            }
            let offset = 0;
            const pump = () => {
                if (tr.destroyed) {
                    callback();
                    return;
                }
                const slice = buf.length - offset <= chunkSize
                    ? buf.subarray(offset)
                    : buf.subarray(offset, offset + chunkSize);
                offset += slice.length;
                if (typeof onBytes === 'function') {
                    try { onBytes(slice.length); } catch {}
                }
                tr.push(slice);

                const rateBps = typeof getRateBps === 'function' ? Number(getRateBps()) : 0;
                const now = Date.now();
                if (now - windowStartMs > 2000) {
                    windowStartMs = now;
                    windowBytes = 0;
                }
                windowBytes += slice.length;
                let waitMs = 0;
                if (Number.isFinite(rateBps) && rateBps > 0) {
                    const expectedMs = (windowBytes * 1000) / rateBps;
                    const elapsedMs = now - windowStartMs;
                    waitMs = Math.min(1000, Math.max(0, Math.round(expectedMs - elapsedMs)));
                }

                const next = () => {
                    if (offset < buf.length) pump();
                    else callback();
                };
                if (waitMs >= 10) {
                    delayTimer = setTimeout(() => {
                        delayTimer = null;
                        next();
                    }, waitMs);
                    delayTimer.unref?.();
                } else {
                    next();
                }
            };
            pump();
        },
        destroy(err, callback) {
            if (delayTimer) {
                clearTimeout(delayTimer);
                delayTimer = null;
            }
            callback(err);
        }
    });
    return tr;
}

async function sendPacedBuffer(res, buf, { getRateBps, onBytes, chunkSize = 32 * 1024 } = {}) {
    if (!Buffer.isBuffer(buf) || buf.length === 0) {
        res.end();
        return;
    }
    const initialRate = typeof getRateBps === 'function' ? Number(getRateBps()) : 0;
    if (buf.length <= chunkSize || !Number.isFinite(initialRate) || initialRate <= 0) {
        if (typeof onBytes === 'function') {
            try { onBytes(buf.length); } catch {}
        }
        res.end(buf);
        return;
    }
    let windowStartMs = Date.now();
    let windowBytes = 0;
    for (let offset = 0; offset < buf.length; offset += chunkSize) {
        if (res.destroyed || res.writableEnded) return;
        const slice = buf.subarray(offset, Math.min(buf.length, offset + chunkSize));
        if (typeof onBytes === 'function') {
            try { onBytes(slice.length); } catch {}
        }
        const ok = res.write(slice);
        if (!ok && !res.destroyed) {
            await new Promise((resolve) => {
                const done = () => {
                    res.removeListener('drain', done);
                    res.removeListener('close', done);
                    res.removeListener('error', done);
                    resolve();
                };
                res.once('drain', done);
                res.once('close', done);
                res.once('error', done);
            });
        }
        if (res.destroyed || res.writableEnded) return;
        const rateBps = typeof getRateBps === 'function' ? Number(getRateBps()) : initialRate;
        const now = Date.now();
        if (now - windowStartMs > 2000) {
            windowStartMs = now;
            windowBytes = 0;
        }
        windowBytes += slice.length;
        if (Number.isFinite(rateBps) && rateBps > 0 && offset + slice.length < buf.length) {
            const expectedMs = (windowBytes * 1000) / rateBps;
            const elapsedMs = now - windowStartMs;
            const waitMs = Math.min(1000, Math.max(0, Math.round(expectedMs - elapsedMs)));
            if (waitMs >= 10) {
                await new Promise((r) => setTimeout(r, waitMs));
            }
        }
    }
    if (!res.destroyed && !res.writableEnded) {
        res.end();
    }
}

function readRawBody(req, maxBytes = DEFAULT_MAX_ARCHIVE_BYTES, { getRateBps = null, onBytes = null } = {}) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let total = 0;
        let settled = false;
        let windowStartMs = Date.now();
        let windowBytes = 0;
        let resumeTimer = null;

        const clearResume = () => {
            if (resumeTimer) {
                clearTimeout(resumeTimer);
                resumeTimer = null;
            }
        };

        req.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (typeof onBytes === 'function') {
                try { onBytes(chunk.length); } catch {}
            }
            if (total > maxBytes) {
                settled = true;
                clearResume();
                reject(Object.assign(new Error(`上传内容超过最大限制 (${Math.round(maxBytes / (1024 * 1024))} MB)`), { status: 413 }));
                req.destroy();
                return;
            }
            chunks.push(chunk);

            if (typeof getRateBps === 'function' && total > 32 * 1024) {
                const rateBps = Number(getRateBps());
                const now = Date.now();
                if (now - windowStartMs > 2000) {
                    windowStartMs = now;
                    windowBytes = 0;
                }
                windowBytes += chunk.length;
                if (Number.isFinite(rateBps) && rateBps > 0) {
                    const expectedMs = (windowBytes * 1000) / rateBps;
                    const elapsedMs = now - windowStartMs;
                    const waitMs = Math.min(1000, Math.max(0, Math.round(expectedMs - elapsedMs)));
                    if (waitMs >= 15 && !resumeTimer) {
                        req.pause();
                        resumeTimer = setTimeout(() => {
                            resumeTimer = null;
                            if (!settled && !req.destroyed) req.resume();
                        }, waitMs);
                        resumeTimer.unref?.();
                    }
                }
            }
        });
        req.on('end', () => {
            if (settled) return;
            settled = true;
            clearResume();
            resolve(Buffer.concat(chunks));
        });
        req.on('close', () => {
            clearResume();
        });
        req.on('error', (err) => {
            if (settled) return;
            settled = true;
            clearResume();
            reject(err);
        });
    });
}

function streamRequestToTempFile(req, maxBytes, destDir) {
    return new Promise((resolve, reject) => {
        fs.mkdirSync(destDir, { recursive: true });
        const tmpPath = path.join(destDir, `.upload-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.tmp`);
        const out = fs.createWriteStream(tmpPath, { mode: 0o600 });
        const hash = crypto.createHash('sha256');
        let total = 0;
        let settled = false;

        const fail = (err) => {
            if (settled) return;
            settled = true;
            try { out.destroy(); } catch {}
            try { fs.rmSync(tmpPath, { force: true }); } catch {}
            reject(err);
        };

        out.on('error', fail);
        req.on('error', fail);
        req.on('aborted', () => fail(Object.assign(new Error('上传连接中断'), { status: 499 })));

        req.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (total > maxBytes) {
                req.pause();
                fail(Object.assign(new Error('上传文件超过最大限制'), { status: 413, code: 'PAYLOAD_TOO_LARGE' }));
                req.destroy();
                return;
            }
            hash.update(chunk);
            if (!out.write(chunk)) {
                req.pause();
                out.once('drain', () => {
                    if (!settled) req.resume();
                });
            }
        });

        req.on('end', () => {
            if (settled) return;
            out.end(() => {
                if (settled) return;
                settled = true;
                resolve({
                    filePath: tmpPath,
                    size: total,
                    sha256: hash.digest('hex')
                });
            });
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

function parseSemverParts(version) {
    const m = String(version || '').trim().replace(/^v/i, '').match(/^(\d+)\.(\d+)\.(\d+)/);
    return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function compareSemverVersions(a, b) {
    const pa = parseSemverParts(a);
    const pb = parseSemverParts(b);
    if (!pa || !pb) return 1; // Unknown version is never treated as legacy-compatible.
    for (let i = 0; i < 3; i++) {
        if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
    }
    return 0;
}

// One-time upgrade bridge for apps <= 1.1.60, whose updater has no session
// credentials. Off by default; enabled on a server only during fleet rollout,
// and only for releases at or below CAMOUFOX_LEGACY_UPDATER_MAX_VERSION.
function isLegacyUpdaterBootstrapEnabled() {
    if (!parseBoolFlag(process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP, false)) return false;
    const untilRaw = String(process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL || '').trim();
    if (untilRaw) {
        const untilMs = /^\d+$/.test(untilRaw) ? Number(untilRaw) : Date.parse(untilRaw);
        // Malformed expiry fails closed: never keep the compatibility bridge open by mistake.
        if (!Number.isFinite(untilMs)) return false;
        if (Date.now() >= untilMs) return false;
    }
    return true;
}

function isLegacyUpdaterVersionAllowed(version) {
    if (!isLegacyUpdaterBootstrapEnabled()) return false;
    if (!parseSemverParts(version)) return false;
    const maxVersion = String(process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION || '1.1.62').trim();
    return compareSemverVersions(version, maxVersion) <= 0;
}

// Studio (admin edition) is also installed on member machines that use the
// 用户端 console. Role checks govern server-side admin actions, not the right of
// an authenticated member to update the Studio app they already run.
// Off by default; enable on a server to roll Studio updates out to members.
function isMemberStudioReleaseEnabled() {
    return parseBoolFlag(process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE, false);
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
        let settled = false;
        req.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (total > maxBytes) {
                settled = true;
                reject(Object.assign(new Error('请求体过大'), { status: 413 }));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (settled) return;
            settled = true;
            try {
                const raw = Buffer.concat(chunks).toString('utf8');
                resolve(raw ? JSON.parse(raw) : {});
            } catch {
                reject(Object.assign(new Error('无效的 JSON 请求体'), { status: 400 }));
            }
        });
        req.on('error', (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        });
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
        headers['Content-Security-Policy'] = path.basename(resolved) === 'viewer.html' ? VIEWER_HTML_CSP : HTML_CSP;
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

function redactProfileForUser(profile, perms, activeSession, { redactProxy = true, localLease = null } = {}) {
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
            : null,
        local_session: localLease
            ? {
                active: true,
                user_id: localLease.userId,
                username: localLease.username,
                machine_name: localLease.machineName || null,
                acquired_at: localLease.acquiredAt,
                last_heartbeat_at: localLease.lastHeartbeatAt
            }
            : null
    };
    if (!canReveal) {
        copy.account_password = copy.account_password ? '••••••••' : '';
        copy.account_totp = copy.account_totp ? '••••••••' : '';
        if (redactProxy && copy.proxy && typeof copy.proxy === 'object') {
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

function formatSyncProxyLabel(px) {
    if (!px || typeof px !== 'object') return null;
    const host = String(px.host || '').trim();
    const port = px.port;
    if (host && port !== undefined && port !== null && port !== '') {
        const kind = String(px.kind || 'socks5').trim() || 'socks5';
        return `${kind}://${host}:${port}`;
    }
    return px.name ? String(px.name) : null;
}

function hasAccountVaultEnvConfig() {
    const pgUrl = String(process.env.CAMOUFOX_VAULT_PG_URL || '').trim();
    const pgSocket = String(process.env.CAMOUFOX_VAULT_PG_SOCKET || '').trim();
    const keyFile = String(process.env.CAMOUFOX_VAULT_KEY_FILE || '').trim();
    const blobDir = String(process.env.CAMOUFOX_VAULT_BLOB_DIR || '').trim();
    return Boolean((pgUrl || pgSocket) && keyFile && blobDir);
}

async function initAccountVaultFromEnv() {
    if (!hasAccountVaultEnvConfig()) return null;
    const pgUrl = String(process.env.CAMOUFOX_VAULT_PG_URL || '').trim();
    const pgSocketDir = String(process.env.CAMOUFOX_VAULT_PG_SOCKET || '').trim();
    const keyFile = String(process.env.CAMOUFOX_VAULT_KEY_FILE || '').trim();
    const blobDir = String(process.env.CAMOUFOX_VAULT_BLOB_DIR || '').trim();
    const [
        { createVaultPgPool },
        { loadKekRing },
        { createAccountVaultBlobStore },
        { createAccountVaultStore }
    ] = await Promise.all([
        import('./account-vault-pg.mjs'),
        import('./account-vault-crypto.mjs'),
        import('./account-vault-blobs.mjs'),
        import('./account-vault-store.mjs')
    ]);
    const kekRing = loadKekRing(keyFile);
    const blobStore = createAccountVaultBlobStore({ blobDir });
    const db = createVaultPgPool({
        pgUrl: pgUrl || undefined,
        pgSocketDir: pgSocketDir || undefined,
        pgPort: process.env.CAMOUFOX_VAULT_PG_PORT ? Number(process.env.CAMOUFOX_VAULT_PG_PORT) : undefined,
        pgDatabase: process.env.CAMOUFOX_VAULT_PG_DB || process.env.CAMOUFOX_VAULT_PG_DATABASE || undefined,
        pgUser: process.env.CAMOUFOX_VAULT_PG_USER || undefined,
        pgPassword: process.env.CAMOUFOX_VAULT_PG_PASSWORD || undefined
    });
    const store = createAccountVaultStore({ db, kekRing, blobStore });
    try {
        await store.runMigrations();
    } catch (err) {
        try { await db.close(); } catch {}
        throw err;
    }
    return { db, store };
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
    allowedOrigins = ALLOWED_ORIGINS,
    telemetryDuplexOptions = null,
    bandwidthUpMbps = DEFAULT_BANDWIDTH_UP_MBPS,
    bandwidthDownMbps = DEFAULT_BANDWIDTH_DOWN_MBPS,
    bandwidthHighWatermark = DEFAULT_BANDWIDTH_HIGH_WATERMARK,
    bandwidthCriticalWatermark = DEFAULT_BANDWIDTH_CRITICAL_WATERMARK,
    enableHostNicMeter = true,
    accountVaultStore = null,
    vaultStreamRunner = null,
    onIpBlacklistChange = null,
    knockConfigPath = process.env.CLOUD_KNOCK_CONFIG || ''
} = {}) {
    const effectiveDataDir = dataDir ? path.resolve(dataDir) : path.dirname(path.resolve(dbPath));
    const cloudDb = createCloudDb(dbPath);
    const boot = cloudDb.bootstrapAdmin({ credentialsFile });

    function notifyFirewallIpBlock(action, targetIp, entry = null) {
        const parsed = normalizeClientIp(targetIp);
        if (!parsed || parsed.isLoopback) return;
        if (typeof onIpBlacklistChange === 'function') {
            try {
                Promise.resolve(onIpBlacklistChange({
                    action,
                    ip: parsed.ip,
                    family: parsed.family,
                    entry
                })).catch(() => {});
            } catch {}
            return;
        }
        if (process.env.CLOUD_USE_SUDO_KNOCK_BAN === '1') {
            const flag = action === 'unban' ? '--unban-ip' : '--ban-ip';
            const args = [
                '-n',
                process.execPath,
                path.join(__dirname, 'knockd.mjs'),
                ...(knockConfigPath ? ['--config', knockConfigPath] : []),
                flag,
                parsed.ip
            ];
            try {
                execFile('sudo', args, { timeout: 5000 }, () => {});
            } catch {}
        }
    }

    function blacklistIpForBannedUser(clientIp, bannedUser, source, reason) {
        if (!bannedUser) return null;
        const bl = cloudDb.blacklistIp(clientIp, {
            reason: reason || `被封禁账号 (${bannedUser.username}) 再次发起请求`,
            source,
            triggeredUserId: bannedUser.id,
            triggeredUsername: bannedUser.username
        });
        if (bl) {
            notifyFirewallIpBlock('ban', bl.ip, bl);
        }
        return bl;
    }

    function extractAllCandidateSessionTokens(req) {
        const tokens = [];
        const auth = String(req.headers.authorization || '').trim();
        const bearer = /^Bearer\s+(.+)$/i.exec(auth)?.[1]?.trim();
        if (bearer) tokens.push(bearer);
        const cookies = parseCookies(req);
        const cookieTok = typeof cookies.cfx_cloud_token === 'string' ? cookies.cfx_cloud_token.trim() : '';
        if (cookieTok && !tokens.includes(cookieTok)) {
            tokens.push(cookieTok);
        }
        return tokens;
    }

    function checkRequestFromBannedSessionToken(req, clientIp) {
        const candidates = extractAllCandidateSessionTokens(req);
        for (const rawToken of candidates) {
            const owner = cloudDb.inspectSessionTokenOwner(rawToken);
            if (!owner?.user?.banned) continue;
            const bl = blacklistIpForBannedUser(
                clientIp,
                owner.user,
                'banned_account_token',
                `被封禁账号 (${owner.user.username}) 携带会话凭证再次请求`
            );
            cloudDb.appendAudit({
                userId: owner.user.id,
                username: owner.user.username,
                ip: clientIp,
                action: 'security.banned_user_request',
                target: owner.sessionId || owner.user.id,
                detail: { path: String(req.url || '').slice(0, 160), ipBlacklisted: Boolean(bl) }
            });
            return { user: owner.user, blacklisted: bl };
        }
        return null;
    }

    function findBannedTelemetryUser(topUsername, items = []) {
        const checked = new Set();
        const candidates = [topUsername, ...items.map((it) => it?.username)];
        for (const raw of candidates) {
            const u = typeof raw === 'string' ? raw.trim() : '';
            if (!u || u.length > 64) continue;
            const key = u.toLowerCase();
            if (checked.has(key)) continue;
            checked.add(key);
            const found = cloudDb.getUserWithHashByUsername(u);
            if (found?.banned) return found;
        }
        return null;
    }
    const telemetryDuplex = createZstdDuplexManager({
        role: 'server',
        persistDir: path.join(effectiveDataDir, 'telemetry-dicts'),
        maxRxDicts: 256,
        ...(telemetryDuplexOptions && typeof telemetryDuplexOptions === 'object' ? telemetryDuplexOptions : {})
    });
    const normalizedAllowedOrigins = allowedOrigins instanceof Set
        ? allowedOrigins
        : new Set(
            (Array.isArray(allowedOrigins) ? allowedOrigins : String(allowedOrigins || '').split(','))
                .map((s) => String(s || '').trim().toLowerCase())
                .filter(Boolean)
        );
    const effectiveInternalToken = String(internalToken || '').trim();

    let resolvedVaultStore = accountVaultStore || null;
    let ownedVaultDb = null;
    let vaultInitPromise = null;
    let accountVaultHandler = resolvedVaultStore
        ? createAccountVaultRouteHandler({
            vaultStore: resolvedVaultStore,
            cloudDb,
            sendJson,
            readJsonBody,
            extractSessionToken,
            auditLog: (entry) => cloudDb.appendAudit(entry)
        })
        : null;

    async function getAccountVaultHandler() {
        if (accountVaultHandler) return accountVaultHandler;
        if (!hasAccountVaultEnvConfig()) {
            accountVaultHandler = createAccountVaultRouteHandler({
                vaultStore: null,
                cloudDb,
                sendJson,
                readJsonBody,
                extractSessionToken,
                auditLog: (entry) => cloudDb.appendAudit(entry)
            });
            return accountVaultHandler;
        }
        if (!vaultInitPromise) {
            vaultInitPromise = initAccountVaultFromEnv()
                .then((res) => {
                    if (res) {
                        ownedVaultDb = res.db;
                        resolvedVaultStore = res.store;
                    }
                    accountVaultHandler = createAccountVaultRouteHandler({
                        vaultStore: resolvedVaultStore,
                        cloudDb,
                        sendJson,
                        readJsonBody,
                        extractSessionToken,
                        auditLog: (entry) => cloudDb.appendAudit(entry)
                    });
                    return accountVaultHandler;
                })
                .catch((err) => {
                    vaultInitPromise = null;
                    throw err;
                });
        }
        return await vaultInitPromise;
    }

    async function getVaultStore() {
        if (resolvedVaultStore) return resolvedVaultStore;
        await getAccountVaultHandler();
        return resolvedVaultStore;
    }

    function sendVaultApiError(res, err) {
        const status = Number.isInteger(err?.statusCode)
            ? err.statusCode
            : (Number.isInteger(err?.status) ? err.status : 500);
        const isServerErr = status >= 500 && status !== 503;
        const payload = {
            error: isServerErr ? 'Account Vault 内部错误' : String(err?.message || '请求失败'),
            code: isServerErr ? 'vault_internal_error' : (err?.code || null)
        };
        if (!isServerErr) {
            if (err?.holder !== undefined) payload.holder = err.holder;
            if (err?.conflictKey !== undefined) payload.conflictKey = err.conflictKey;
            if (err?.expectedIdentitySha256 !== undefined) payload.expectedIdentitySha256 = err.expectedIdentitySha256;
            if (err?.incomingIdentitySha256 !== undefined) payload.incomingIdentitySha256 = err.incomingIdentitySha256;
            if (err?.reason !== undefined) payload.reason = err.reason;
        }
        sendJson(res, status, payload);
    }

    async function requireVaultStore(res) {
        let store = null;
        try {
            store = await getVaultStore();
        } catch {
            sendJson(res, 503, { error: 'Account Vault 初始化失败', code: 'vault_not_configured' });
            return null;
        }
        if (!store) {
            sendJson(res, 503, { error: 'Account Vault 未配置', code: 'vault_not_configured' });
            return null;
        }
        return store;
    }

    function buildBackendHeaders(extra = {}) {
        const headers = { ...extra };
        if (effectiveInternalToken) {
            headers['X-Camoufox-Internal-Token'] = effectiveInternalToken;
        }
        return headers;
    }

    async function readTelemetryRequestBody(req, maxBytes = 2 * 1024 * 1024) {
        const wireBuf = await readRawBody(req, maxBytes);
        const rawEnc = String(req.headers['content-encoding'] || 'identity').trim().toLowerCase() || 'identity';
        const dictSha256 = String(req.headers['x-zstd-dict-sha256'] || '').trim().toLowerCase() || null;

        let decompressed;
        try {
            decompressed = telemetryDuplex.decompressPayload(wireBuf, {
                encoding: rawEnc,
                dictSha256,
                maxOutputBytes: maxBytes
            });
        } catch (err) {
            if (err?.code === 'ERR_ZSTD_DICT_MISSING') {
                throw Object.assign(new Error('dict_missing'), {
                    status: 428,
                    code: 'dict_missing',
                    dictSha256: err.dictSha256 || dictSha256 || null
                });
            }
            if (err?.code === 'ERR_ZSTD_OUTPUT_LIMIT') {
                throw Object.assign(new Error('请求体超过大小限制'), { status: 413, code: 'PAYLOAD_TOO_LARGE' });
            }
            if (err?.code === 'ERR_UNSUPPORTED_ENCODING') {
                throw Object.assign(new Error(err.message), { status: 415, code: 'UNSUPPORTED_ENCODING' });
            }
            throw Object.assign(new Error('无效的压缩请求体'), { status: 400, code: 'INVALID_COMPRESSED_BODY' });
        }

        let json;
        try {
            const text = decompressed.body.toString('utf8');
            json = text ? JSON.parse(text) : {};
        } catch {
            throw Object.assign(new Error('无效的 JSON 请求体'), { status: 400 });
        }

        return {
            json,
            rawBuf: decompressed.body,
            rawBytes: decompressed.rawBytes,
            compressedBytes: decompressed.compressedBytes,
            codec: decompressed.encoding,
            dictSha256: decompressed.dictSha256
        };
    }

    function sendTelemetryJson(req, res, statusCode, payload, extraHeaders = {}) {
        const rawBuf = Buffer.from(JSON.stringify(payload), 'utf8');
        const headers = {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'SAMEORIGIN',
            'Referrer-Policy': 'no-referrer',
            ...extraHeaders
        };

        const serverTxDict = telemetryDuplex.getTxDict();
        if (serverTxDict) {
            headers['X-Zstd-Server-Dict-Sha256'] = serverTxDict.sha256;
            headers['X-Zstd-Server-Dict-Gen'] = String(serverTxDict.gen);
        }

        const acceptTokens = String(req.headers['accept-encoding'] || '')
            .toLowerCase()
            .split(',')
            .map((t) => t.split(';')[0].trim())
            .filter(Boolean);
        const acceptsZstdDict = acceptTokens.includes('zstd-dict');
        const acceptsZstd = acceptTokens.includes('zstd');
        const acceptDictSha = String(req.headers['x-zstd-accept-dict-sha256'] || '').trim().toLowerCase();

        let outBuf = rawBuf;
        if (acceptsZstdDict && acceptDictSha && telemetryDuplex.getDict(acceptDictSha)) {
            try {
                const comp = telemetryDuplex.compressPayload(rawBuf, {
                    preferredDictSha256: acceptDictSha,
                    feedToTrainer: false,
                    allowDict: true,
                    forceDict: true
                });
                if (comp.encoding === 'zstd-dict') {
                    outBuf = comp.body;
                    headers['Content-Encoding'] = 'zstd-dict';
                    headers['X-Zstd-Dict-Sha256'] = comp.dictSha256;
                    headers['X-Zstd-Dict-Gen'] = String(comp.dictGen);
                    headers['X-Zstd-Raw-Bytes'] = String(comp.rawBytes);
                }
            } catch {
                outBuf = rawBuf;
            }
        } else if (acceptsZstd && rawBuf.length >= 64) {
            try {
                const comp = telemetryDuplex.compressPayload(rawBuf, {
                    feedToTrainer: false,
                    allowDict: false
                });
                if (comp.encoding === 'zstd') {
                    outBuf = comp.body;
                    headers['Content-Encoding'] = 'zstd';
                    headers['X-Zstd-Raw-Bytes'] = String(comp.rawBytes);
                }
            } catch {
                outBuf = rawBuf;
            }
        }

        headers['Content-Length'] = String(outBuf.length);
        for (const [k, v] of Object.entries(headers)) {
            res.setHeader(k, v);
        }
        res.writeHead(statusCode);
        res.end(outBuf);
    }

    const LOCAL_LEASE_TTL_MS = 5 * 60 * 1000;
    const localLeases = new Map();
    const inFlightSyncPulls = new Set();
    const profileSyncRevisions = new Map(); // profileId -> { contentDigest, archiveSha256 }
    const maxConcurrentSyncUploads = Math.max(
        1,
        Number(process.env.CAMOUFOX_MAX_CONCURRENT_SYNC_UPLOADS) || 2
    );
    const configuredUpMbps = Math.max(1, Number(bandwidthUpMbps) || DEFAULT_BANDWIDTH_UP_MBPS);
    const configuredDownMbps = Math.max(1, Number(bandwidthDownMbps) || DEFAULT_BANDWIDTH_DOWN_MBPS);
    let activeSyncUploads = 0;
    let activeSyncDownloads = 0;
    let activeReleaseDownloads = 0;
    let ewmaUploadMs = 0;
    let ewmaUploadBps = 0;

    // 3-second sliding window gateway byte counters + Linux /proc/net/dev NIC sampler
    const rxSamples = [];
    const txSamples = [];
    let prevNicSample = enableHostNicMeter ? readLinuxHostNicTotals() : null;
    let cachedNicRates = { at: 0, rxBps: 0, txBps: 0 };

    function pruneAndSumWindow(arr, now) {
        const cutoff = now - WATERMARK_WINDOW_MS;
        let i = 0;
        while (i < arr.length && arr[i].t < cutoff) i += 1;
        if (i > 0) arr.splice(0, i);
        let sum = 0;
        for (let j = 0; j < arr.length; j += 1) sum += arr[j].b;
        const spanMs = arr.length > 0 ? Math.max(1000, now - arr[0].t) : WATERMARK_WINDOW_MS;
        return (sum * 1000) / spanMs;
    }

    function recordGatewayRxBytes(n) {
        const b = Number(n) || 0;
        if (b <= 0) return;
        const now = Date.now();
        rxSamples.push({ t: now, b });
        if (rxSamples.length > 256) pruneAndSumWindow(rxSamples, now);
    }

    function recordGatewayTxBytes(n) {
        const b = Number(n) || 0;
        if (b <= 0) return;
        const now = Date.now();
        txSamples.push({ t: now, b });
        if (txSamples.length > 256) pruneAndSumWindow(txSamples, now);
    }

    function sampleHostNicRates(now) {
        if (!enableHostNicMeter || process.platform !== 'linux') {
            return { rxBps: 0, txBps: 0, active: false };
        }
        if (now - cachedNicRates.at < NIC_SAMPLE_MIN_INTERVAL_MS) {
            return { rxBps: cachedNicRates.rxBps, txBps: cachedNicRates.txBps, active: true };
        }
        const cur = readLinuxHostNicTotals();
        if (!cur) return { rxBps: 0, txBps: 0, active: false };
        if (prevNicSample && cur.at > prevNicSample.at) {
            const dtSec = (cur.at - prevNicSample.at) / 1000;
            const dRx = Math.max(0, cur.rxTotal - prevNicSample.rxTotal);
            const dTx = Math.max(0, cur.txTotal - prevNicSample.txTotal);
            cachedNicRates = {
                at: cur.at,
                rxBps: dtSec > 0 ? dRx / dtSec : 0,
                txBps: dtSec > 0 ? dTx / dtSec : 0
            };
        } else {
            cachedNicRates.at = cur.at;
        }
        prevNicSample = cur;
        return { rxBps: cachedNicRates.rxBps, txBps: cachedNicRates.txBps, active: true };
    }

    function recordSyncUploadMetrics(durationMs, wireBytes) {
        const dur = Math.max(1, Number(durationMs) || 1);
        const bytes = Math.max(0, Number(wireBytes) || 0);
        const alpha = 0.3;
        ewmaUploadMs = ewmaUploadMs > 0 ? (ewmaUploadMs * (1 - alpha) + dur * alpha) : dur;
        if (bytes > 0) {
            const bps = (bytes * 1000) / dur;
            ewmaUploadBps = ewmaUploadBps > 0 ? (ewmaUploadBps * (1 - alpha) + bps * alpha) : bps;
        }
    }

    function getSyncLoadSnapshot() {
        const now = Date.now();
        const gwRxBps = pruneAndSumWindow(rxSamples, now);
        const gwTxBps = pruneAndSumWindow(txSamples, now);
        const nic = sampleHostNicRates(now);
        const rxBps = Math.max(gwRxBps, nic.rxBps);
        const txBps = Math.max(gwTxBps, nic.txBps);
        const activeStreamsCount = getTotalActiveStreamCount();
        const totalDownloads = activeSyncDownloads + activeReleaseDownloads;
        const policy = computeBandwidthWatermarkPolicy({
            upMbps: configuredUpMbps,
            downMbps: configuredDownMbps,
            txBps,
            rxBps,
            activeUploads: activeSyncUploads,
            activeDownloads: totalDownloads,
            activeStreams: activeStreamsCount,
            maxConcurrentUploads: maxConcurrentSyncUploads,
            ewmaUploadMs,
            highWatermark: bandwidthHighWatermark,
            criticalWatermark: bandwidthCriticalWatermark
        });
        return {
            ok: true,
            busy: policy.busy,
            level: policy.level,
            activeUploads: activeSyncUploads,
            activeDownloads: totalDownloads,
            activeReleaseDownloads,
            activeStreams: activeStreamsCount,
            maxConcurrentUploads: maxConcurrentSyncUploads,
            ewmaUploadMs: Math.round(ewmaUploadMs),
            ewmaUploadBps: Math.round(ewmaUploadBps),
            recommendedUploadBps: policy.recommendedUploadBps,
            recommendedDownloadBps: policy.recommendedDownloadBps,
            recommendedDelayMs: policy.recommendedDelayMs,
            bandwidth: {
                upMbps: policy.upMbps,
                downMbps: policy.downMbps,
                upCapBps: policy.upCapBps,
                downCapBps: policy.downCapBps,
                txBps: policy.txBps,
                rxBps: policy.rxBps,
                txWatermarkPct: policy.txWatermarkPct,
                rxWatermarkPct: policy.rxWatermarkPct,
                watermarkPct: policy.watermarkPct,
                highWatermarkPct: policy.highWatermarkPct,
                criticalWatermarkPct: policy.criticalWatermarkPct,
                source: nic.active ? 'nic+gateway' : 'gateway'
            },
            timestamp: new Date(now).toISOString()
        };
    }

    function getActiveLocalLease(profileId) {
        const key = String(profileId || '').trim();
        if (!key) return null;
        const lease = localLeases.get(key);
        if (!lease) return null;
        if (lease.expiresAt <= Date.now()) {
            localLeases.delete(key);
            return null;
        }
        return lease;
    }

    function acquireLocalLease(profileId, leaseUser, { machineName = '', leaseToken = '', baseArchiveSha256 = '' } = {}) {
        const key = String(profileId || '').trim();
        const now = Date.now();
        const nowIso = new Date(now).toISOString();
        const existing = getActiveLocalLease(key);
        const cleanToken = String(leaseToken || '').trim();
        const reuseExisting = Boolean(existing && existing.userId === leaseUser.id && cleanToken && existing.leaseToken === cleanToken);
        const record = {
            profileId: key,
            leaseToken: reuseExisting ? existing.leaseToken : (cleanToken || crypto.randomBytes(16).toString('hex')),
            userId: leaseUser.id,
            username: leaseUser.username,
            machineName: String(machineName || '').trim().slice(0, 128) || (reuseExisting ? existing.machineName : ''),
            baseArchiveSha256: String(baseArchiveSha256 || '').trim().toLowerCase() || (reuseExisting ? existing.baseArchiveSha256 : ''),
            acquiredAt: reuseExisting ? existing.acquiredAt : nowIso,
            lastHeartbeatAt: nowIso,
            expiresAt: now + LOCAL_LEASE_TTL_MS
        };
        localLeases.set(key, record);
        return record;
    }

    function releaseLocalLease(profileId, { leaseToken = '' } = {}) {
        const key = String(profileId || '').trim();
        if (!key) return false;
        const cleanToken = String(leaseToken || '').trim();
        if (cleanToken) {
            const cur = localLeases.get(key);
            if (!cur || cur.leaseToken !== cleanToken) return false;
        }
        return localLeases.delete(key);
    }

    function clearLocalLeasesForUser(userId) {
        for (const [pid, lease] of localLeases.entries()) {
            if (lease.userId === userId) localLeases.delete(pid);
        }
    }

    function publicLeaseView(lease, { includeToken = false } = {}) {
        if (!lease) return null;
        return {
            profileId: lease.profileId,
            userId: lease.userId,
            username: lease.username,
            machineName: lease.machineName || null,
            acquiredAt: lease.acquiredAt,
            lastHeartbeatAt: lease.lastHeartbeatAt,
            ...(includeToken ? { leaseToken: lease.leaseToken, baseArchiveSha256: lease.baseArchiveSha256 || null } : {})
        };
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

    async function callStudioRpc(method, params = {}, options = {}) {
        const rawTimeout = options?.timeoutMs;
        const hasCustomTimeout = Number.isFinite(Number(rawTimeout)) && Number(rawTimeout) > 0;
        const timeoutMs = hasCustomTimeout
            ? Number(rawTimeout)
            : (method === 'launch' || method === 'vault_session_launch'
                ? 60_000
                : (method === 'vault_session_stop' ? 30_000 : 15_000));
        if (typeof backendRpc === 'function') {
            return hasCustomTimeout
                ? backendRpc(method, params, { timeoutMs })
                : backendRpc(method, params);
        }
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
    const usedDisplays = new Set();
    let vaultRunnerInstance = null;

    function getTotalActiveStreamCount() {
        const lineACount = typeof streams.listSessions === 'function'
            ? (streams.listSessions() || []).length
            : 0;
        const vaultCount = vaultRunnerInstance && typeof vaultRunnerInstance.listSessions === 'function'
            ? (vaultRunnerInstance.listSessions() || []).length
            : 0;
        return lineACount + vaultCount;
    }

    const streams = streamManager || createCloudStreamManager({
        backendBaseUrl: backendUrl,
        backendRpc: backendRpc || callStudioRpc,
        internalToken: effectiveInternalToken,
        usedDisplays,
        onAudit: (ev) => cloudDb.appendAudit(ev),
        onSessionCountChange: () => {
            try { updater?.notifyStreamCountChanged?.(getTotalActiveStreamCount()); } catch {}
        }
    });

    vaultRunnerInstance = vaultStreamRunner || createVaultStreamRunner({
        vaultStore: resolvedVaultStore,
        getVaultStore: () => resolvedVaultStore,
        backendBaseUrl: backendUrl,
        backendRpc: backendRpc || callStudioRpc,
        internalToken: effectiveInternalToken,
        usedDisplays,
        disableDirectEgress,
        onAudit: (ev) => cloudDb.appendAudit(ev),
        onSessionCountChange: () => {
            try { updater?.notifyStreamCountChanged?.(getTotalActiveStreamCount()); } catch {}
        }
    });

    function getVaultStreamRunner() {
        return vaultRunnerInstance;
    }

    updater = injectedUpdater || createCloudUpdater({
        appRoot,
        dataDir: effectiveDataDir,
        getActiveStreamCount: () => getTotalActiveStreamCount(),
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
        if (!target || target.disabled || target.banned) {
            for (const [pid, lease] of localLeases.entries()) {
                if (lease.userId === userId) localLeases.delete(pid);
            }
            streams.disconnectUserSockets(userId, null, reason);
            return streams.terminateUserSessions(userId, { reason, actor });
        }
        const hasLocalLease = [...localLeases.values()].some((l) => l.userId === userId);
        if (!userHasActiveStreamOrViewer(userId) && !hasLocalLease) {
            return [];
        }
        const allowedIds = await getAllowedProfileIdsForUser(target);
        for (const [pid, lease] of localLeases.entries()) {
            if (lease.userId === userId && !allowedIds.has(pid)) {
                localLeases.delete(pid);
            }
        }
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

    // Periodic cleanup of expired SQLite sessions, old audit logs, local leases, and login rate-limit map
    const maintenanceTimer = setInterval(() => {
        try { pruneLoginAttempts(); } catch {}
        try {
            const now = Date.now();
            for (const [pid, lease] of localLeases.entries()) {
                if (lease.expiresAt <= now) localLeases.delete(pid);
            }
        } catch {}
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
                const isBinaryUploadPath = pathname === '/api/admin/update/upload'
                    || pathname === '/api/admin/releases/publish'
                    || pathname === '/api/telemetry/dict';
                const isSyncBinaryPath = pathname === '/api/admin/sync/push-profile'
                    || pathname === '/api/sync/push-profile';
                if (hasBody) {
                    const ctOk = isBinaryUploadPath
                        ? hasBinaryUploadContentType(req)
                        : isSyncBinaryPath
                            ? (hasSyncBinaryContentType(req) || hasJsonContentType(req))
                            : hasJsonContentType(req);
                    if (!ctOk) {
                        sendJson(res, 415, {
                            error: isBinaryUploadPath
                                ? '上传接口必须使用 application/gzip、application/octet-stream 或 application/json'
                                : isSyncBinaryPath
                                    ? `同步推送接口必须使用 ${SYNC_FRAME_CONTENT_TYPE}、application/octet-stream 或 application/json`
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
                activeStreams: getTotalActiveStreamCount()
            });
            return;
        }

        // ---- Internal Client Telemetry Dictionary Sync & Bidirectional Zstd Ingest (post-knock + TLS pin) ----
        if (pathname === '/api/telemetry/dict' && req.method === 'POST') {
            const wireBuf = await readRawBody(req, 256 * 1024);
            const rawEnc = String(req.headers['content-encoding'] || 'identity').trim().toLowerCase() || 'identity';
            let dictBuf = wireBuf;
            if (rawEnc === 'zstd') {
                try {
                    dictBuf = zlib.zstdDecompressSync(wireBuf, { maxOutputLength: AUTO_DICT_MAX_BYTES });
                } catch (err) {
                    const status = err?.code === 'ERR_BUFFER_TOO_LARGE' ? 413 : 400;
                    sendJson(res, status, { ok: false, error: '无效的 Zstd 字典压缩体' });
                    return;
                }
            } else if (rawEnc !== 'identity') {
                sendJson(res, 415, { ok: false, error: `不支持的字典编码: ${rawEnc}` });
                return;
            }
            if (!dictBuf || dictBuf.length === 0 || dictBuf.length > AUTO_DICT_MAX_BYTES) {
                sendJson(res, 400, { ok: false, error: `字典大小必须在 1..${AUTO_DICT_MAX_BYTES} 字节之间` });
                return;
            }
            const expectedSha = String(req.headers['x-zstd-dict-sha256'] || '').trim().toLowerCase();
            if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
                sendJson(res, 400, { ok: false, error: '缺少有效的 X-Zstd-Dict-Sha256 请求头' });
                return;
            }
            const gen = Number(req.headers['x-zstd-dict-gen'] || 1) || 1;
            const trainer = String(req.headers['x-zstd-dict-trainer'] || 'client').trim().slice(0, 64) || 'client';
            const registered = telemetryDuplex.registerRxDict(dictBuf, {
                sha256: expectedSha,
                gen,
                trainer
            });
            sendTelemetryJson(req, res, 200, {
                ok: true,
                ...registered
            });
            return;
        }

        const telemetryDictGetMatch = pathname.match(/^\/api\/telemetry\/dict\/(latest|[0-9a-fA-F]{64})$/);
        if (telemetryDictGetMatch && req.method === 'GET') {
            const key = telemetryDictGetMatch[1].toLowerCase();
            const entry = key === 'latest'
                ? telemetryDuplex.getTxDict()
                : telemetryDuplex.getDict(key);
            if (!entry || !entry.dict) {
                sendJson(res, 404, { ok: false, error: 'dict_not_found' });
                return;
            }
            const acceptTokens = String(req.headers['accept-encoding'] || '')
                .toLowerCase()
                .split(',')
                .map((t) => t.split(';')[0].trim())
                .filter(Boolean);
            let outBuf = entry.dict;
            const headers = {
                'Content-Type': 'application/octet-stream',
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
                'X-Zstd-Dict-Sha256': entry.sha256,
                'X-Zstd-Dict-Gen': String(entry.gen),
                'X-Zstd-Dict-Size': String(entry.size),
                'X-Zstd-Dict-Trainer': String(entry.trainer || 'xfrpc-auto-dict')
            };
            if (acceptTokens.includes('zstd')) {
                try {
                    const comp = zlib.zstdCompressSync(entry.dict);
                    if (comp.length < entry.dict.length) {
                        outBuf = comp;
                        headers['Content-Encoding'] = 'zstd';
                    }
                } catch {
                    outBuf = entry.dict;
                }
            }
            headers['Content-Length'] = String(outBuf.length);
            res.writeHead(200, headers);
            res.end(outBuf);
            return;
        }

        if (pathname === '/api/telemetry/logs' && req.method === 'POST') {
            const parsed = await readTelemetryRequestBody(req, 2 * 1024 * 1024);
            const body = parsed.json;
            let list = [];
            if (Array.isArray(body?.logs)) {
                list = body.logs;
            } else if (body?.log && typeof body.log === 'object' && !Array.isArray(body.log)) {
                list = [body.log];
            }
            const validLogs = list.filter((item) => item && typeof item === 'object' && !Array.isArray(item) && typeof item.content === 'string' && item.content.length > 0);
            const bannedTelUser = findBannedTelemetryUser(body?.username, validLogs);
            if (bannedTelUser) {
                const bl = blacklistIpForBannedUser(
                    ip,
                    bannedTelUser,
                    'banned_account_telemetry',
                    `被封禁账号 (${bannedTelUser.username}) 客户端再次上报日志请求`
                );
                sendTelemetryJson(req, res, 403, {
                    ok: false,
                    error: bl ? '该账号已被封禁，当前 IP 已被拉黑' : '该账号已被管理员封禁',
                    code: 'ACCOUNT_BANNED',
                    ipBlacklisted: Boolean(bl)
                });
                return;
            }
            if (validLogs.length === 0) {
                sendTelemetryJson(req, res, 400, { ok: false, error: '请提供有效的 log 对象或非空 logs 数组' });
                return;
            }
            // Feed incoming decompressed log corpus into server TX trainer so server builds a shared downlink dictionary
            telemetryDuplex.feedSample(parsed.rawBuf);
            for (const item of validLogs) {
                if (item.content.length >= 12) {
                    telemetryDuplex.feedSample(item.content);
                }
            }
            const result = cloudDb.insertTelemetryLogs(validLogs.slice(0, 50), {
                ip,
                machineId: body.machineId ?? body.machine_id ?? null,
                hostname: body.hostname ?? null,
                username: body.username ?? null,
                edition: body.edition ?? null,
                appVersion: body.appVersion ?? body.app_version ?? null,
                codec: parsed.codec,
                dictSha256: parsed.dictSha256,
                rawBytes: parsed.rawBytes,
                compressedBytes: parsed.compressedBytes
            });
            const serverTxDict = telemetryDuplex.getTxDict();
            sendTelemetryJson(req, res, 200, {
                ok: true,
                inserted: result.inserted,
                codec: parsed.codec,
                rawBytes: parsed.rawBytes,
                compressedBytes: parsed.compressedBytes,
                serverDict: serverTxDict ? {
                    sha256: serverTxDict.sha256,
                    gen: serverTxDict.gen,
                    size: serverTxDict.size,
                    trainer: serverTxDict.trainer
                } : null
            });
            return;
        }

        if (pathname === '/api/telemetry/events' && req.method === 'POST') {
            const parsed = await readTelemetryRequestBody(req, 512 * 1024);
            const body = parsed.json;
            let list = [];
            if (Array.isArray(body?.events)) {
                list = body.events;
            } else if (body?.event && typeof body.event === 'object' && !Array.isArray(body.event)) {
                list = [body.event];
            }
            const validEvents = list.filter((ev) => ev && typeof ev === 'object' && !Array.isArray(ev));
            const bannedEvUser = findBannedTelemetryUser(body?.username, validEvents);
            if (bannedEvUser) {
                const bl = blacklistIpForBannedUser(
                    ip,
                    bannedEvUser,
                    'banned_account_telemetry',
                    `被封禁账号 (${bannedEvUser.username}) 客户端再次上报事件请求`
                );
                sendTelemetryJson(req, res, 403, {
                    ok: false,
                    error: bl ? '该账号已被封禁，当前 IP 已被拉黑' : '该账号已被管理员封禁',
                    code: 'ACCOUNT_BANNED',
                    ipBlacklisted: Boolean(bl)
                });
                return;
            }
            if (validEvents.length === 0) {
                sendTelemetryJson(req, res, 400, { error: '请提供有效的 event 对象或非空 events 数组' });
                return;
            }
            telemetryDuplex.feedSample(parsed.rawBuf);
            const result = cloudDb.insertTelemetryEvents(validEvents.slice(0, 50), { ip });
            sendTelemetryJson(req, res, 200, { ok: true, inserted: result.inserted });
            return;
        }

        // ---- Auth endpoints (unauthenticated) ----
        if (pathname === '/api/auth/login' && req.method === 'POST') {
            const body = await readJsonBody(req);
            const username = String(body.username || '').trim();
            const password = String(body.password || '');
            const rateKeyIpUser = `${ip}:${username.toLowerCase()}`;
            const rateKeyUser = `user:${username.toLowerCase()}`;
            const preLookup = username ? cloudDb.getUserWithHashByUsername(username) : null;
            if (!preLookup?.banned) {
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
            }
            const authRes = await cloudDb.authenticate(username, password, {
                ip,
                userAgent: req.headers['user-agent']
            });
            if (!authRes.ok) {
                if (authRes.ipBlacklisted && authRes.blacklistedEntry) {
                    notifyFirewallIpBlock('ban', authRes.blacklistedEntry.ip, authRes.blacklistedEntry);
                }
                recordLoginFailure(rateKeyIpUser, 8);
                if (username) recordLoginFailure(rateKeyUser, 16);
                sendJson(res, authRes.status || 401, {
                    error: authRes.error,
                    ...(authRes.banned ? { code: 'ACCOUNT_BANNED', ipBlacklisted: Boolean(authRes.ipBlacklisted) } : {})
                });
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
                'Max-Age=604800'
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
                vaultRunnerInstance?.disconnectUserSockets?.(verified.user.id, null, '已退出登录');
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

        // ---- Account Vault API (/api/v1/*, supports Bearer cfx_m_... machine tokens OR admin/owner session) ----
        if (pathname.startsWith('/api/v1/')) {
            let vaultHandler;
            try {
                vaultHandler = await getAccountVaultHandler();
            } catch {
                req.resume?.();
                sendJson(res, 503, { error: 'Account Vault 初始化失败', code: 'vault_not_configured' });
                return;
            }
            const handled = await vaultHandler(req, res, pathname, ip);
            if (handled) return;
            sendJson(res, 404, { error: 'Not Found', code: 'vault_not_found' });
            return;
        }

        // ---- Authenticated endpoints ----
        const token = extractSessionToken(req);
        const session = cloudDb.verifySessionToken(token);
        const isReleaseReadRequest = (pathname === '/api/releases/latest' && req.method === 'GET')
            || (/^\/api\/releases\/download\/[^/]+$/.test(pathname) && (req.method === 'GET' || req.method === 'HEAD'));
        const legacyUpdaterBootstrap = !session && isReleaseReadRequest && isLegacyUpdaterBootstrapEnabled();
        if (!session && !legacyUpdaterBootstrap) {
            sendJson(res, 401, { error: '未登录或会话已失效，请重新登录' });
            return;
        }
        if (session && session.renewed && token) {
            const refreshedCookie = [
                `cfx_cloud_token=${encodeURIComponent(token)}`,
                'Path=/',
                'HttpOnly',
                'SameSite=Strict',
                ...(useTls ? ['Secure'] : []),
                'Max-Age=604800'
            ].join('; ');
            res.setHeader('Set-Cookie', refreshedCookie);
        }
        const user = session ? session.user : null;
        const isAdminUser = session ? cloudDb.isAdmin(user) : false;
        const canManageProxies = session ? (isAdminUser || cloudDb.hasAnyPerm(user, ['edit_proxy'])) : false;
        const canReadProxies = session ? (isAdminUser || cloudDb.hasAnyPerm(user, ['edit_proxy', 'create_profile'])) : false;

        // ---- Desktop Client Release Check & Download (strictly authenticated + role-scoped) ----
        if (pathname === '/api/releases/latest' && req.method === 'GET') {
            const rawEdition = String(reqUrl.searchParams.get('edition') || '').trim().toLowerCase();
            const isAdminReq = rawEdition === 'admin' || rawEdition === 'studio';
            const fullManifest = updater.getLatestClientRelease();
            if (legacyUpdaterBootstrap) {
                const legacyRelease = rawEdition ? updater.getLatestClientRelease({ edition: rawEdition }) : fullManifest;
                if (!isLegacyUpdaterVersionAllowed(legacyRelease?.version)) {
                    sendJson(res, 401, { error: '更新包需要登录后再获取，请先登录云端账号。', code: 'update_auth_required' });
                    return;
                }
                const legacyEditions = rawEdition
                    ? { [rawEdition]: legacyRelease }
                    : (fullManifest?.editions || {});
                sendJson(res, 200, { ok: true, release: legacyRelease, editions: legacyEditions });
                return;
            }
            const memberCanFetchStudio = isAdminReq && !isAdminUser && isMemberStudioReleaseEnabled();
            if (isAdminReq && !isAdminUser && !memberCanFetchStudio) {
                sendJson(res, 403, { error: '仅管理员可检查管理端更新包', code: 'admin_role_required' });
                return;
            }
            if (!isAdminUser && !memberCanFetchStudio) {
                const clientRelease = updater.getLatestClientRelease({ edition: 'client' });
                const safeEditions = {};
                if (fullManifest?.editions?.client) {
                    safeEditions.client = fullManifest.editions.client;
                }
                sendJson(res, 200, {
                    ok: true,
                    release: clientRelease,
                    editions: safeEditions
                });
                return;
            }
            const editionRelease = rawEdition ? updater.getLatestClientRelease({ edition: rawEdition }) : fullManifest;
            sendJson(res, 200, {
                ok: true,
                release: editionRelease,
                editions: fullManifest?.editions || {}
            });
            return;
        }

        const authReleaseDlMatch = pathname.match(/^\/api\/releases\/download\/([^/]+)$/);
        if (authReleaseDlMatch && (req.method === 'GET' || req.method === 'HEAD')) {
            let filename = '';
            try {
                filename = decodeURIComponent(authReleaseDlMatch[1]);
            } catch {
                sendJson(res, 400, { error: '无效的发布文件名编码' });
                return;
            }
            const asset = updater.resolveReleaseAsset(filename);
            if (!asset) {
                sendJson(res, 404, { error: '未找到指定的发布文件' });
                return;
            }
            if (legacyUpdaterBootstrap) {
                if (!isLegacyUpdaterVersionAllowed(asset.version)) {
                    sendJson(res, 401, { error: '更新包需要登录后再获取，请先登录云端账号。', code: 'update_auth_required' });
                    return;
                }
            } else if (asset.edition === 'admin' && !isAdminUser && !isMemberStudioReleaseEnabled()) {
                sendJson(res, 403, { error: '仅管理员可下载管理端更新包', code: 'admin_role_required' });
                return;
            }
            const etag = asset.etag || `"${asset.size}-${Math.trunc(asset.mtime?.getTime?.() || 0)}"`;
            const baseHeaders = {
                'Content-Type': 'application/octet-stream',
                'Accept-Ranges': 'bytes',
                'ETag': etag,
                'Content-Disposition': `attachment; filename="${asset.filename.replace(/["\\]/g, '_')}"`,
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
                'Referrer-Policy': 'no-referrer'
            };

            const rawRange = typeof req.headers.range === 'string' ? req.headers.range.trim() : '';
            const rawIfRange = typeof req.headers['if-range'] === 'string' ? req.headers['if-range'].trim() : '';
            const ifRangeMatches = !rawIfRange || rawIfRange === etag;

            if (rawRange && ifRangeMatches) {
                let start = -1;
                let end = -1;
                let valid = false;
                const m = rawRange.match(/^bytes=(\d*)-(\d*)$/i);
                if (m && asset.size > 0) {
                    const startStr = m[1];
                    const endStr = m[2];
                    if (startStr === '' && endStr !== '') {
                        const suffix = Number.parseInt(endStr, 10);
                        if (Number.isSafeInteger(suffix) && suffix > 0) {
                            start = Math.max(0, asset.size - suffix);
                            end = asset.size - 1;
                            valid = true;
                        }
                    } else if (startStr !== '' && endStr === '') {
                        const parsedStart = Number.parseInt(startStr, 10);
                        if (Number.isSafeInteger(parsedStart) && parsedStart >= 0 && parsedStart < asset.size) {
                            start = parsedStart;
                            end = asset.size - 1;
                            valid = true;
                        }
                    } else if (startStr !== '' && endStr !== '') {
                        const parsedStart = Number.parseInt(startStr, 10);
                        const parsedEnd = Number.parseInt(endStr, 10);
                        if (
                            Number.isSafeInteger(parsedStart)
                            && Number.isSafeInteger(parsedEnd)
                            && parsedStart >= 0
                            && parsedStart < asset.size
                            && parsedEnd >= parsedStart
                        ) {
                            start = parsedStart;
                            end = Math.min(parsedEnd, asset.size - 1);
                            valid = true;
                        }
                    }
                }

                if (!valid) {
                    res.writeHead(416, {
                        'Accept-Ranges': 'bytes',
                        'ETag': etag,
                        'Content-Range': `bytes */${asset.size}`,
                        'Cache-Control': 'no-store',
                        'X-Content-Type-Options': 'nosniff',
                        'Referrer-Policy': 'no-referrer'
                    });
                    res.end();
                    return;
                }

                const chunkLen = end - start + 1;
                res.writeHead(206, {
                    ...baseHeaders,
                    'Content-Range': `bytes ${start}-${end}/${asset.size}`,
                    'Content-Length': String(chunkLen)
                });
                if (req.method === 'HEAD') {
                    res.end();
                    return;
                }
                const stream = fs.createReadStream(asset.filePath, { start, end });
                activeReleaseDownloads += 1;
                let released = false;
                const finishDl = () => {
                    if (released) return;
                    released = true;
                    activeReleaseDownloads = Math.max(0, activeReleaseDownloads - 1);
                };
                const throttle = createAdaptiveRateThrottleTransform({
                    getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                    onBytes: recordGatewayTxBytes
                });
                pipeline(stream, throttle, res, (err) => {
                    finishDl();
                    if (err && !res.destroyed) {
                        try { res.destroy(); } catch {}
                    }
                });
                return;
            }

            res.writeHead(200, {
                ...baseHeaders,
                'Content-Length': String(asset.size)
            });
            if (req.method === 'HEAD') {
                res.end();
                return;
            }
            const stream = fs.createReadStream(asset.filePath);
            activeReleaseDownloads += 1;
            let released = false;
            const finishDl = () => {
                if (released) return;
                released = true;
                activeReleaseDownloads = Math.max(0, activeReleaseDownloads - 1);
            };
            const throttle = createAdaptiveRateThrottleTransform({
                getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                onBytes: recordGatewayTxBytes
            });
            pipeline(stream, throttle, res, (err) => {
                finishDl();
                if (err && !res.destroyed) {
                    try { res.destroy(); } catch {}
                }
            });
            return;
        }

        if (pathname === '/api/auth/me' && req.method === 'GET') {
            const { projectMap, profileMap } = cloudDb.getUserGrants(user.id);
            sendJson(res, 200, {
                ok: true,
                user,
                expiresAt: session.expiresAt,
                renewed: Boolean(session.renewed),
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
            vaultRunnerInstance?.disconnectUserSockets?.(user.id, null, '密码已修改，旧会话已断开', { excludeSessionId: relogin.sessionId });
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
                'Max-Age=604800'
            ].join('; ');
            sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookieFlags });
            return;
        }

        // ---- Subaccount Account Vault Workspaces ----
        if (pathname === '/api/workspaces/accounts' && req.method === 'GET') {
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const vaultRunner = getVaultStreamRunner();
                const activeStreamsByAccountId = typeof vaultRunner?.getActiveStreamsMap === 'function'
                    ? vaultRunner.getActiveStreamsMap()
                    : null;
                const result = await vaultStore.listWorkspaceAccountsForUser({
                    userId: user.id,
                    activeStreamsByAccountId
                });
                const items = Array.isArray(result?.items) ? result.items : (Array.isArray(result) ? result : []);
                sendJson(res, 200, { ok: true, items });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountLaunchMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/launch$/);
        if (wsAccountLaunchMatch && req.method === 'POST') {
            const accountId = decodeRouteParam(wsAccountLaunchMatch[1], '账号 ID');
            await readJsonBody(req).catch(() => ({}));
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const vaultRunner = getVaultStreamRunner();
                const sess = await vaultRunner.startAccountSession({
                    accountId,
                    user,
                    isAdmin: isAdminUser,
                    ip
                });
                const resolvedAccountId = sess.accountId || accountId;
                // Post-launch TOCTOU re-check: verify session & account grant were not revoked while launching
                const postSession = cloudDb.verifySessionToken(token);
                let postAllowed = Boolean(postSession);
                if (postAllowed && !cloudDb.isAdmin(postSession.user)) {
                    const grantCheck = await vaultStore.checkUserAccountGrant({
                        userId: postSession.user.id,
                        accountId: resolvedAccountId,
                        requiredPerm: 'launch_cloud'
                    });
                    postAllowed = Boolean(grantCheck?.allowed);
                }
                if (!postAllowed) {
                    await vaultRunner.stopAccountSession(resolvedAccountId, {
                        reason: 'revoked_during_launch',
                        actor: user
                    });
                    sendJson(res, 403, { error: '启动期间会话失效或账号权限已被收回', code: 'vault_grant_forbidden' });
                    return;
                }
                sendJson(res, 200, {
                    ok: true,
                    stream: {
                        sessionId: sess.sessionId,
                        accountId: resolvedAccountId,
                        deviceId: sess.deviceId,
                        email: sess.email,
                        display: sess.display,
                        width: sess.width,
                        height: sess.height,
                        expiresAt: sess.expiresAt || null,
                        wsPath: `/ws/vault-vnc/${encodeURIComponent(sess.sessionId)}`,
                        viewerUrl: `/viewer.html?vaultSession=${encodeURIComponent(sess.sessionId)}&accountId=${encodeURIComponent(resolvedAccountId)}&name=${encodeURIComponent(sess.email || resolvedAccountId)}`
                    }
                });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const wsAccountStopMatch = pathname.match(/^\/api\/workspaces\/accounts\/([^/]+)\/stop$/);
        if (wsAccountStopMatch && req.method === 'POST') {
            const accountId = decodeRouteParam(wsAccountStopMatch[1], '账号 ID');
            await readJsonBody(req).catch(() => ({}));
            try {
                const vaultRunner = getVaultStreamRunner();
                const active = vaultRunner?.getSession?.(accountId) || vaultRunner?.getSessionById?.(accountId) || null;
                if (!active) {
                    sendJson(res, 200, { ok: true, alreadyStopped: true });
                    return;
                }
                if (active.userId !== user.id && !isAdminUser) {
                    sendJson(res, 403, { error: '仅管理员或当前会话启动者可关闭此浏览器会话' });
                    return;
                }
                await vaultRunner.stopAccountSession(active.accountId, { reason: 'user_stopped', actor: user });
                sendJson(res, 200, { ok: true });
            } catch (err) {
                sendVaultApiError(res, err);
            }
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
            cloudDb.removeAllGrantsForProject?.(id, { actor: user, ip });
            invalidateProfileCache();
            // Re-enforce revocation for any non-admin user with active streams/viewers/local leases on profiles formerly in this project
            if (affectedProfileIds.size > 0) {
                const affectedUserIds = new Set();
                for (const pid of affectedProfileIds) {
                    const lease = getActiveLocalLease(pid);
                    if (lease?.userId) affectedUserIds.add(lease.userId);
                }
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
            if (!canReadProxies) {
                sendJson(res, 403, { error: '无权查看代理池列表' });
                return;
            }
            const allProxies = await callStudioRpc('proxies', {});
            const list = Array.isArray(allProxies) ? allProxies : [];
            sendJson(res, 200, {
                ok: true,
                proxies: list
            });
            return;
        }

        if (pathname === '/api/proxies' && req.method === 'POST') {
            if (!canManageProxies) {
                sendJson(res, 403, { error: '无权新增/修改代理池（需要「更换代理」权限）' });
                return;
            }
            const body = await readJsonBody(req);
            const saved = await callStudioRpc('save_proxy', { proxy: body });
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'proxy.save', target: saved?.id, detail: { name: body.name, host: body.host, port: body.port } });
            sendJson(res, 200, { ok: true, proxy: saved });
            return;
        }

        if (pathname === '/api/proxies/batch' && req.method === 'POST') {
            if (!canManageProxies) {
                sendJson(res, 403, { error: '无权批量导入代理池（需要「更换代理」权限）' });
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
            if (!canManageProxies) {
                sendJson(res, 403, { error: '无权删除代理（需要「更换代理」权限）' });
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
            if (!canManageProxies) {
                sendJson(res, 403, { error: '无权检测代理（需要「更换代理」权限）' });
                return;
            }
            const id = decodeRouteParam(proxyCheckMatch[1], '代理 ID');
            const result = await callStudioRpc('check_proxy', { proxyId: id });
            invalidateProfileCache();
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
                const unredactedProxy = isAdminUser || canReadProxies || perms.includes('edit_proxy');
                visible.push(redactProfileForUser(p, perms, streams.getSession(p.id), {
                    redactProxy: !unredactedProxy,
                    localLease: getActiveLocalLease(p.id)
                }));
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
            const unredactedProxy = isAdminUser || canReadProxies || returnedPerms.includes('edit_proxy');
            const redactedSaved = saved
                ? redactProfileForUser(saved, returnedPerms, streams.getSession(saved.id), {
                    redactProxy: !unredactedProxy,
                    localLease: getActiveLocalLease(saved.id)
                })
                : saved;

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
            releaseLocalLease(id);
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
            if (inFlightSyncPulls.has(profileId)) {
                sendJson(res, 409, {
                    error: '该环境正在被本地客户端拉取中，请稍候再试。',
                    code: 'local_pull_in_flight'
                });
                return;
            }
            const activeLocal = getActiveLocalLease(profileId);
            if (activeLocal) {
                const canForce = Boolean(body.forceTakeover === true && (isAdminUser || activeLocal.userId === user.id));
                if (canForce) {
                    releaseLocalLease(profileId);
                } else {
                    sendJson(res, 409, {
                        error: `该环境正在被 ${activeLocal.username}${activeLocal.machineName ? ` (${activeLocal.machineName})` : ''} 本地运行中，请先关闭并同步后再在云端打开。`,
                        code: 'local_lease_conflict',
                        localSession: publicLeaseView(activeLocal)
                    });
                    return;
                }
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

        const profileProxyOpMatch = pathname.match(/^\/api\/profiles\/([^/]+)\/(check-proxy|diagnose-proxy|proxy-qr)$/);
        if (profileProxyOpMatch) {
            const op = profileProxyOpMatch[2];
            if (req.method !== (op === 'proxy-qr' ? 'GET' : 'POST')) {
                sendJson(res, 405, { error: 'Method Not Allowed' });
                return;
            }
            const profileId = decodeRouteParam(profileProxyOpMatch[1], '环境 ID');
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (Array.isArray(allProfiles) ? allProfiles : []).find((p) => p && p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            const perms = cloudDb.resolveProfilePerms(user, target);
            const allowed = op === 'proxy-qr'
                ? (isAdminUser || canReadProxies || perms.some((k) => k === 'launch' || k === 'edit_proxy' || k === 'reveal_secrets'))
                : (isAdminUser || perms.length > 0);
            if (!allowed) {
                sendJson(res, 403, { error: '无权操作此环境的代理' });
                return;
            }
            const proxyId = target.proxy_id || target.proxy?.id || '';
            if (!proxyId) {
                sendJson(res, 400, { error: '该环境未绑定代理' });
                return;
            }
            if (op === 'proxy-qr') {
                const allProxies = await callStudioRpc('proxies', {}).catch(() => []);
                const found = (Array.isArray(allProxies) ? allProxies : []).find((px) => px && px.id === proxyId)
                    || (target.proxy?.host && target.proxy?.port ? target.proxy : null);
                if (!found) {
                    sendJson(res, 404, { error: '未在代理池中找到该代理' });
                    return;
                }
                cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'profile.proxy_qr', target: profileId, detail: { proxyId } });
                sendJson(res, 200, {
                    ok: true,
                    proxy: {
                        id: found.id || proxyId,
                        name: found.name || target.proxy?.name || '',
                        kind: found.kind || target.proxy?.kind || 'socks5',
                        host: found.host || '',
                        port: Number(found.port) || 0,
                        username: found.username || '',
                        password: found.password || '',
                        sealed: Boolean(found.sealed),
                        country: found.last_country ?? found.country ?? target.proxy?.country ?? null,
                        last_ip: found.last_ip ?? target.proxy?.last_ip ?? null,
                        last_timezone: found.last_timezone ?? target.proxy?.last_timezone ?? null
                    }
                });
                return;
            }
            const rpcRes = await callStudioRpc(op === 'diagnose-proxy' ? 'diagnose_proxy' : 'check_proxy', { proxyId });
            invalidateProfileCache();
            sendJson(res, 200, op === 'diagnose-proxy'
                ? { ok: true, profileId, proxyId, report: rpcRes }
                : { ok: true, profileId, proxyId, result: rpcRes });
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
            const targetId = decodeRouteParam(adminUserMatch[1], '用户 ID');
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
                banned: body.banned,
                banReason: body.ban_reason ?? body.banReason,
                password: body.password
            }, { actor: user, ip });
            let blacklistedLastIp = null;
            if (body.banned === true && (body.blacklist_last_ip === true || body.blacklistLastIp === true) && targetUser.last_login_ip) {
                const targetLastIp = normalizeClientIp(targetUser.last_login_ip);
                const actorCurIp = normalizeClientIp(ip);
                if (targetLastIp && !targetLastIp.isLoopback && (!actorCurIp || targetLastIp.ip !== actorCurIp.ip)) {
                    blacklistedLastIp = cloudDb.blacklistIp(targetLastIp.ip, {
                        reason: `封禁账号 (${targetUser.username}) 时同步拉黑最近登录 IP`,
                        source: 'admin_ban_last_ip',
                        triggeredUserId: targetUser.id,
                        triggeredUsername: targetUser.username,
                        actor: user,
                        actorIp: ip
                    });
                    if (blacklistedLastIp) {
                        notifyFirewallIpBlock('ban', blacklistedLastIp.ip, blacklistedLastIp);
                    }
                }
            }
            let terminated = [];
            if (body.banned === true || body.disabled === true || body.password || body.role) {
                terminated = await enforceRevocationForUser(
                    targetId,
                    user,
                    body.banned === true ? '您的账号已被管理员封禁' : '管理员已修改或禁用您的账号'
                );
            }
            let terminatedVault = [];
            const roleDemotedToNonAdmin = Boolean(body.role && updated && !cloudDb.isAdmin(updated));
            if (body.disabled === true || body.banned === true || body.password || roleDemotedToNonAdmin) {
                const vaultRunner = getVaultStreamRunner();
                if (vaultRunner && typeof vaultRunner.revokeUserSessions === 'function') {
                    const vaultReason = body.banned === true
                        ? 'user_banned'
                        : (body.disabled === true ? 'user_disabled' : (body.password ? 'password_reset' : 'role_changed'));
                    terminatedVault = await vaultRunner.revokeUserSessions(targetId, {
                        reason: vaultReason,
                        actor: user
                    }) || [];
                }
            }
            sendJson(res, 200, {
                ok: true,
                user: updated,
                terminatedStreams: terminated,
                terminatedVaultSessions: terminatedVault,
                blacklistedLastIp: blacklistedLastIp ? blacklistedLastIp.ip : null
            });
            return;
        }

        if (adminUserMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可删除用户' });
                return;
            }
            const targetId = decodeRouteParam(adminUserMatch[1], '用户 ID');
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
            let revokedVaultGrants = [];
            try {
                const vaultStore = await getVaultStore();
                if (vaultStore && typeof vaultStore.revokeAllGrantsForUser === 'function') {
                    const revRes = await vaultStore.revokeAllGrantsForUser({
                        userId: targetId,
                        actor: user.username || user.id,
                        ip
                    });
                    if (Array.isArray(revRes?.revoked)) revokedVaultGrants = revRes.revoked;
                }
            } catch {
                // Do not block user deletion if Account Vault is unconfigured or unavailable
            }
            clearLocalLeasesForUser(targetId);
            streams.disconnectUserSockets(targetId, null, '账号已被管理员删除');
            const terminated = await streams.terminateUserSessions(targetId, { reason: 'user_deleted', actor: user });
            let terminatedVault = [];
            const vaultRunner = getVaultStreamRunner();
            if (vaultRunner && typeof vaultRunner.revokeUserSessions === 'function') {
                terminatedVault = await vaultRunner.revokeUserSessions(targetId, {
                    reason: 'user_deleted',
                    actor: user
                }) || [];
            }
            sendJson(res, 200, {
                ok: true,
                deleted,
                terminatedStreams: terminated,
                terminatedVaultSessions: terminatedVault,
                revokedVaultGrants
            });
            return;
        }

        const kickMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/kick$/);
        if (kickMatch && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可强制踢下线' });
                return;
            }
            const targetId = decodeRouteParam(kickMatch[1], '用户 ID');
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
            clearLocalLeasesForUser(targetId);
            streams.disconnectUserSockets(targetId, null, '已被管理员强制下线');
            const terminated = await streams.terminateUserSessions(targetId, { reason: 'admin_kicked', actor: user });
            let terminatedVault = [];
            const vaultRunner = getVaultStreamRunner();
            if (vaultRunner && typeof vaultRunner.revokeUserSessions === 'function') {
                terminatedVault = await vaultRunner.revokeUserSessions(targetId, {
                    reason: 'admin_kicked',
                    actor: user
                }) || [];
            }
            cloudDb.appendAudit({ userId: user.id, username: user.username, ip, action: 'user.kick', target: targetId, detail: { terminated, terminatedVault } });
            sendJson(res, 200, { ok: true, terminatedStreams: terminated, terminatedVaultSessions: terminatedVault });
            return;
        }

        const projGrantMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/project-grants$/);
        if (projGrantMatch && req.method === 'PUT') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可调整分组权限' });
                return;
            }
            const targetId = decodeRouteParam(projGrantMatch[1], '用户 ID');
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
            const targetId = decodeRouteParam(projGrantDelMatch[1], '用户 ID');
            const projectId = decodeRouteParam(projGrantDelMatch[2], '分组 ID');
            cloudDb.removeProjectGrant(targetId, projectId, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已收回分组访问权限');
            sendJson(res, 200, { ok: true, terminatedStreams: terminated });
            return;
        }

        // ---- Admin: IP Blacklist Management ----
        if (pathname === '/api/admin/ip-blacklist' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看 IP 黑名单' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                items: cloudDb.listBlacklistedIps()
            });
            return;
        }

        if (pathname === '/api/admin/ip-blacklist' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可添加 IP 黑名单' });
                return;
            }
            const body = await readJsonBody(req);
            const rawTargetIp = String(body.ip || '').trim();
            const parsedTarget = normalizeClientIp(rawTargetIp);
            if (!parsedTarget) {
                sendJson(res, 400, { error: 'IP 地址格式无效（仅支持标准 IPv4 或 IPv6 地址）' });
                return;
            }
            const parsedActorIp = normalizeClientIp(ip);
            if (parsedActorIp && parsedActorIp.ip === parsedTarget.ip) {
                sendJson(res, 400, { error: '不能拉黑您当前正在使用的管理端 IP' });
                return;
            }
            const entry = cloudDb.blacklistIp(parsedTarget.ip, {
                reason: body.reason || '管理员手动拉黑',
                source: 'manual_admin',
                expiresAt: body.expires_at ?? body.expiresAt ?? null,
                actor: user,
                actorIp: ip
            });
            if (entry) {
                notifyFirewallIpBlock('ban', entry.ip, entry);
            }
            sendJson(res, 201, { ok: true, entry });
            return;
        }

        const ipBlacklistDelMatch = pathname.match(/^\/api\/admin\/ip-blacklist\/([^/]+)$/);
        if (ipBlacklistDelMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可移除 IP 黑名单' });
                return;
            }
            let targetIp = '';
            try {
                targetIp = decodeURIComponent(ipBlacklistDelMatch[1]);
            } catch {
                sendJson(res, 400, { error: '无效的 IP 参数编码' });
                return;
            }
            const result = cloudDb.unblacklistIp(targetIp, { actor: user, actorIp: ip });
            notifyFirewallIpBlock('unban', result.ip);
            sendJson(res, 200, { ok: true, ...result });
            return;
        }

        const profGrantMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/profile-grants$/);
        if (profGrantMatch && req.method === 'PUT') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可调整单环境权限' });
                return;
            }
            const targetId = decodeRouteParam(profGrantMatch[1], '用户 ID');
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
            const targetId = decodeRouteParam(profGrantDelMatch[1], '用户 ID');
            const profileId = decodeRouteParam(profGrantDelMatch[2], '环境 ID');
            cloudDb.removeProfileGrant(targetId, profileId, { actor: user, ip });
            const terminated = await enforceRevocationForUser(targetId, user, '管理员已收回此环境访问权限');
            sendJson(res, 200, { ok: true, terminatedStreams: terminated });
            return;
        }

        // ---- Admin: Account Vault Grant Management ----
        if (pathname === '/api/admin/account-grants' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看账号授权记录' });
                return;
            }
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            try {
                const userId = String(reqUrl.searchParams.get('userId') || '').trim() || null;
                const accountId = String(reqUrl.searchParams.get('accountId') || '').trim() || null;
                const includeRevoked = parseBoolFlag(reqUrl.searchParams.get('includeRevoked'), false);
                const limitParam = reqUrl.searchParams.get('limit');
                const limit = limitParam ? Number(limitParam) : undefined;
                const result = await vaultStore.listAccountGrants({
                    userId,
                    accountId,
                    includeRevoked,
                    ...(Number.isFinite(limit) ? { limit } : {})
                });
                const grants = Array.isArray(result?.grants) ? result.grants : (Array.isArray(result) ? result : []);
                sendJson(res, 200, { ok: true, grants });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        if (pathname === '/api/admin/account-grants' && req.method === 'POST') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可分配账号权限' });
                return;
            }
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            const body = await readJsonBody(req);
            const targetUserId = String(body?.userId || '').trim();
            if (!targetUserId) {
                sendJson(res, 400, { error: '请提供有效的 userId', code: 'vault_invalid_input' });
                return;
            }
            const targetUser = cloudDb.getUserById(targetUserId);
            if (!targetUser) {
                sendJson(res, 404, { error: '目标用户不存在', code: 'user_not_found' });
                return;
            }
            const accountIds = Array.isArray(body?.accountIds)
                ? body.accountIds
                : (body?.accountId ? [body.accountId] : []);
            try {
                const granted = await vaultStore.grantAccounts({
                    userId: targetUserId,
                    usernameSnapshot: targetUser.username || '',
                    accountIds,
                    ...(body.perms !== undefined ? { perms: body.perms } : {}),
                    ...(body.executionMode !== undefined ? { executionMode: body.executionMode } : {}),
                    ...(body.maxSessionMinutes !== undefined ? { maxSessionMinutes: body.maxSessionMinutes } : {}),
                    ...(body.expiresAt !== undefined ? { expiresAt: body.expiresAt } : {}),
                    ...(body.note !== undefined ? { note: body.note } : {}),
                    actor: user.username || user.id,
                    ip
                });
                const grants = Array.isArray(granted?.grants) ? granted.grants : (Array.isArray(granted) ? granted : []);
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'vault.account_grant.assign',
                    target: targetUserId,
                    detail: {
                        targetUserId,
                        targetUsername: targetUser.username,
                        accountIds: grants.map((g) => g.accountId),
                        count: grants.length,
                        maxSessionMinutes: body.maxSessionMinutes ?? null,
                        expiresAt: body.expiresAt ?? null
                    }
                });
                sendJson(res, 200, { ok: true, grants });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        const adminAccountGrantDelMatch = pathname.match(/^\/api\/admin\/account-grants\/([^/]+)$/);
        if (adminAccountGrantDelMatch && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可回收账号权限' });
                return;
            }
            const vaultStore = await requireVaultStore(res);
            if (!vaultStore) return;
            const grantId = decodeRouteParam(adminAccountGrantDelMatch[1], '授权 ID');
            try {
                const result = await vaultStore.revokeAccountGrant({
                    grantId,
                    actor: user.username || user.id,
                    ip
                });
                const revoked = Array.isArray(result?.revoked)
                    ? result.revoked
                    : (result?.revoked ? [result.revoked] : []);
                const vaultRunner = getVaultStreamRunner();
                const terminatedSessions = [];
                for (const rev of revoked) {
                    if (rev?.userId && vaultRunner && typeof vaultRunner.revokeUserSessions === 'function') {
                        try {
                            const stopped = await vaultRunner.revokeUserSessions(rev.userId, {
                                accountId: rev.accountId || null,
                                reason: 'grant_revoked',
                                actor: user
                            });
                            if (Array.isArray(stopped)) terminatedSessions.push(...stopped);
                        } catch {
                            // Keep revoke response resilient even if session cleanup had a transient issue
                        }
                    }
                }
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'vault.account_grant.revoke',
                    target: grantId,
                    detail: {
                        grantId,
                        revokedCount: revoked.length,
                        revoked: revoked.map((r) => ({ id: r.id, userId: r.userId, accountId: r.accountId })),
                        terminatedSessions
                    }
                });
                sendJson(res, 200, { ok: true, revoked, terminatedSessions });
            } catch (err) {
                sendVaultApiError(res, err);
            }
            return;
        }

        if (pathname === '/api/admin/streams' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看活跃云端流' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                streams: streams.listSessions(),
                vaultStreams: typeof vaultRunnerInstance?.listSessions === 'function' ? vaultRunnerInstance.listSessions() : []
            });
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

        // ---- Admin: Internal Client Telemetry ----
        if (pathname === '/api/admin/telemetry/events' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看客户端遥测数据' });
                return;
            }
            const limit = Number(reqUrl.searchParams.get('limit') || 100);
            const level = String(reqUrl.searchParams.get('level') || '').trim();
            const category = String(reqUrl.searchParams.get('category') || '').trim();
            const edition = String(reqUrl.searchParams.get('edition') || '').trim();
            const hostname = String(reqUrl.searchParams.get('hostname') || '').trim();
            const q = String(reqUrl.searchParams.get('q') || '').trim();
            const { events, stats } = cloudDb.listTelemetryEvents({ limit, level, category, edition, hostname, q });
            sendJson(res, 200, { ok: true, events, stats });
            return;
        }

        if (pathname === '/api/admin/telemetry/events' && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可清理客户端遥测数据' });
                return;
            }
            const beforeIso = String(reqUrl.searchParams.get('beforeIso') || '').trim();
            const result = cloudDb.clearTelemetryEvents({ beforeIso });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'telemetry.clear',
                target: beforeIso || 'all',
                detail: { beforeIso: beforeIso || null, deleted: result.deleted }
            });
            sendJson(res, 200, { ok: true, deleted: result.deleted });
            return;
        }

        if (pathname === '/api/admin/telemetry/logs' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看客户端遥测日志' });
                return;
            }
            const limit = Number(reqUrl.searchParams.get('limit') || 100);
            const source = String(reqUrl.searchParams.get('source') || '').trim();
            const edition = String(reqUrl.searchParams.get('edition') || '').trim();
            const hostname = String(reqUrl.searchParams.get('hostname') || '').trim();
            const search = String(reqUrl.searchParams.get('search') || reqUrl.searchParams.get('q') || '').trim();
            const { logs, stats } = cloudDb.listTelemetryLogs({ limit, source, edition, hostname, search });
            sendJson(res, 200, {
                ok: true,
                logs,
                stats,
                compression: telemetryDuplex.getStats()
            });
            return;
        }

        if (pathname === '/api/admin/telemetry/logs' && req.method === 'DELETE') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可清理客户端遥测日志' });
                return;
            }
            const beforeIso = String(reqUrl.searchParams.get('beforeIso') || '').trim();
            const result = cloudDb.clearTelemetryLogs({ beforeIso });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'telemetry_logs.clear',
                target: beforeIso || 'all',
                detail: { beforeIso: beforeIso || null, deleted: result.deleted }
            });
            sendJson(res, 200, { ok: true, deleted: result.deleted });
            return;
        }

        if (pathname === '/api/admin/telemetry/compression' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可查看遥测字典压缩统计' });
                return;
            }
            sendJson(res, 200, {
                ok: true,
                server: telemetryDuplex.getStats(),
                logs: cloudDb.getTelemetryLogStats()
            });
            return;
        }

        // ---- User-Scoped Local Execution & Auto Compressed Profile Sync (Sub-Accounts + Admins) ----
        if (pathname === '/api/sync/pull-profile' && req.method === 'POST') {
            let body;
            try {
                const parsed = await readTelemetryRequestBody(req);
                body = parsed.json;
            } catch (err) {
                if (err?.status === 428 || err?.code === 'dict_missing') {
                    sendTelemetryJson(req, res, 428, {
                        error: 'dict_missing',
                        dictSha256: err.dictSha256 || null
                    });
                    return;
                }
                throw err;
            }
            const profileId = String(body?.profileId || '').trim();
            if (!profileId) {
                sendJson(res, 400, { error: '请提供有效的 profileId' });
                return;
            }
            const allProfiles = await callStudioRpc('profiles', {});
            updateProfileCacheFromList(allProfiles);
            const target = (Array.isArray(allProfiles) ? allProfiles : []).find((p) => p && p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!cloudDb.hasProfilePerm(user, target, 'launch')) {
                sendJson(res, 403, { error: '无权拉取并本地运行此环境（需要「打开/操作浏览器」权限）' });
                return;
            }
            if (disableDirectEgress && !target.proxy_id) {
                sendJson(res, 409, { error: '服务器已禁用直连出口，请先为该环境绑定有效代理后再本地打开。' });
                return;
            }
            if (inFlightSyncPulls.has(profileId)) {
                sendJson(res, 409, {
                    error: '该环境正在被其他请求拉取中，请稍候再试。',
                    code: 'local_pull_in_flight'
                });
                return;
            }
            const activeCloud = streams.getSession(profileId);
            const hasPendingCloudStart = typeof streams.hasPendingStarts === 'function' && streams.hasPendingStarts();
            if (activeCloud) {
                if (body?.forceStopCloud === true && (isAdminUser || activeCloud.userId === user.id)) {
                    await streams.stopStreamSession(profileId, { reason: 'switched_to_local', actor: user });
                } else {
                    sendJson(res, 409, {
                        error: `该环境正在云端浏览器运行中（${activeCloud.username}），请先关闭云端会话后再本地打开。`,
                        code: 'cloud_session_active'
                    });
                    return;
                }
            } else if (hasPendingCloudStart) {
                sendJson(res, 409, {
                    error: '云端正在启动浏览器会话，请稍候数秒后再试。',
                    code: 'cloud_session_starting'
                });
                return;
            }
            const existingLease = getActiveLocalLease(profileId);
            const suppliedLeaseToken = String(body?.leaseToken || '').trim();
            if (existingLease) {
                const sameToken = Boolean(suppliedLeaseToken && existingLease.leaseToken === suppliedLeaseToken && existingLease.userId === user.id);
                const canForceTakeover = Boolean(body?.forceTakeover === true && (isAdminUser || existingLease.userId === user.id));
                if (!sameToken && !canForceTakeover) {
                    sendJson(res, 409, {
                        error: `该环境正在被 ${existingLease.username}${existingLease.machineName ? ` (${existingLease.machineName})` : ''} 本地运行中，请先关闭并同步后再打开。`,
                        code: 'local_lease_conflict',
                        localSession: publicLeaseView(existingLease)
                    });
                    return;
                }
                if (canForceTakeover) {
                    releaseLocalLease(profileId);
                }
            }

            const clientContentDigest = String(body?.clientContentDigest || '').trim().toLowerCase();
            const metadataOnly = body?.metadataOnly === true;
            inFlightSyncPulls.add(profileId);
            if (!metadataOnly) activeSyncDownloads += 1;
            let rawBundle;
            try {
                const rpcResult = await callStudioRpc(
                    'export_profile_sync_bundle',
                    {
                        profileId,
                        ...(metadataOnly ? { metadataOnly: true } : {}),
                        ...(/^[0-9a-f]{64}$/.test(clientContentDigest) ? { clientContentDigest } : {})
                    },
                    { timeoutMs: SYNC_RPC_TIMEOUT_MS }
                );
                rawBundle = (
                    rpcResult &&
                    typeof rpcResult === 'object' &&
                    rpcResult.bundle &&
                    typeof rpcResult.bundle === 'object' &&
                    !rpcResult.format
                )
                    ? rpcResult.bundle
                    : rpcResult;
            } finally {
                inFlightSyncPulls.delete(profileId);
                if (!metadataOnly) activeSyncDownloads = Math.max(0, activeSyncDownloads - 1);
            }
            if (!rawBundle || typeof rawBundle !== 'object') {
                sendJson(res, 502, { error: '导出环境同步包失败' });
                return;
            }

            // Post-export TOCTOU re-check: verify session, permission, and no cloud session started while exporting
            const postSession = cloudDb.verifySessionToken(token);
            if (!postSession || !cloudDb.hasProfilePerm(postSession.user, target, 'launch')) {
                sendJson(res, 403, { error: '拉取期间会话失效或权限已被收回' });
                return;
            }
            if (streams.getSession(profileId)) {
                sendJson(res, 409, { error: '拉取期间该环境已在云端启动，请先关闭云端会话。', code: 'cloud_session_active' });
                return;
            }

            const canRevealSecrets = isAdminUser || cloudDb.hasProfilePerm(postSession.user, target, 'reveal_secrets');
            const bundle = {
                ...rawBundle,
                profile: rawBundle.profile && typeof rawBundle.profile === 'object'
                    ? {
                        ...rawBundle.profile,
                        allow_no_proxy: false,
                        ...(canRevealSecrets ? {} : { account_password: '', account_totp: '' })
                    }
                    : rawBundle.profile
            };

            const clientArchiveSha256 = String(body?.clientArchiveSha256 || '').trim().toLowerCase();
            const serverArchiveSha256 = String(bundle.dataArchiveSha256 || '').trim().toLowerCase();
            const serverContentDigest = String(bundle.dataContentDigest || '').trim().toLowerCase();
            const effectiveRevision = serverContentDigest || serverArchiveSha256;
            if (serverContentDigest || serverArchiveSha256) {
                profileSyncRevisions.set(profileId, {
                    contentDigest: serverContentDigest,
                    archiveSha256: serverArchiveSha256
                });
            }
            const archiveUnchanged = Boolean(
                metadataOnly ||
                bundle.archiveUnchanged === true ||
                (/^[0-9a-f]{64}$/.test(clientContentDigest) && serverContentDigest && clientContentDigest === serverContentDigest) ||
                (/^[0-9a-f]{64}$/.test(clientArchiveSha256) && serverArchiveSha256 && clientArchiveSha256 === serverArchiveSha256)
            );

            let archiveBuffer = null;
            if (archiveUnchanged) {
                bundle.archiveUnchanged = true;
                bundle.dataArchiveBase64 = null;
            } else if (typeof bundle.dataArchiveBase64 === 'string' && bundle.dataArchiveBase64.length > 0) {
                archiveBuffer = Buffer.from(bundle.dataArchiveBase64, 'base64');
            }

            const acquireLeaseFlag = body?.acquireLease !== false;
            const lease = acquireLeaseFlag
                ? acquireLocalLease(profileId, postSession.user, {
                    machineName: body?.machineName || '',
                    leaseToken: suppliedLeaseToken,
                    baseArchiveSha256: effectiveRevision
                })
                : getActiveLocalLease(profileId);
            const leasePayload = publicLeaseView(lease, { includeToken: true });

            const resolvedProfileId = bundle?.profile?.id || profileId;
            const profileName = bundle?.profile?.name || target.name || null;
            const dataBytes = archiveUnchanged ? 0 : (Number(bundle?.dataArchiveBytes) || (archiveBuffer ? archiveBuffer.length : 0));

            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'sync.user_pull_profile',
                target: resolvedProfileId,
                detail: {
                    profileId: resolvedProfileId,
                    profileName,
                    dataBytes,
                    archiveUnchanged,
                    machineName: lease?.machineName || null
                }
            });

            const acceptHeader = String(req.headers.accept || '').toLowerCase();
            const acceptsSyncBinary = acceptHeader
                .split(',')
                .some((part) => part.split(';')[0].trim() === SYNC_FRAME_CONTENT_TYPE);

            if (acceptsSyncBinary) {
                const metaBundle = { ...bundle, dataArchiveBase64: null };
                // Never feed credential-bearing sync metadata into shared dictionary trainer; use plain Zstd!
                const encoded = encodeSyncBinaryFrame({
                    meta: { ok: true, bundle: metaBundle, lease: leasePayload, archiveUnchanged },
                    archiveBuffer,
                    duplex: null,
                    allowDict: false,
                    feedToTrainer: false
                });

                const codecHeader = archiveUnchanged
                    ? 'unchanged'
                    : String(metaBundle?.dataArchiveCodec || (archiveBuffer ? (detectSyncArchiveCodecMagic(archiveBuffer) || 'unknown') : 'none'));
                const rawBytesHeader = Number.isFinite(Number(metaBundle?.dataArchiveRawBytes))
                    ? Number(metaBundle.dataArchiveRawBytes)
                    : 0;
                const pullLoad = getSyncLoadSnapshot();
                const headers = {
                    'Content-Type': SYNC_FRAME_CONTENT_TYPE,
                    'Content-Length': String(encoded.frame.length),
                    'Cache-Control': 'no-store',
                    'X-Content-Type-Options': 'nosniff',
                    'X-Frame-Options': 'SAMEORIGIN',
                    'Referrer-Policy': 'no-referrer',
                    'X-Sync-Codec': codecHeader,
                    'X-Sync-Wire-Bytes': String(encoded.frame.length),
                    'X-Sync-Raw-Bytes': String(rawBytesHeader),
                    'X-Sync-Archive-Bytes': String(encoded.archiveBytes),
                    'X-Sync-Meta-Encoding': encoded.metaEncoding,
                    'X-Sync-Archive-Unchanged': archiveUnchanged ? '1' : '0',
                    'X-Sync-Load-Level': pullLoad.level,
                    'X-Sync-Watermark-Pct': String(pullLoad.bandwidth.watermarkPct),
                    'X-Sync-Recommended-Upload-Bps': String(pullLoad.recommendedUploadBps)
                };
                for (const [k, v] of Object.entries(headers)) {
                    res.setHeader(k, v);
                }
                res.writeHead(200);
                if (!archiveUnchanged && encoded.frame.length > 32 * 1024) {
                    activeSyncDownloads += 1;
                    try {
                        await sendPacedBuffer(res, encoded.frame, {
                            getRateBps: () => getSyncLoadSnapshot().recommendedDownloadBps,
                            onBytes: recordGatewayTxBytes
                        });
                    } finally {
                        activeSyncDownloads = Math.max(0, activeSyncDownloads - 1);
                    }
                } else {
                    recordGatewayTxBytes(encoded.frame.length);
                    res.end(encoded.frame);
                }
                return;
            }

            sendTelemetryJson(req, res, 200, { ok: true, bundle, lease: leasePayload, archiveUnchanged });
            return;
        }

        if (pathname === '/api/sync/load' && req.method === 'GET') {
            sendJson(res, 200, getSyncLoadSnapshot());
            return;
        }

        if (pathname === '/api/sync/push-profile' && req.method === 'POST') {
            const syncPriority = String(req.headers['x-camoufox-sync-priority'] || 'user').trim().toLowerCase();
            const preLoad = getSyncLoadSnapshot();
            if (
                syncPriority === 'background' &&
                (activeSyncUploads >= maxConcurrentSyncUploads || preLoad.level === 'critical' || preLoad.bandwidth.rxWatermarkPct >= preLoad.bandwidth.highWatermarkPct)
            ) {
                const retryMs = preLoad.recommendedDelayMs || 5000;
                res.setHeader('Retry-After', String(Math.max(3, Math.ceil(retryMs / 1000))));
                res.setHeader('X-Sync-Load-Level', preLoad.level);
                res.setHeader('X-Sync-Watermark-Pct', String(preLoad.bandwidth.watermarkPct));
                res.setHeader('X-Sync-Recommended-Upload-Bps', String(preLoad.recommendedUploadBps));
                res.setHeader('X-Sync-Retry-After-Ms', String(retryMs));
                sendJson(res, 503, {
                    error: `云服务器带宽水位较高（${preLoad.bandwidth.watermarkPct}%），后台将稍后自动异步上传。`,
                    code: 'server_busy',
                    busy: true,
                    retryAfterMs: retryMs,
                    load: preLoad
                });
                return;
            }

            const pushStartedAt = Date.now();
            activeSyncUploads += 1;
            try {
            let body;
            let archiveBuffer = null;
            let wireBytes = 0;

            if (hasSyncBinaryContentType(req)) {
                const wireBuf = await readRawBody(req, SYNC_MAX_BODY_BYTES, {
                    getRateBps: () => getSyncLoadSnapshot().recommendedUploadBps,
                    onBytes: recordGatewayRxBytes
                });
                wireBytes = wireBuf.length;
                let decoded;
                try {
                    decoded = decodeSyncBinaryFrame(wireBuf, {
                        duplex: telemetryDuplex,
                        maxArchiveBytes: SYNC_MAX_ARCHIVE_BYTES
                    });
                } catch (err) {
                    if (err?.code === 'ERR_ZSTD_DICT_MISSING') {
                        sendTelemetryJson(req, res, 428, {
                            error: 'dict_missing',
                            dictSha256: err.dictSha256 || null
                        });
                        return;
                    }
                    sendJson(res, err?.status || 400, { error: err?.message || '无效的二进制同步帧' });
                    return;
                }
                body = decoded.meta;
                archiveBuffer = decoded.archiveBuffer;
                // Reject ambiguous dual-archive payload (binary frame + inline base64)
                if (archiveBuffer && body?.bundle?.dataArchiveBase64) {
                    sendJson(res, 400, { error: '二进制同步帧不允许同时携带 dataArchiveBase64' });
                    return;
                }
            } else {
                let parsed;
                try {
                    parsed = await readTelemetryRequestBody(req, SYNC_MAX_BODY_BYTES);
                } catch (err) {
                    if (err?.status === 428 || err?.code === 'dict_missing') {
                        sendTelemetryJson(req, res, 428, {
                            error: 'dict_missing',
                            dictSha256: err.dictSha256 || null
                        });
                        return;
                    }
                    throw err;
                }
                body = parsed.json;
                wireBytes = parsed.compressedBytes;
            }

            const incomingBundle = body?.bundle;
            if (!incomingBundle || typeof incomingBundle !== 'object' || incomingBundle.format !== 'camoufox-profile-sync-v1') {
                sendJson(res, 400, { error: '无效的环境同步包格式（需要 camoufox-profile-sync-v1）' });
                return;
            }
            if (archiveBuffer && archiveBuffer.length > SYNC_MAX_ARCHIVE_BYTES) {
                sendJson(res, 413, { error: `环境同步归档超过 ${Math.round(SYNC_MAX_ARCHIVE_BYTES / (1024 * 1024))} MB 上限` });
                return;
            }
            const incomingProfile = incomingBundle.profile;
            const profileId = String(incomingProfile?.id || '').trim();
            const profileName = String(incomingProfile?.name || '').trim();
            if (!profileId || !profileName) {
                sendJson(res, 400, { error: '环境同步包缺少有效的 profile.id 或 profile.name' });
                return;
            }

            const [allProfiles, allProjects, allProxies] = await Promise.all([
                callStudioRpc('profiles', {}),
                callStudioRpc('projects', {}),
                callStudioRpc('proxies', {})
            ]);
            const profileList = Array.isArray(allProfiles) ? allProfiles : [];
            const projectList = Array.isArray(allProjects) ? allProjects : [];
            const proxyList = Array.isArray(allProxies) ? allProxies : [];
            updateProfileCacheFromList(profileList);

            const existing = profileList.find((p) => p && p.id === profileId) || null;
            let sanitizedBundle = incomingBundle;
            let targetProjectId = body?.targetProjectId ?? null;
            let importMode = existing ? 'update' : 'create';
            const suppliedLeaseToken = String(body?.leaseToken || '').trim();
            const baseArchiveSha256 = String(body?.baseArchiveSha256 || '').trim().toLowerCase();
            const forceOverwrite = Boolean(body?.forceOverwrite === true);

            if (existing) {
                const perms = cloudDb.resolveProfilePerms(user, existing);
                if (!isAdminUser && !perms.includes('launch')) {
                    sendJson(res, 403, { error: '无权同步更新此环境（需要「打开/操作浏览器」权限）' });
                    return;
                }
                const activeCloud = streams.getSession(existing.id);
                if (activeCloud) {
                    sendJson(res, 409, {
                        error: `该环境正在云端运行中（${activeCloud.username}），无法覆盖同步，请先关闭云端会话。`,
                        code: 'cloud_session_active'
                    });
                    return;
                }
                const activeLocal = getActiveLocalLease(existing.id);
                if (activeLocal) {
                    const isSameUser = activeLocal.userId === user.id;
                    const tokenMatches = Boolean(suppliedLeaseToken && activeLocal.leaseToken === suppliedLeaseToken);
                    if (!isSameUser && !isAdminUser) {
                        sendJson(res, 409, {
                            error: `该环境当前正由 ${activeLocal.username} 本地占用，拒绝冲突覆盖。`,
                            code: 'local_lease_conflict'
                        });
                        return;
                    }
                    if (suppliedLeaseToken && !tokenMatches && !(isAdminUser && forceOverwrite)) {
                        sendJson(res, 409, {
                            error: '该环境的本地占用令牌已变更或被另一台设备接管，拒绝旧会话覆盖最新数据。',
                            code: 'local_lease_mismatch'
                        });
                        return;
                    }
                }
                const latestServerRev = profileSyncRevisions.get(existing.id) || null;
                const latestMatchesBase = !latestServerRev
                    ? true
                    : (typeof latestServerRev === 'string'
                        ? latestServerRev === baseArchiveSha256
                        : Boolean(
                            (latestServerRev.contentDigest && latestServerRev.contentDigest === baseArchiveSha256) ||
                            (latestServerRev.archiveSha256 && latestServerRev.archiveSha256 === baseArchiveSha256)
                        ));
                const latestDisplaySha = typeof latestServerRev === 'string'
                    ? latestServerRev
                    : (latestServerRev?.contentDigest || latestServerRev?.archiveSha256 || '');
                if (
                    baseArchiveSha256 &&
                    /^[0-9a-f]{64}$/.test(baseArchiveSha256) &&
                    latestDisplaySha &&
                    !latestMatchesBase &&
                    !forceOverwrite
                ) {
                    sendJson(res, 409, {
                        error: '云端环境在你拉取之后已被更新，为防止旧快照覆盖新数据，已拒绝覆盖（请先刷新/拉取或确认强制覆盖）。',
                        code: 'sync_version_conflict',
                        latestArchiveSha256: latestDisplaySha
                    });
                    return;
                }

                const isDataOnlySync = body?.dataOnly === true;
                targetProjectId = existing.project_id ?? null;
                const existingProj = existing.project_id
                    ? projectList.find((proj) => proj && proj.id === existing.project_id) || null
                    : null;
                const existingProxy = existing.proxy_id
                    ? proxyList.find((px) => px && px.id === existing.proxy_id) || null
                    : null;

                if (isDataOnlySync) {
                    // Local browser close auto-sync: preserve ALL server-authoritative profile/proxy/project metadata
                    // so editing a proxy or name in Cloud Console while a local browser is open can NEVER be reverted!
                    sanitizedBundle = {
                        ...incomingBundle,
                        profile: {
                            ...existing,
                            allow_no_proxy: false
                        },
                        project: existingProj ? { id: existingProj.id, name: existingProj.name } : null,
                        proxy: existingProxy
                    };
                } else if (!isAdminUser) {
                    const canEditProfile = perms.includes('edit_profile');
                    const canEditFp = perms.includes('edit_fingerprint');
                    const canEditProxy = perms.includes('edit_proxy');
                    const canRevealAndEdit = canEditProfile && perms.includes('reveal_secrets');

                    let resolvedProxy = existingProxy;
                    if (canEditProxy && incomingBundle.proxy?.id) {
                        const matchedProxy = proxyList.find((px) => px && px.id === incomingBundle.proxy.id) || null;
                        if (matchedProxy && (!disableDirectEgress || String(matchedProxy.kind || '').toLowerCase() !== 'wireguard')) {
                            resolvedProxy = matchedProxy;
                        }
                    }

                    const mergedProfile = {
                        ...incomingProfile,
                        id: existing.id,
                        project_id: existing.project_id ?? null,
                        serial_number: existing.serial_number ?? incomingProfile.serial_number ?? null,
                        allow_no_proxy: false,
                        name: canEditProfile && incomingProfile.name ? incomingProfile.name : existing.name,
                        notes: canEditProfile && incomingProfile.notes !== undefined ? incomingProfile.notes : (existing.notes ?? ''),
                        status: canEditProfile && incomingProfile.status !== undefined ? incomingProfile.status : (existing.status ?? ''),
                        tags: canEditProfile && Array.isArray(incomingProfile.tags) ? incomingProfile.tags : (existing.tags ?? []),
                        account_email: canEditProfile && incomingProfile.account_email !== undefined
                            ? incomingProfile.account_email
                            : (existing.account_email ?? ''),
                        account_password: canRevealAndEdit && incomingProfile.account_password
                            ? incomingProfile.account_password
                            : (existing.account_password ?? ''),
                        account_totp: canRevealAndEdit && incomingProfile.account_totp
                            ? incomingProfile.account_totp
                            : (existing.account_totp ?? ''),
                        persona_id: canEditFp && incomingProfile.persona_id !== undefined
                            ? incomingProfile.persona_id
                            : (existing.persona_id ?? null),
                        overrides: canEditFp && incomingProfile.overrides !== undefined
                            ? incomingProfile.overrides
                            : (existing.overrides ?? {}),
                        fp_seed: canEditFp && incomingProfile.fp_seed !== undefined
                            ? incomingProfile.fp_seed
                            : existing.fp_seed,
                        timezone: canEditFp && incomingProfile.timezone !== undefined
                            ? incomingProfile.timezone
                            : (existing.timezone ?? null),
                        languages: canEditFp && incomingProfile.languages !== undefined
                            ? incomingProfile.languages
                            : (existing.languages ?? null),
                        start_urls: canEditFp && Array.isArray(incomingProfile.start_urls)
                            ? incomingProfile.start_urls
                            : (existing.start_urls ?? []),
                        blocklists: canEditFp && Array.isArray(incomingProfile.blocklists)
                            ? incomingProfile.blocklists
                            : (existing.blocklists ?? []),
                        network: canEditFp && incomingProfile.network !== undefined
                            ? incomingProfile.network
                            : (existing.network ?? null)
                    };
                    sanitizedBundle = {
                        ...incomingBundle,
                        profile: mergedProfile,
                        project: existingProj ? { id: existingProj.id, name: existingProj.name } : null,
                        proxy: resolvedProxy
                    };
                } else {
                    sanitizedBundle = {
                        ...incomingBundle,
                        profile: {
                            ...incomingProfile,
                            allow_no_proxy: false
                        }
                    };
                }
            } else {
                const projId = targetProjectId || incomingProfile.project_id || null;
                if (!isAdminUser && !cloudDb.hasProjectPerm(user, projId, 'create_profile')) {
                    sendJson(res, 403, { error: '无权在该分组下同步创建新环境（需要「新建环境」权限）' });
                    return;
                }
                const matchedProj = projId ? projectList.find((proj) => proj && proj.id === projId) || null : null;
                if (!isAdminUser && projId && !matchedProj) {
                    sendJson(res, 404, { error: '目标分组不存在或已被删除' });
                    return;
                }

                let resolvedCreateProxy = incomingBundle.proxy || null;
                if (!isAdminUser) {
                    const reqProxyId = String(incomingBundle.proxy?.id || incomingProfile.proxy_id || '').trim();
                    const matchedProxy = reqProxyId ? proxyList.find((px) => px && px.id === reqProxyId) || null : null;
                    if (disableDirectEgress && !matchedProxy) {
                        sendJson(res, 400, { error: '请先在云端代理池添加并选择已有有效代理后再同步创建环境。' });
                        return;
                    }
                    if (disableDirectEgress && matchedProxy && String(matchedProxy.kind || '').toLowerCase() === 'wireguard') {
                        sendJson(res, 400, { error: '无直通模式下不允许同步 wireguard 代理类型。' });
                        return;
                    }
                    resolvedCreateProxy = matchedProxy;
                } else {
                    if (disableDirectEgress && !incomingBundle.proxy) {
                        sendJson(res, 400, { error: '服务器已禁用直连出口，新环境必须绑定有效代理后才能同步到云端。' });
                        return;
                    }
                    if (disableDirectEgress && String(incomingBundle.proxy?.kind || '').toLowerCase() === 'wireguard') {
                        sendJson(res, 400, { error: '无直通模式下不允许同步 wireguard 代理类型。' });
                        return;
                    }
                }

                const canRevealOnCreate = isAdminUser || cloudDb.hasProjectPerm(user, projId, 'reveal_secrets');
                targetProjectId = projId;
                sanitizedBundle = {
                    ...incomingBundle,
                    profile: {
                        ...incomingProfile,
                        project_id: projId,
                        allow_no_proxy: false,
                        ...(canRevealOnCreate ? {} : { account_password: '', account_totp: '' })
                    },
                    project: matchedProj ? { id: matchedProj.id, name: matchedProj.name } : (isAdminUser ? incomingBundle.project : null),
                    proxy: resolvedCreateProxy
                };
            }

            const preCommitSession = cloudDb.verifySessionToken(token);
            if (!preCommitSession) {
                sendJson(res, 401, { error: '同步提交前登录会话已失效，请重新登录。' });
                return;
            }
            if (!isAdminUser) {
                const stillAllowed = existing
                    ? cloudDb.hasProfilePerm(preCommitSession.user, existing, 'launch')
                    : cloudDb.hasProjectPerm(preCommitSession.user, targetProjectId, 'create_profile');
                if (!stillAllowed) {
                    sendJson(res, 403, { error: '同步提交前权限已被收回' });
                    return;
                }
            }

            const bundleForRpc = archiveBuffer && !sanitizedBundle.dataArchiveBase64
                ? { ...sanitizedBundle, dataArchiveBase64: archiveBuffer.toString('base64') }
                : sanitizedBundle;

            const isDataOnlySync = Boolean(existing && body?.dataOnly === true);
            const result = await callStudioRpc(
                'import_profile_sync_bundle',
                {
                    bundle: bundleForRpc,
                    mode: importMode,
                    targetProjectId,
                    allowCreateProject: isAdminUser && !isDataOnlySync,
                    allowCreateProxy: isAdminUser && !isDataOnlySync,
                    dataOnly: isDataOnlySync
                },
                { timeoutMs: SYNC_RPC_TIMEOUT_MS }
            );
            invalidateProfileCache();
            const resolvedProfileId = result?.profileId || profileId;
            const nextContentDigest = String(sanitizedBundle?.dataContentDigest || '').trim().toLowerCase();
            const nextArchiveSha = String(sanitizedBundle?.dataArchiveSha256 || '').trim().toLowerCase();
            if (nextContentDigest || nextArchiveSha) {
                profileSyncRevisions.set(resolvedProfileId, {
                    contentDigest: nextContentDigest,
                    archiveSha256: nextArchiveSha
                });
            }
            if (body?.releaseLease !== false) {
                if (isAdminUser && !suppliedLeaseToken) {
                    releaseLocalLease(resolvedProfileId);
                } else {
                    releaseLocalLease(resolvedProfileId, { leaseToken: suppliedLeaseToken });
                }
            }

            const resolvedProfileName = result?.profileName || sanitizedBundle.profile?.name || profileName;
            const dataBytes = Number.isFinite(Number(result?.dataBytes))
                ? Number(result.dataBytes)
                : (Number.isFinite(Number(sanitizedBundle?.dataArchiveBytes))
                    ? Number(sanitizedBundle.dataArchiveBytes)
                    : (archiveBuffer ? archiveBuffer.length : 0));
            const rawBytes = Number.isFinite(Number(result?.rawBytes)) && Number(result.rawBytes) > 0
                ? Number(result.rawBytes)
                : (Number.isFinite(Number(sanitizedBundle?.dataArchiveRawBytes)) ? Number(sanitizedBundle.dataArchiveRawBytes) : 0);
            const codec = result?.codec
                || sanitizedBundle?.dataArchiveCodec
                || (archiveBuffer ? detectSyncArchiveCodecMagic(archiveBuffer) : null);

            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'sync.user_push_profile',
                target: resolvedProfileId,
                detail: {
                    profileId: resolvedProfileId,
                    profileName: resolvedProfileName,
                    action: result?.action || 'updated',
                    codec,
                    rawBytes,
                    dataBytes,
                    wireBytes
                }
            });
            recordSyncUploadMetrics(Date.now() - pushStartedAt, wireBytes || dataBytes);
            const postLoad = getSyncLoadSnapshot();
            res.setHeader('X-Sync-Load-Level', postLoad.level);
            res.setHeader('X-Sync-Watermark-Pct', String(postLoad.bandwidth.watermarkPct));
            res.setHeader('X-Sync-Recommended-Upload-Bps', String(postLoad.recommendedUploadBps));
            res.setHeader('X-Sync-Retry-After-Ms', String(postLoad.recommendedDelayMs || 0));
            sendTelemetryJson(req, res, 200, {
                ...(result && typeof result === 'object' ? result : {}),
                ok: true,
                codec,
                rawBytes,
                dataBytes,
                wireBytes,
                dataArchiveSha256: sanitizedBundle?.dataArchiveSha256 || null,
                load: postLoad
            });
            return;
            } finally {
                activeSyncUploads = Math.max(0, activeSyncUploads - 1);
            }
        }

        const leaseHeartbeatMatch = pathname.match(/^\/api\/sync\/lease\/([^/]+)\/heartbeat$/);
        if (leaseHeartbeatMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(leaseHeartbeatMatch[1]);
            let body;
            try {
                body = await readJsonBody(req);
            } catch (err) {
                sendJson(res, err?.status || 400, { error: err?.message || '无效的 JSON 请求体' });
                return;
            }
            const allProfiles = await callStudioRpc('profiles', {});
            const target = (Array.isArray(allProfiles) ? allProfiles : []).find((p) => p && p.id === profileId);
            if (!target) {
                sendJson(res, 404, { error: '环境不存在' });
                return;
            }
            if (!isAdminUser && !cloudDb.hasProfilePerm(user, target, 'launch')) {
                sendJson(res, 403, { error: '无权续期此环境的本地占用' });
                return;
            }
            if (streams.getSession(profileId)) {
                sendJson(res, 409, { error: '该环境已在云端运行中，本地占用已失效', code: 'cloud_session_active' });
                return;
            }
            const current = getActiveLocalLease(profileId);
            const suppliedToken = String(body?.leaseToken || '').trim();
            if (!current) {
                sendJson(res, 409, { error: '本地占用已过期或已释放，请重新同步', code: 'lease_expired' });
                return;
            }
            if (current.userId !== user.id && !isAdminUser) {
                sendJson(res, 409, { error: '当前本地占用属于其他用户', code: 'local_lease_conflict' });
                return;
            }
            if (suppliedToken && current.leaseToken !== suppliedToken && !isAdminUser) {
                sendJson(res, 409, { error: '本地占用已被另一台设备接管', code: 'local_lease_mismatch' });
                return;
            }
            const lease = acquireLocalLease(profileId, user, {
                machineName: body?.machineName || current.machineName || '',
                leaseToken: current.leaseToken,
                baseArchiveSha256: current.baseArchiveSha256
            });
            sendJson(res, 200, { ok: true, lease: publicLeaseView(lease, { includeToken: true }) });
            return;
        }

        const leaseReleaseMatch = pathname.match(/^\/api\/sync\/lease\/([^/]+)\/release$/);
        if (leaseReleaseMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(leaseReleaseMatch[1]);
            const body = await readJsonBody(req).catch(() => ({}));
            const current = getActiveLocalLease(profileId);
            const suppliedToken = String(body?.leaseToken || '').trim();
            if (current && current.userId !== user.id && !isAdminUser) {
                sendJson(res, 403, { error: '仅管理员或当前占用者可释放本地运行占用' });
                return;
            }
            if (current && suppliedToken && current.leaseToken !== suppliedToken && !isAdminUser) {
                sendJson(res, 409, { error: '本地占用令牌不匹配，拒绝释放他人设备占用', code: 'local_lease_mismatch' });
                return;
            }
            const released = releaseLocalLease(profileId, { leaseToken: isAdminUser ? '' : suppliedToken });
            if (released) {
                cloudDb.appendAudit({
                    userId: user.id,
                    username: user.username,
                    ip,
                    action: 'sync.lease_release',
                    target: profileId,
                    detail: { previousUser: current?.username || null }
                });
            }
            sendJson(res, 200, { ok: true, released });
            return;
        }

        // ---- Admin: Bidirectional Profile Sync (Local <-> Cloud) ----
        if (pathname === '/api/admin/sync/profiles' && req.method === 'GET') {
            if (!isAdminUser) {
                sendJson(res, 403, { error: '仅管理员可访问环境同步列表' });
                return;
            }
            const [allProfiles, allProjects, allProxies] = await Promise.all([
                callStudioRpc('profiles', {}),
                callStudioRpc('projects', {}),
                callStudioRpc('proxies', {})
            ]);
            const profileList = Array.isArray(allProfiles) ? allProfiles : [];
            const projectList = Array.isArray(allProjects) ? allProjects : [];
            const proxyList = Array.isArray(allProxies) ? allProxies : [];
            updateProfileCacheFromList(profileList);

            const projectById = new Map();
            for (const proj of projectList) {
                if (proj && proj.id) projectById.set(proj.id, proj);
            }
            const proxyById = new Map();
            for (const px of proxyList) {
                if (px && px.id) proxyById.set(px.id, px);
            }

            const profiles = profileList.map((p) => {
                const proj = p?.project_id ? projectById.get(p.project_id) : null;
                const px = (p?.proxy_id ? proxyById.get(p.proxy_id) : null)
                    || (p?.proxy && typeof p.proxy === 'object' ? p.proxy : null);
                return {
                    id: p.id,
                    name: p.name ?? '',
                    project_id: p.project_id ?? null,
                    project_name: p.project_name ?? proj?.name ?? null,
                    proxy_id: p.proxy_id ?? null,
                    proxy_label: formatSyncProxyLabel(px),
                    status: p.status ? String(p.status) : null,
                    tags: Array.isArray(p.tags) ? p.tags : [],
                    notes: p.notes ? String(p.notes) : null,
                    updated_at: p.updated_at ?? p.last_opened_at ?? null,
                    running: Boolean(p.running || streams.getSession(p.id)),
                    account_email: p.account_email ? String(p.account_email) : null
                };
            });

            const projects = projectList.map((proj) => ({
                id: proj.id,
                name: proj.name ?? '',
                ...(typeof proj.profile_count === 'number' ? { profile_count: proj.profile_count } : {})
            }));

            const proxies = proxyList.map((px) => ({
                id: px.id,
                name: px.name ?? null,
                kind: px.kind ?? null,
                host: px.host ?? null,
                port: px.port ?? null,
                label: formatSyncProxyLabel(px) || px.name || px.id
            }));

            sendTelemetryJson(req, res, 200, { ok: true, profiles, projects, proxies });
            return;
        }

        if (pathname === '/api/admin/sync/push-profile' && req.method === 'POST') {
            if (!isAdminUser) {
                req.resume();
                sendJson(res, 403, { error: '仅管理员可执行环境推送同步' });
                return;
            }
            let body;
            let archiveBuffer = null;
            let wireBytes = 0;

            if (hasSyncBinaryContentType(req)) {
                const wireBuf = await readRawBody(req, SYNC_MAX_BODY_BYTES);
                wireBytes = wireBuf.length;
                let decoded;
                try {
                    decoded = decodeSyncBinaryFrame(wireBuf, {
                        duplex: telemetryDuplex,
                        maxArchiveBytes: SYNC_MAX_ARCHIVE_BYTES
                    });
                } catch (err) {
                    if (err?.code === 'ERR_ZSTD_DICT_MISSING') {
                        sendTelemetryJson(req, res, 428, {
                            error: 'dict_missing',
                            dictSha256: err.dictSha256 || null
                        });
                        return;
                    }
                    sendJson(res, err?.status || 400, { error: err?.message || '无效的二进制同步帧' });
                    return;
                }
                body = decoded.meta;
                archiveBuffer = decoded.archiveBuffer;
                if (archiveBuffer && body?.bundle?.dataArchiveBase64) {
                    sendJson(res, 400, { error: '二进制同步帧不允许同时携带 dataArchiveBase64' });
                    return;
                }
            } else {
                let parsed;
                try {
                    parsed = await readTelemetryRequestBody(req, SYNC_MAX_BODY_BYTES);
                } catch (err) {
                    if (err?.status === 428 || err?.code === 'dict_missing') {
                        sendTelemetryJson(req, res, 428, {
                            error: 'dict_missing',
                            dictSha256: err.dictSha256 || null
                        });
                        return;
                    }
                    throw err;
                }
                body = parsed.json;
                wireBytes = parsed.compressedBytes;
            }

            const bundle = body?.bundle;
            if (!bundle || typeof bundle !== 'object' || bundle.format !== 'camoufox-profile-sync-v1') {
                sendJson(res, 400, { error: '无效的环境同步包格式（需要 camoufox-profile-sync-v1）' });
                return;
            }
            const profileName = String(bundle?.profile?.name || '').trim();
            if (!profileName) {
                sendJson(res, 400, { error: '环境同步包缺少有效的 profile.name' });
                return;
            }
            const mode = body?.mode ? String(body.mode).trim() : 'upsert';
            if (mode !== 'upsert' && mode !== 'clone') {
                sendJson(res, 400, { error: '无效的同步模式（仅支持 upsert 或 clone）' });
                return;
            }
            const targetProjectId = body?.targetProjectId ?? null;
            const bundleForRpc = archiveBuffer && !bundle.dataArchiveBase64
                ? { ...bundle, dataArchiveBase64: archiveBuffer.toString('base64') }
                : bundle;

            const result = await callStudioRpc(
                'import_profile_sync_bundle',
                { bundle: bundleForRpc, mode, targetProjectId },
                { timeoutMs: SYNC_RPC_TIMEOUT_MS }
            );
            invalidateProfileCache();
            const resolvedProfileId = result?.profileId || bundle?.profile?.id || null;
            const resolvedProfileName = result?.profileName || profileName;
            const dataBytes = Number.isFinite(Number(result?.dataBytes))
                ? Number(result.dataBytes)
                : (Number.isFinite(Number(bundle?.dataArchiveBytes))
                    ? Number(bundle.dataArchiveBytes)
                    : (archiveBuffer ? archiveBuffer.length : 0));
            const rawBytes = Number.isFinite(Number(result?.rawBytes)) && Number(result.rawBytes) > 0
                ? Number(result.rawBytes)
                : (Number.isFinite(Number(bundle?.dataArchiveRawBytes)) ? Number(bundle.dataArchiveRawBytes) : 0);
            const codec = result?.codec
                || bundle?.dataArchiveCodec
                || (archiveBuffer ? detectSyncArchiveCodecMagic(archiveBuffer) : null);

            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'sync.push_profile',
                target: resolvedProfileId,
                detail: {
                    profileId: resolvedProfileId,
                    profileName: resolvedProfileName,
                    mode,
                    dataBytes
                }
            });
            sendTelemetryJson(req, res, 200, {
                ...(result && typeof result === 'object' ? result : {}),
                ok: true,
                codec,
                rawBytes,
                dataBytes,
                wireBytes
            });
            return;
        }

        if (pathname === '/api/admin/sync/pull-profile' && req.method === 'POST') {
            if (!isAdminUser) {
                req.resume();
                sendJson(res, 403, { error: '仅管理员可执行环境拉取同步' });
                return;
            }
            let body;
            try {
                const parsed = await readTelemetryRequestBody(req);
                body = parsed.json;
            } catch (err) {
                if (err?.status === 428 || err?.code === 'dict_missing') {
                    sendTelemetryJson(req, res, 428, {
                        error: 'dict_missing',
                        dictSha256: err.dictSha256 || null
                    });
                    return;
                }
                throw err;
            }
            const profileId = String(body?.profileId || '').trim();
            if (!profileId) {
                sendJson(res, 400, { error: '请提供有效的 profileId' });
                return;
            }
            const rpcResult = await callStudioRpc(
                'export_profile_sync_bundle',
                { profileId },
                { timeoutMs: SYNC_RPC_TIMEOUT_MS }
            );
            const bundle = (
                rpcResult &&
                typeof rpcResult === 'object' &&
                rpcResult.bundle &&
                typeof rpcResult.bundle === 'object' &&
                !rpcResult.format
            )
                ? rpcResult.bundle
                : rpcResult;
            const resolvedProfileId = bundle?.profile?.id || profileId;
            const profileName = bundle?.profile?.name || null;
            const dataBytes = Number.isFinite(Number(bundle?.dataArchiveBytes))
                ? Number(bundle.dataArchiveBytes)
                : 0;
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'sync.pull_profile',
                target: resolvedProfileId,
                detail: {
                    profileId: resolvedProfileId,
                    profileName,
                    dataBytes
                }
            });

            const acceptHeader = String(req.headers.accept || '').toLowerCase();
            const acceptsSyncBinary = acceptHeader
                .split(',')
                .some((part) => part.split(';')[0].trim() === SYNC_FRAME_CONTENT_TYPE);

            if (acceptsSyncBinary) {
                const archiveBuffer = (typeof bundle?.dataArchiveBase64 === 'string' && bundle.dataArchiveBase64.length > 0)
                    ? Buffer.from(bundle.dataArchiveBase64, 'base64')
                    : null;
                const metaBundle = bundle && typeof bundle === 'object'
                    ? { ...bundle, dataArchiveBase64: null }
                    : bundle;

                const acceptDictSha = String(req.headers['x-zstd-accept-dict-sha256'] || '').trim().toLowerCase();
                const canUseServerDict = Boolean(acceptDictSha && telemetryDuplex.getDict(acceptDictSha));
                const encoded = encodeSyncBinaryFrame({
                    meta: { ok: true, bundle: metaBundle },
                    archiveBuffer,
                    duplex: telemetryDuplex,
                    preferredDictSha256: canUseServerDict ? acceptDictSha : null,
                    allowDict: canUseServerDict,
                    feedToTrainer: false
                });

                const codecHeader = String(
                    metaBundle?.dataArchiveCodec
                    || (archiveBuffer ? (detectSyncArchiveCodecMagic(archiveBuffer) || 'unknown') : 'none')
                );
                const rawBytesHeader = Number.isFinite(Number(metaBundle?.dataArchiveRawBytes))
                    ? Number(metaBundle.dataArchiveRawBytes)
                    : 0;
                const headers = {
                    'Content-Type': SYNC_FRAME_CONTENT_TYPE,
                    'Content-Length': String(encoded.frame.length),
                    'Cache-Control': 'no-store',
                    'X-Content-Type-Options': 'nosniff',
                    'X-Frame-Options': 'SAMEORIGIN',
                    'Referrer-Policy': 'no-referrer',
                    'X-Sync-Codec': codecHeader,
                    'X-Sync-Wire-Bytes': String(encoded.frame.length),
                    'X-Sync-Raw-Bytes': String(rawBytesHeader),
                    'X-Sync-Archive-Bytes': String(encoded.archiveBytes),
                    'X-Sync-Meta-Encoding': encoded.metaEncoding
                };
                const serverTxDict = telemetryDuplex.getTxDict();
                if (serverTxDict) {
                    headers['X-Zstd-Server-Dict-Sha256'] = serverTxDict.sha256;
                    headers['X-Zstd-Server-Dict-Gen'] = String(serverTxDict.gen);
                }
                for (const [k, v] of Object.entries(headers)) {
                    res.setHeader(k, v);
                }
                res.writeHead(200);
                res.end(encoded.frame);
                return;
            }

            sendTelemetryJson(req, res, 200, { ok: true, bundle });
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
                req.resume();
                sendJson(res, 403, { error: '仅管理员可发布客户端安装包' });
                return;
            }
            const version = String(reqUrl.searchParams.get('version') || req.headers['x-release-version'] || '').trim();
            const edition = String(reqUrl.searchParams.get('edition') || req.headers['x-release-edition'] || '').trim();
            const platform = String(reqUrl.searchParams.get('platform') || req.headers['x-release-platform'] || 'universal').trim();
            const filename = String(reqUrl.searchParams.get('filename') || req.headers['x-release-filename'] || '').trim();
            const kind = String(reqUrl.searchParams.get('kind') || req.headers['x-release-kind'] || '').trim();
            const expectedSha256 = String(reqUrl.searchParams.get('sha256') || req.headers['x-release-sha256'] || '').trim().toLowerCase();
            let notes = String(reqUrl.searchParams.get('notes') || '').trim();
            if (!notes && req.headers['x-release-notes']) {
                try {
                    notes = decodeURIComponent(String(req.headers['x-release-notes']));
                } catch {
                    notes = String(req.headers['x-release-notes']);
                }
            }
            const releasesUploadDir = path.join(effectiveDataDir, 'releases');
            const streamed = await streamRequestToTempFile(req, DEFAULT_MAX_CLIENT_ASSET_BYTES, releasesUploadDir);
            if (expectedSha256 && expectedSha256 !== streamed.sha256) {
                try { fs.rmSync(streamed.filePath, { force: true }); } catch {}
                sendJson(res, 400, { error: '发布包 SHA-256 校验失败' });
                return;
            }
            const result = updater.publishClientReleaseFromFile({
                version,
                edition,
                platform,
                filename,
                kind,
                filePath: streamed.filePath,
                size: streamed.size,
                sha256: streamed.sha256,
                notes,
                actor: user.username || user.id
            });
            cloudDb.appendAudit({
                userId: user.id,
                username: user.username,
                ip,
                action: 'releases.publish',
                target: `${edition || 'default'}:${version}:${platform}:${filename}`,
                detail: { size: streamed.size, sha256: result.asset?.sha256, kind: result.asset?.kind }
            });
            sendJson(res, 200, result);
            return;
        }

        sendJson(res, 404, { error: `Unknown endpoint: ${req.method} ${pathname}` });
    }

    const requestHandler = async (req, res) => {
        try {
            const clientIp = getClientIp(req, trustProxy);
            if (cloudDb.isIpBlacklisted(clientIp, { recordHit: true })) {
                sendJson(res, 403, {
                    error: '当前 IP 已被安全策略封禁',
                    code: 'IP_BLACKLISTED'
                }, { Connection: 'close' });
                try { req.socket?.destroySoon?.(); } catch {}
                return;
            }
            const bannedTokenHit = checkRequestFromBannedSessionToken(req, clientIp);
            if (bannedTokenHit) {
                const clearCookie = [
                    'cfx_cloud_token=',
                    'Path=/',
                    'HttpOnly',
                    'SameSite=Strict',
                    ...(useTls ? ['Secure'] : []),
                    'Max-Age=0'
                ].join('; ');
                sendJson(res, 403, {
                    error: bannedTokenHit.blacklisted ? '该账号已被封禁，当前 IP 已被拉黑' : '该账号已被管理员封禁',
                    code: 'ACCOUNT_BANNED',
                    ipBlacklisted: Boolean(bannedTokenHit.blacklisted)
                }, {
                    'Set-Cookie': clearCookie,
                    Connection: 'close'
                });
                try { req.socket?.destroySoon?.(); } catch {}
                return;
            }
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
            if (reqUrl.pathname === '/shared/proxy-qr.mjs') {
                serveStaticFile(req, res, SHARED_DIR, 'proxy-qr.mjs');
                return;
            }
            const targetFile = reqUrl.pathname === '/' ? 'index.html' : reqUrl.pathname.slice(1);
            serveStaticFile(req, res, PUBLIC_DIR, targetFile);
        } catch (err) {
            const status = typeof err?.status === 'number' ? err.status : 500;
            if (status === 428 && err?.code === 'dict_missing') {
                sendJson(res, 428, {
                    ok: false,
                    error: 'dict_missing',
                    code: 'dict_missing',
                    dictSha256: err.dictSha256 || null
                });
                return;
            }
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
            const upgradeIp = getClientIp(req, trustProxy);
            if (cloudDb.isIpBlacklisted(upgradeIp, { recordHit: true })) {
                socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
                socket.destroy();
                return;
            }
            const bannedWsHit = checkRequestFromBannedSessionToken(req, upgradeIp);
            if (bannedWsHit) {
                socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
                socket.destroy();
                return;
            }
            const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
            const match = reqUrl.pathname.match(/^\/ws\/vnc\/([^/]+)$/);
            const vaultVncMatch = reqUrl.pathname.match(/^\/ws\/vault-vnc\/([^/]+)$/);
            if (!match && !vaultVncMatch) {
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
            if (vaultVncMatch) {
                let vaultSessionId = '';
                try {
                    vaultSessionId = decodeURIComponent(vaultVncMatch[1]);
                } catch {
                    socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
                    socket.destroy();
                    return;
                }
                const token = extractSessionToken(req);
                const session = cloudDb.verifySessionToken(token);
                if (!session) {
                    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
                    socket.destroy();
                    return;
                }
                const user = session.user;
                const vaultRunner = getVaultStreamRunner();
                const activeStream = vaultRunner?.getSessionById?.(vaultSessionId) || null;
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
                if (!cloudDb.isAdmin(user)) {
                    let vaultStore = null;
                    try {
                        vaultStore = await getVaultStore();
                    } catch {
                        vaultStore = null;
                    }
                    if (!vaultStore) {
                        socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
                        socket.destroy();
                        return;
                    }
                    const grantCheck = await vaultStore.checkUserAccountGrant({
                        userId: user.id,
                        accountId: activeStream.accountId,
                        requiredPerm: 'launch_cloud'
                    });
                    if (!grantCheck?.allowed) {
                        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
                        socket.destroy();
                        return;
                    }
                }

                wss.handleUpgrade(req, socket, head, (ws) => {
                    try { ws._socket?.setNoDelay?.(true); } catch {}
                    const registered = vaultRunner.registerWsClient(vaultSessionId, { ws, userId: user.id, sessionId: session.sessionId });
                    if (!registered) {
                        try { ws.close(4003, '会话已结束'); } catch {}
                        return;
                    }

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

                    const permCheckTimer = setInterval(async () => {
                        if (permCheckInFlight) return;
                        permCheckInFlight = true;
                        try {
                            if (cloudDb.isIpBlacklisted(upgradeIp)) {
                                ws.close(4003, 'IP 已被安全策略封禁');
                                vncSock.destroy();
                                return;
                            }
                            const stillAuthed = cloudDb.verifySessionToken(token);
                            if (!stillAuthed) {
                                ws.close(4001, '会话已过期或被踢下线');
                                vncSock.destroy();
                                return;
                            }
                            if (!cloudDb.isAdmin(stillAuthed.user)) {
                                const store = await getVaultStore();
                                const check = store
                                    ? await store.checkUserAccountGrant({
                                        userId: stillAuthed.user.id,
                                        accountId: activeStream.accountId,
                                        requiredPerm: 'launch_cloud'
                                    })
                                    : { allowed: false };
                                if (!check?.allowed) {
                                    ws.close(4003, '管理员已收回此账号访问权限或授权已过期');
                                    vncSock.destroy();
                                    vaultRunner.stopAccountSession(activeStream.accountId, {
                                        reason: check?.reason === 'expired' ? 'grant_expired' : 'grant_revoked'
                                    }).catch(() => {});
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
                return;
            }
            let profileId = '';
            try {
                profileId = decodeURIComponent(match[1]);
            } catch {
                socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
                socket.destroy();
                return;
            }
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
                        if (cloudDb.isIpBlacklisted(upgradeIp)) {
                            ws.close(4003, 'IP 已被安全策略封禁');
                            vncSock.destroy();
                            return;
                        }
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
        if (vaultRunnerInstance && typeof vaultRunnerInstance.shutdownAll === 'function') {
            await vaultRunnerInstance.shutdownAll();
        }
        try { server.closeIdleConnections?.(); } catch {}
        try { server.closeAllConnections?.(); } catch {}
        await new Promise((resolve) => server.close(() => resolve()));
        if (vaultInitPromise) {
            try { await vaultInitPromise; } catch {}
        }
        if (ownedVaultDb && typeof ownedVaultDb.close === 'function') {
            try { await ownedVaultDb.close(); } catch {}
            ownedVaultDb = null;
        }
        cloudDb.close();
    }

    return {
        server,
        wss,
        cloudDb,
        streams,
        vaultStreamRunner: vaultRunnerInstance,
        updater,
        telemetryDuplex,
        boot,
        close
    };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
    let envVault = null;
    if (hasAccountVaultEnvConfig()) {
        envVault = await initAccountVaultFromEnv();
    }
    const gateway = createCloudGateway({
        accountVaultStore: envVault?.store || null
    });
    gateway.server.listen(LISTEN_PORT, LISTEN_HOST, () => {
        const proto = (TLS_CERT_PATH && TLS_KEY_PATH && fs.existsSync(TLS_CERT_PATH) && fs.existsSync(TLS_KEY_PATH)) ? 'https' : 'http';
        console.log(`[Camoufox Cloud Gateway] Listening on ${proto}://${LISTEN_HOST}:${LISTEN_PORT}`);
        console.log(`[Camoufox Cloud Gateway] Backend: ${BACKEND_URL} | Direct Egress Disabled: ${DISABLE_DIRECT_EGRESS}`);
        if (envVault) {
            console.log('[Camoufox Cloud Gateway] Account Vault: enabled (PostgreSQL)');
        }
        if (gateway.boot.created) {
            console.log(`[Camoufox Cloud Gateway] Initialized owner account "${gateway.boot.user.username}" (credentials saved to ${CREDENTIALS_FILE} with 0600 permissions)`);
        }
    });

    const shutdown = async () => {
        console.log('[Camoufox Cloud Gateway] Shutting down...');
        await gateway.close();
        if (envVault?.db && typeof envVault.db.close === 'function') {
            try { await envVault.db.close(); } catch {}
        }
        process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
}
