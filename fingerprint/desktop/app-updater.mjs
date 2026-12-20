// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified Online Self-Updater for BOTH macOS Editions:
//   - Admin Edition:  Camoufox Studio.app (edition = 'admin')
//   - Client Edition: Camoufox Cloud.app  (edition = 'client')
//
// Supports:
//   1. TLS-pinned release check against /api/releases/latest?edition=<admin|client>
//      with automatic 5-second UDP port-knock fallback when knockToken is configured.
//   2. Streaming download with live byte progress + strict SHA-256 verification.
//   3. Two package formats:
//      - Lightweight `.tar.gz` App Hot-Patch (~1-3 MB): updates desktop/dist, desktop/*.mjs,
//        src/, shared/ inside the .app bundle (preserving cloud-defaults.json), preflight
//        syntax checks every .mjs file, then relaunches the app.
//        The camera-inject modules always travel as `shared/camera-inject/` and are normalized
//        into `<suite>/shared/camera-inject` on install, with symlink aliases under the legacy
//        `camera/inject` candidate paths so old and new loaders resolve the same modules.
//      - Full signed `.dmg` installer: silently mounts, verifies `codesign --verify --deep`,
//        atomically swaps the running .app bundle, detaches DMG, and relaunches the app.

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import {
    OFFICIAL_CLOUD_GATEWAY_PINS,
    checkCloudPeerCertificate,
    createPinnedHttpsAgent,
    decodeKnockToken,
    normalizeCloudConfig,
    normalizeFingerprint,
    sendCloudKnockSequence
} from './cloud-bridge.mjs';

const execFileAsync = promisify(execFile);

const ALLOWED_PATCH_PREFIXES = ['desktop/', 'src/', 'shared/', 'camera/inject/'];
const PROTECTED_PATCH_PATHS = new Set([
    'desktop/cloud-defaults.json',
    'shared/camera-inject/sources.json',
    'camera/inject/sources.json',
    '.env'
]);

// ---- 摄像头注入模块的唯一口径（消除 camera/inject 与 shared/camera-inject 双命名） ----
// 1. 补丁/发布物里一律以 shared/camera-inject/ 打包（旧补丁的 camera/inject/ 前缀继续接受）。
// 2. 安装时真正落地的目录只有 <suite>/shared/camera-inject/（唯一真实副本，sources.json 只此一份）。
// 3. 为了兼容老版本 server.mjs / profile.js 的候选路径（../../camera/inject、../camera/inject、
//    ./camera/inject），在同一 App 包的 Resources 下建立指向真实副本的软链别名；软链不可用时退化为复制。
const CAMERA_INJECT_CANONICAL_DIR = 'shared/camera-inject';
const CAMERA_INJECT_LEGACY_DIR = 'camera/inject';
const CAMERA_INJECT_MODULE_RE = /^[A-Za-z0-9._@+-]+\.mjs$/i;
const CAMERA_INJECT_STORE_FILE = 'sources.json';
const CAMERA_INJECT_REL_RE = /^(shared\/camera-inject|camera\/inject)\/([^/]+)$/;

export function compareSemver(a, b) {
    const parse = (v) => {
        const clean = String(v || '').trim().replace(/^v/i, '');
        if (!clean) return { nums: [0, 0, 0], pre: '' };
        const dashIdx = clean.indexOf('-');
        const core = dashIdx >= 0 ? clean.slice(0, dashIdx) : clean;
        const rawPre = dashIdx >= 0 ? clean.slice(dashIdx + 1) : '';
        if (!/^\d+(?:\.\d+)*$/.test(core)) {
            return { nums: [0, 0, 0], pre: '' };
        }
        const nums = core.split('.').map((part) => {
            const n = Number.parseInt(part, 10);
            return Number.isFinite(n) ? n : 0;
        });
        while (nums.length < 3) nums.push(0);
        return { nums, pre: rawPre };
    };
    const pa = parse(a);
    const pb = parse(b);
    const len = Math.max(pa.nums.length, pb.nums.length);
    for (let i = 0; i < len; i += 1) {
        const diff = (pa.nums[i] || 0) - (pb.nums[i] || 0);
        if (diff !== 0) return diff > 0 ? 1 : -1;
    }
    if (!pa.pre && pb.pre) return 1;
    if (pa.pre && !pb.pre) return -1;
    if (pa.pre !== pb.pre) return pa.pre > pb.pre ? 1 : -1;
    return 0;
}

export function detectPlatformKey() {
    const plat = process.platform === 'darwin'
        ? 'macos'
        : process.platform === 'win32'
            ? 'win'
            : process.platform;
    const arch = process.arch === 'arm64'
        ? 'arm64'
        : process.arch === 'x64'
            ? 'x64'
            : process.arch;
    return `${plat}-${arch}`;
}

export function locateEnclosingAppBundle(startDir) {
    if (process.platform !== 'darwin' || !startDir) return null;
    let cur = path.resolve(startDir);
    for (let depth = 0; depth < 12; depth += 1) {
        if (cur.endsWith('.app') && fs.existsSync(path.join(cur, 'Contents', 'Info.plist'))) {
            const suiteDir = path.join(cur, 'Contents', 'Resources', 'resources', 'suite');
            return {
                appBundlePath: cur,
                suiteDir: fs.existsSync(suiteDir) ? suiteDir : null
            };
        }
        const parent = path.dirname(cur);
        if (parent === cur) break;
        cur = parent;
    }
    return null;
}

function buildTlsRequestOptions(parsedUrl, { tlsFingerprintSha256 = '', method = 'GET', timeoutMs = 15_000, headers = {} } = {}) {
    const isHttps = parsedUrl.protocol === 'https:';
    const pinnedFp = normalizeFingerprint(tlsFingerprintSha256);
    const opts = {
        protocol: parsedUrl.protocol,
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || (isHttps ? 443 : 80),
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method,
        timeout: timeoutMs,
        headers: {
            Accept: 'application/json',
            // Avoid server-initiated immediate TCP FIN after response write, which
            // macOS TUN proxies (e.g. Shadowrocket MacPacketTunnel) can drop before
            // flushing the final TLS application-data record (causing socket hang up).
            Connection: 'keep-alive',
            ...headers
        }
    };
    if (isHttps) {
        opts.rejectUnauthorized = false;
        // Always route HTTPS through createPinnedHttpsAgent: when pinnedFp is set it enforces
        // strict SHA-256 certificate pinning; when empty (e.g. custom self-signed gateway such as
        // vpn1 without an explicit pin) it still allows self-signed cloud gateway certs cleanly.
        opts.agent = createPinnedHttpsAgent(parsedUrl.hostname, opts.port, pinnedFp, { timeoutMs });
    } else {
        opts.agent = new http.Agent({ keepAlive: false });
    }
    return { opts, transport: isHttps ? https : http };
}

function buildAuthHeaders(auth = {}) {
    const out = {};
    const cookie = typeof auth?.cookie === 'string' ? auth.cookie.trim() : '';
    const bearer = typeof auth?.bearerToken === 'string' ? auth.bearerToken.trim() : '';
    if (cookie) {
        out.Cookie = cookie;
    }
    if (bearer) {
        out.Authorization = /^Bearer\s+/i.test(bearer) ? bearer : `Bearer ${bearer}`;
    }
    return out;
}

export function deriveKnockFreeUpdateServerUrl(serverUrl, explicitUpdateUrl = '') {
    const explicit = String(explicitUpdateUrl || process.env.CAMOUFOX_CLOUD_UPDATE_URL || '').trim().replace(/\/+$/, '');
    if (explicit) return explicit;
    const trimmed = String(serverUrl || '').trim().replace(/\/+$/, '');
    if (!trimmed) return '';
    try {
        const parsed = new URL(trimmed);
        if (parsed.port === '8443') {
            parsed.port = '8444';
            return parsed.origin;
        }
        if (parsed.port === '9443') {
            parsed.port = '9444';
            return parsed.origin;
        }
    } catch {
        // ignore invalid URL
    }
    return '';
}

function postCloudJson(urlString, bodyObj, { tlsFingerprintSha256 = '', timeoutMs = 8_000, auth = null } = {}) {
    return new Promise((resolve, reject) => {
        let parsed;
        try {
            parsed = new URL(urlString);
        } catch (err) {
            reject(err);
            return;
        }
        const payloadBuf = Buffer.from(JSON.stringify(bodyObj || {}), 'utf8');
        const effectiveTimeoutMs = Math.max(100, Number(timeoutMs) || 8_000);
        const { opts, transport } = buildTlsRequestOptions(parsed, {
            tlsFingerprintSha256,
            method: 'POST',
            timeoutMs: effectiveTimeoutMs,
            headers: {
                ...buildAuthHeaders(auth),
                'Content-Type': 'application/json; charset=utf-8',
                'Content-Length': String(payloadBuf.length)
            }
        });
        let settled = false;
        let hardTimer = null;
        const finish = (fn, val) => {
            if (settled) return;
            settled = true;
            if (hardTimer) {
                clearTimeout(hardTimer);
                hardTimer = null;
            }
            fn(val);
        };
        const req = transport.request(opts, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try { json = JSON.parse(text); } catch {}
                finish(resolve, { status: res.statusCode || 0, json, text });
            });
            res.on('error', (err) => finish(reject, err));
        });
        const triggerTimeout = () => {
            const toErr = Object.assign(new Error('连接云端更新服务器超时'), {
                code: 'ETIMEDOUT',
                stage: 'updater-auth',
                timeoutMs: effectiveTimeoutMs
            });
            try { req.destroy(toErr); } catch {}
            finish(reject, toErr);
        };
        hardTimer = setTimeout(triggerTimeout, effectiveTimeoutMs + 50);
        hardTimer.unref?.();
        req.on('timeout', triggerTimeout);
        req.on('error', (err) => finish(reject, err));
        req.write(payloadBuf);
        req.end();
    });
}

export async function authenticateCloudUpdateCredentials(
    serverUrl,
    {
        username,
        password,
        tlsFingerprintSha256 = '',
        updateServerUrl = '',
        timeoutMs = 15_000
    } = {}
) {
    const cleanServer = String(serverUrl || '').trim().replace(/\/+$/, '');
    if (!cleanServer) {
        throw Object.assign(new Error('未配置云端更新服务器地址。'), { status: 400, code: 'invalid_server_url' });
    }
    const cleanUser = String(username || '').trim();
    const rawPass = String(password ?? '');
    if (!cleanUser || !rawPass) {
        throw Object.assign(new Error('请输入账号和密码。'), { status: 400, code: 'missing_credentials' });
    }
    const knockFreeBase = deriveKnockFreeUpdateServerUrl(cleanServer, updateServerUrl);
    const candidateSpecs = [];
    if (knockFreeBase && knockFreeBase !== cleanServer) {
        candidateSpecs.push({ baseUrl: knockFreeBase, pin: tlsFingerprintSha256 });
        if (cleanServer.includes('156.238.245.223')) {
            candidateSpecs.push({
                baseUrl: 'https://156.240.236.16:8444',
                pin: OFFICIAL_CLOUD_GATEWAY_PINS['https://156.240.236.16:8444'] || OFFICIAL_CLOUD_GATEWAY_PINS['https://156.240.236.16:8443'] || ''
            });
        }
    } else {
        candidateSpecs.push({ baseUrl: cleanServer, pin: tlsFingerprintSha256 });
    }

    let lastNetErr = null;
    for (const { baseUrl, pin } of candidateSpecs) {
        try {
            const resp = await postCloudJson(
                `${baseUrl}/api/releases/auth`,
                { username: cleanUser, password: rawPass },
                { tlsFingerprintSha256: pin, timeoutMs }
            );
            if (resp.status === 404 && baseUrl !== cleanServer) {
                // Single-port gateway without dedicated updateServer
                const singleResp = await postCloudJson(
                    `${cleanServer}/api/releases/auth`,
                    { username: cleanUser, password: rawPass },
                    { tlsFingerprintSha256, timeoutMs }
                );
                if (singleResp.status === 200 && singleResp.json?.ok && singleResp.json?.updateToken) {
                    return {
                        ok: true,
                        baseUrl: cleanServer,
                        tlsFingerprintSha256,
                        updateToken: String(singleResp.json.updateToken),
                        expiresAt: singleResp.json.expiresAt || null,
                        user: singleResp.json.user || { username: cleanUser }
                    };
                }
                continue;
            }
            if (resp.status === 200 && resp.json?.ok && resp.json?.updateToken) {
                return {
                    ok: true,
                    baseUrl,
                    tlsFingerprintSha256: pin,
                    updateToken: String(resp.json.updateToken),
                    expiresAt: resp.json.expiresAt || null,
                    user: resp.json.user || { username: cleanUser }
                };
            }
            const errMsg = resp.json?.error
                || (resp.status === 401
                    ? '账号或密码错误，无法检查或下载更新。'
                    : `更新认证失败 (HTTP ${resp.status || 0})`);
            throw Object.assign(new Error(errMsg), {
                status: resp.status || 401,
                code: resp.json?.code || (resp.status === 401 ? 'invalid_credentials' : 'update_auth_failed'),
                authRejected: true
            });
        } catch (err) {
            if (err?.authRejected || err?.code === 'ERR_TLS_PIN_MISMATCH' || err?.code === 'ERR_INVALID_TLS_FINGERPRINT') {
                throw err;
            }
            lastNetErr = err;
        }
    }
    throw Object.assign(
        new Error(`无法连接更新服务器：${lastNetErr?.message || '网络不可达'}`),
        { status: 502, code: 'update_unreachable', cause: lastNetErr }
    );
}

function fetchCloudJson(urlString, { tlsFingerprintSha256 = '', timeoutMs = 8_000, auth = null } = {}) {
    return new Promise((resolve, reject) => {
        let parsed;
        try {
            parsed = new URL(urlString);
        } catch (err) {
            reject(err);
            return;
        }
        const effectiveTimeoutMs = Math.max(100, Number(timeoutMs) || 8_000);
        const { opts, transport } = buildTlsRequestOptions(parsed, {
            tlsFingerprintSha256,
            method: 'GET',
            timeoutMs: effectiveTimeoutMs,
            headers: buildAuthHeaders(auth)
        });
        let settled = false;
        let hardTimer = null;
        const finish = (fn, val) => {
            if (settled) return;
            settled = true;
            if (hardTimer) {
                clearTimeout(hardTimer);
                hardTimer = null;
            }
            fn(val);
        };
        const req = transport.request(opts, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try { json = JSON.parse(text); } catch {}
                finish(resolve, { status: res.statusCode || 0, json, text });
            });
            res.on('error', (err) => finish(reject, err));
        });
        const triggerTimeout = () => {
            const toErr = Object.assign(new Error('连接云端更新服务器超时'), {
                code: 'ETIMEDOUT',
                stage: 'updater-fetch',
                timeoutMs: effectiveTimeoutMs
            });
            try { req.destroy(toErr); } catch {}
            finish(reject, toErr);
        };
        hardTimer = setTimeout(triggerTimeout, effectiveTimeoutMs + 50);
        hardTimer.unref?.();
        req.on('timeout', triggerTimeout);
        req.on('error', (err) => finish(reject, err));
        req.end();
    });
}

function computeFileSha256(filePath) {
    return new Promise((resolve, reject) => {
        const hash = crypto.createHash('sha256');
        const stream = fs.createReadStream(filePath);
        stream.on('data', (chunk) => hash.update(chunk));
        stream.on('end', () => resolve(hash.digest('hex')));
        stream.on('error', reject);
    });
}

function parseContentRange(header) {
    const raw = String(header || '').trim();
    if (!raw) return null;
    const rangeMatch = raw.match(/^bytes\s+(\d+)-(\d+)\/(\d+|\*)$/i);
    if (rangeMatch) {
        return {
            unsatisfied: false,
            start: Number.parseInt(rangeMatch[1], 10),
            end: Number.parseInt(rangeMatch[2], 10),
            total: rangeMatch[3] === '*' ? null : Number.parseInt(rangeMatch[3], 10)
        };
    }
    const starMatch = raw.match(/^bytes\s+\*\/(\d+)$/i);
    if (starMatch) {
        return {
            unsatisfied: true,
            start: null,
            end: null,
            total: Number.parseInt(starMatch[1], 10)
        };
    }
    return null;
}

function isRetriableDownloadError(err) {
    if (!err) return false;
    const status = Number(err.status);
    if (
        Number.isInteger(status)
        && status >= 400
        && status < 500
        && status !== 408
        && status !== 416
        && status !== 429
    ) {
        return false;
    }
    const code = String(err.code || '').toUpperCase();
    if (
        code === 'ESTALL'
        || code === 'ETIMEDOUT'
        || code === 'ECONNRESET'
        || code === 'EPIPE'
        || code === 'ECONNREFUSED'
        || code === 'ECONNABORTED'
        || code === 'EAI_AGAIN'
        || code === 'ENETUNREACH'
        || code === 'EHOSTUNREACH'
        || code === 'ERR_STREAM_PREMATURE_CLOSE'
        || code === 'ERANGE_MISMATCH'
        || code === 'ERANGE_416'
        || code === 'EHTTP_5XX'
    ) {
        return true;
    }
    const msg = String(err.message || '').toLowerCase();
    return (
        msg.includes('socket hang up')
        || msg.includes('premature close')
        || msg.includes('aborted')
        || msg.includes('econnreset')
        || msg.includes('etimedout')
    );
}

function isConnectFailureError(err) {
    if (!err) return false;
    const code = String(err.code || '').toUpperCase();
    return code === 'ETIMEDOUT' || code === 'ECONNREFUSED' || code === 'EHOSTUNREACH' || code === 'ENETUNREACH';
}

function closeWriteStreamCleanly(out) {
    return new Promise((resolve) => {
        if (!out || out.closed) {
            resolve();
            return;
        }
        let done = false;
        const finish = () => {
            if (done) return;
            done = true;
            clearTimeout(guard);
            resolve();
        };
        const guard = setTimeout(() => {
            try { out.destroy(); } catch {}
            finish();
        }, 1000);
        guard.unref?.();
        out.once('close', finish);
        out.once('finish', finish);
        out.once('error', finish);
        try {
            if (!out.writableEnded) {
                out.end();
            }
        } catch {
            finish();
        }
    });
}

function downloadSingleAttempt(urlString, partPath, {
    tlsFingerprintSha256 = '',
    auth = null,
    existingSize = 0,
    expectedSize = 0,
    etag = '',
    connectTimeoutMs = 12_000,
    stallTimeoutMs = 15_000,
    onProgress = null,
    registerAbort = null
} = {}) {
    return new Promise((resolve, reject) => {
        let parsed;
        try {
            parsed = new URL(urlString);
        } catch (err) {
            reject(err);
            return;
        }

        const headers = {
            Accept: 'application/octet-stream',
            ...buildAuthHeaders(auth)
        };
        if (existingSize > 0) {
            headers.Range = `bytes=${existingSize}-`;
            if (etag) {
                headers['If-Range'] = etag;
            }
        }

        const { opts, transport } = buildTlsRequestOptions(parsed, {
            tlsFingerprintSha256,
            method: 'GET',
            timeoutMs: 0,
            headers
        });
        delete opts.timeout;

        let settled = false;
        let out = null;
        let activeRes = null;
        let connectTimer = null;
        let stallTimer = null;

        const clearTimers = () => {
            if (connectTimer) {
                clearTimeout(connectTimer);
                connectTimer = null;
            }
            if (stallTimer) {
                clearTimeout(stallTimer);
                stallTimer = null;
            }
        };

        const cleanupHook = () => {
            if (typeof registerAbort === 'function') {
                registerAbort(null);
            }
        };

        const fail = (err, { unlinkPart = false } = {}) => {
            if (settled) return;
            settled = true;
            clearTimers();
            cleanupHook();
            try { activeRes?.destroy(); } catch {}
            try { req.destroy(); } catch {}
            const streamToClose = out;
            out = null;
            void closeWriteStreamCleanly(streamToClose).then(() => {
                if (unlinkPart) {
                    try { fs.rmSync(partPath, { force: true }); } catch {}
                }
                reject(err);
            });
        };

        const resetStallTimer = () => {
            if (stallTimer) clearTimeout(stallTimer);
            if (stallTimeoutMs > 0) {
                stallTimer = setTimeout(() => {
                    fail(Object.assign(new Error('下载断流超时，将自动断点续传'), { code: 'ESTALL', reason: 'watchdog' }));
                }, stallTimeoutMs);
                stallTimer.unref?.();
            }
        };

        const req = transport.request(opts, (res) => {
            activeRes = res;
            if (connectTimer) {
                clearTimeout(connectTimer);
                connectTimer = null;
            }
            if (settled) {
                try { res.destroy(); } catch {}
                return;
            }

            const status = res.statusCode || 0;
            const respEtag = typeof res.headers.etag === 'string' ? res.headers.etag.trim() : '';

            if (status === 416) {
                const parsedCr = parseContentRange(res.headers['content-range']);
                res.resume();
                clearTimers();
                cleanupHook();
                if (parsedCr && parsedCr.total && existingSize === parsedCr.total) {
                    settled = true;
                    resolve({
                        completed: true,
                        size: existingSize,
                        total: parsedCr.total,
                        etag: respEtag || etag,
                        resumed: true
                    });
                    return;
                }
                fail(Object.assign(new Error('服务器返回 416 Range Not Satisfiable，将重新下载'), {
                    code: 'ERANGE_416',
                    resetPart: true
                }), { unlinkPart: true });
                return;
            }

            if (status !== 200 && status !== 206) {
                const chunks = [];
                res.on('data', (c) => {
                    if (chunks.length < 16) chunks.push(c);
                });
                res.on('end', () => {
                    const body = Buffer.concat(chunks).toString('utf8').slice(0, 300);
                    let parsedMsg = '';
                    let parsedCode = '';
                    try {
                        const parsedJson = JSON.parse(body);
                        if (parsedJson && typeof parsedJson.error === 'string') parsedMsg = parsedJson.error;
                        if (parsedJson && typeof parsedJson.code === 'string') parsedCode = parsedJson.code;
                    } catch {}
                    const err = status === 401
                        ? Object.assign(
                            new Error(parsedMsg || '未登录或认证会话已失效，请先登录账号后再下载更新。'),
                            { status: 401, code: 'update_auth_required' }
                        )
                        : status === 403
                            ? Object.assign(
                                new Error(parsedMsg || '当前账号无权下载该版本更新包。'),
                                { status: 403, code: parsedCode || 'update_auth_forbidden' }
                            )
                            : Object.assign(
                                new Error(`下载更新包失败 (HTTP ${status}): ${parsedMsg || body || 'Server Error'}`),
                                { status }
                            );
                    if (status >= 500 && status <= 599) {
                        err.code = 'EHTTP_5XX';
                    }
                    fail(err);
                });
                res.on('error', (err) => fail(err));
                return;
            }

            let baseOffset = 0;
            let total = expectedSize > 0 ? expectedSize : null;
            let expectedBodyLen = null;
            let flags = 'w';

            if (status === 206) {
                const cr = parseContentRange(res.headers['content-range']);
                if (
                    !cr
                    || cr.unsatisfied
                    || cr.start !== existingSize
                    || (expectedSize > 0 && cr.total !== null && cr.total !== expectedSize)
                ) {
                    fail(Object.assign(new Error('服务器返回的 Content-Range 与本地断点不匹配，将重新下载'), {
                        code: 'ERANGE_MISMATCH',
                        resetPart: true
                    }), { unlinkPart: true });
                    return;
                }
                baseOffset = existingSize;
                flags = 'a';
                if (cr.total !== null && cr.total > 0) {
                    total = cr.total;
                }
                expectedBodyLen = cr.end - cr.start + 1;
            } else {
                const contentLen = Number(res.headers['content-length'] || 0);
                if (Number.isFinite(contentLen) && contentLen > 0) {
                    total = contentLen;
                    expectedBodyLen = contentLen;
                }
                baseOffset = 0;
                flags = 'w';
            }

            let received = baseOffset;
            let appendedBytes = 0;
            out = fs.createWriteStream(partPath, { flags, mode: 0o600 });
            out.on('error', (err) => fail(err));
            res.on('error', (err) => fail(err));
            res.on('aborted', () => {
                fail(Object.assign(new Error('下载连接被远端中止'), { code: 'ERR_STREAM_PREMATURE_CLOSE' }));
            });
            res.on('close', () => {
                if (!settled && !res.complete) {
                    fail(Object.assign(new Error('下载连接提前关闭'), { code: 'ERR_STREAM_PREMATURE_CLOSE' }));
                }
            });

            if (onProgress && baseOffset > 0) {
                onProgress({ received, total });
            }
            resetStallTimer();

            res.on('data', (chunk) => {
                if (settled) return;
                resetStallTimer();
                received += chunk.length;
                appendedBytes += chunk.length;
                if (onProgress) onProgress({ received, total });
                if (!out.write(chunk)) {
                    res.pause();
                    out.once('drain', () => {
                        if (!settled) res.resume();
                    });
                }
            });

            res.on('end', () => {
                if (settled) return;
                clearTimers();
                cleanupHook();
                const streamToClose = out;
                out = null;
                void closeWriteStreamCleanly(streamToClose).then(() => {
                    if (settled) return;
                    const incompleteByFlag = res.complete === false;
                    const incompleteByBody = expectedBodyLen !== null && appendedBytes < expectedBodyLen;
                    const incompleteByTotal = total !== null && received < total;
                    if (incompleteByFlag || incompleteByBody || incompleteByTotal) {
                        settled = true;
                        reject(Object.assign(new Error(`下载提前结束（已收到 ${received}/${total ?? '?'} 字节）`), {
                            code: 'ERR_STREAM_PREMATURE_CLOSE'
                        }));
                        return;
                    }
                    settled = true;
                    resolve({
                        completed: true,
                        size: received,
                        total: total || received,
                        etag: respEtag || etag,
                        resumed: status === 206
                    });
                });
            });
        });

        if (typeof registerAbort === 'function') {
            registerAbort((reason = 'manual-abort') => {
                fail(Object.assign(new Error(`下载连接已重置 (${reason})`), { code: 'ESTALL', reason }));
            });
        }

        if (connectTimeoutMs > 0) {
            connectTimer = setTimeout(() => {
                fail(Object.assign(new Error('连接更新服务器超时'), { code: 'ETIMEDOUT' }));
            }, connectTimeoutMs);
            connectTimer.unref?.();
        }

        req.on('error', (err) => fail(err));
        req.end();
    });
}

async function downloadCloudFileResumable(urlString, partPath, {
    tlsFingerprintSha256 = '',
    auth = null,
    expectedSize = 0,
    expectedSha256 = '',
    knockToken = '',
    connectTimeoutMs = 12_000,
    stallTimeoutMs = 15_000,
    maxResumeAttempts = 8,
    resumeRetryDelayMs = 600,
    onProgress = null,
    registerAbort = null
} = {}) {
    let capturedEtag = '';
    let shaRetryDone = false;
    let knownTotal = expectedSize > 0 ? expectedSize : null;

    while (true) {
        let resumeCount = 0;
        let usedResume = false;

        while (true) {
            let existingSize = 0;
            try {
                if (fs.existsSync(partPath)) {
                    const st = fs.statSync(partPath);
                    existingSize = st.isFile() ? st.size : 0;
                }
            } catch {
                existingSize = 0;
            }

            if (expectedSize > 0 && existingSize > expectedSize) {
                try { fs.rmSync(partPath, { force: true }); } catch {}
                existingSize = 0;
                capturedEtag = '';
            }

            if (expectedSize > 0 && existingSize === expectedSize) {
                usedResume = true;
                if (onProgress) onProgress({ received: existingSize, total: expectedSize });
                break;
            }

            if (existingSize > 0) {
                usedResume = true;
            }

            try {
                const attemptRes = await downloadSingleAttempt(urlString, partPath, {
                    tlsFingerprintSha256,
                    auth,
                    existingSize,
                    expectedSize,
                    etag: capturedEtag,
                    connectTimeoutMs,
                    stallTimeoutMs,
                    onProgress,
                    registerAbort
                });
                if (attemptRes.etag) capturedEtag = attemptRes.etag;
                if (attemptRes.total) knownTotal = attemptRes.total;
                if (attemptRes.resumed) usedResume = true;
                break;
            } catch (err) {
                if (err?.resetPart) {
                    capturedEtag = '';
                }
                if (!isRetriableDownloadError(err)) {
                    throw err;
                }

                resumeCount += 1;
                if (resumeCount > maxResumeAttempts) {
                    throw new Error(`下载中断且已超过最大断点续传次数 (${maxResumeAttempts} 次)：${err?.message || err}`);
                }

                let diskSize = 0;
                try {
                    if (fs.existsSync(partPath)) {
                        const st = fs.statSync(partPath);
                        diskSize = st.isFile() ? st.size : 0;
                    }
                } catch {
                    diskSize = 0;
                }

                const totalForPct = knownTotal || (expectedSize > 0 ? expectedSize : null);
                const pct = totalForPct && totalForPct > 0
                    ? Math.min(99, Math.floor((diskSize / totalForPct) * 100))
                    : 0;
                if (onProgress) {
                    onProgress({
                        received: diskSize,
                        total: totalForPct,
                        message: `下载中断，正在断点续传（已下 ${pct}%，第 ${resumeCount}/${maxResumeAttempts} 次）…`
                    });
                }

                if (knockToken && isConnectFailureError(err)) {
                    const parsedToken = decodeKnockToken(knockToken);
                    if (parsedToken) {
                        try {
                            await sendCloudKnockSequence({
                                host: parsedToken.host,
                                ports: parsedToken.ports,
                                secret: parsedToken.secret,
                                delayMs: 100
                            });
                            await new Promise((r) => setTimeout(r, 200));
                        } catch {
                            // Best-effort re-knock before resuming
                        }
                    }
                }

                const isManualNudge = err?.code === 'ESTALL' && err?.reason === 'manual-nudge-stall';
                const delayMs = isManualNudge
                    ? Math.min(100, resumeRetryDelayMs)
                    : Math.min(4000, resumeRetryDelayMs * resumeCount);
                if (delayMs > 0) {
                    await new Promise((r) => setTimeout(r, delayMs));
                }
            }
        }

        const actualSize = fs.statSync(partPath).size;
        const actualSha256 = await computeFileSha256(partPath);
        const cleanExpectedSha = String(expectedSha256 || '').trim().toLowerCase();

        if (cleanExpectedSha && actualSha256.toLowerCase() !== cleanExpectedSha) {
            try { fs.rmSync(partPath, { force: true }); } catch {}
            capturedEtag = '';
            if (usedResume && !shaRetryDone) {
                shaRetryDone = true;
                if (onProgress) {
                    onProgress({
                        received: 0,
                        total: expectedSize || knownTotal || null,
                        message: '续传文件校验不一致，正在重新完整下载…'
                    });
                }
                continue;
            }
            throw new Error(`安装包 SHA-256 校验失败（期望 ${cleanExpectedSha.slice(0, 12)}…，实际 ${actualSha256.slice(0, 12)}…）`);
        }

        return {
            filePath: partPath,
            size: actualSize,
            sha256: actualSha256
        };
    }
}

function selectAssetFromRelease(release, platformKey) {
    if (!release || typeof release !== 'object') return null;
    const platforms = release.platforms && typeof release.platforms === 'object' ? release.platforms : null;
    if (!platforms) return null;
    const direct = platforms[platformKey] || platforms.universal || platforms['macos-universal'];
    if (direct && direct.downloadPath) return direct;
    // Fallback: match platform prefix (e.g. macos-*)
    const prefix = platformKey.split('-')[0];
    for (const [key, val] of Object.entries(platforms)) {
        if (val && val.downloadPath && key.startsWith(prefix)) return val;
    }
    const first = Object.values(platforms).find((val) => val && val.downloadPath);
    return first || null;
}

function isWritableDirectory(dirPath) {
    try {
        fs.accessSync(dirPath, fs.constants.W_OK);
        return true;
    } catch {
        return false;
    }
}

function normalizePatchEntry(rawPath) {
    let p = String(rawPath || '').replace(/\r$/, '').trim();
    const isDir = p.endsWith('/');
    while (p.startsWith('./')) p = p.slice(2);
    p = p.replace(/\/+$/, '');
    return { p, isDir };
}

function matchCameraInjectModule(rel) {
    const hit = CAMERA_INJECT_REL_RE.exec(String(rel || ''));
    if (!hit) return null;
    if (!CAMERA_INJECT_MODULE_RE.test(hit[2])) return null;
    return { prefix: hit[1], name: hit[2] };
}

function listCameraInjectModules(dir) {
    try {
        return fs.readdirSync(dir, { withFileTypes: true })
            .filter((ent) => ent.isFile() && CAMERA_INJECT_MODULE_RE.test(ent.name))
            .map((ent) => ent.name)
            .sort();
    } catch {
        return [];
    }
}

function copyCameraModule(srcAbs, dstAbs) {
    const tmpAbs = `${dstAbs}.cam.${process.pid}.${Date.now()}`;
    fs.copyFileSync(srcAbs, tmpAbs);
    fs.renameSync(tmpAbs, dstAbs);
}

/**
 * 把共享副本里的模块字节同步进某个别名目录（软链失败或已是真实目录时的兜底）。
 * 永远不写 sources.json：用户数据只认 canonical 目录里那一份。
 */
function mirrorCameraModulesIntoDir(canonicalDir, aliasDir, warnings) {
    let copied = 0;
    for (const name of listCameraInjectModules(canonicalDir)) {
        const srcAbs = path.join(canonicalDir, name);
        const dstAbs = path.join(aliasDir, name);
        try {
            const srcBuf = fs.readFileSync(srcAbs);
            const dstStat = fs.lstatSync(dstAbs, { throwIfNoEntry: false });
            if (dstStat && dstStat.isFile()) {
                const dstBuf = fs.readFileSync(dstAbs);
                if (dstBuf.equals(srcBuf)) continue;
            }
            fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
            copyCameraModule(srcAbs, dstAbs);
            copied += 1;
        } catch (err) {
            warnings.push(`camera 模块别名同步失败：${dstAbs} (${err?.message || err})`);
        }
    }
    // 旧目录里可能存在用户已配置的 sources.json：迁入 canonical（绝不覆盖已存在的 store）
    const legacyStore = path.join(aliasDir, CAMERA_INJECT_STORE_FILE);
    const canonicalStore = path.join(canonicalDir, CAMERA_INJECT_STORE_FILE);
    try {
        const legacyStat = fs.lstatSync(legacyStore, { throwIfNoEntry: false });
        if (legacyStat && legacyStat.isFile() && !fs.existsSync(canonicalStore)) {
            fs.copyFileSync(legacyStore, `${canonicalStore}.migrating`);
            fs.renameSync(`${canonicalStore}.migrating`, canonicalStore);
            copied += 1;
        }
    } catch (err) {
        warnings.push(`camera sources.json 迁移失败：${legacyStore} (${err?.message || err})`);
    }
    return copied;
}

/**
 * 让某个候选路径目录成为 canonical 的软链别名；失败或已存在真实目录时退化为字节复制。
 * @returns {'symlink'|'relinked'|'copy'|'skipped'}
 */
function ensureCameraInjectAlias(aliasDir, linkTarget, canonicalDir, warnings) {
    const lstat = fs.lstatSync(aliasDir, { throwIfNoEntry: false });
    if (lstat && lstat.isSymbolicLink()) {
        let current = '';
        try {
            current = fs.readlinkSync(aliasDir);
        } catch {
            current = '';
        }
        if (current === linkTarget) return 'symlink';
        try {
            fs.unlinkSync(aliasDir);
            fs.symlinkSync(linkTarget, aliasDir, 'dir');
            return 'relinked';
        } catch (err) {
            warnings.push(`camera 软链重建失败：${aliasDir} (${err?.message || err})`);
        }
    } else if (lstat && !lstat.isDirectory()) {
        warnings.push(`camera 别名目标已被非目录占用，跳过：${aliasDir}`);
        return 'skipped';
    } else if (!lstat) {
        try {
            fs.mkdirSync(path.dirname(aliasDir), { recursive: true });
            fs.symlinkSync(linkTarget, aliasDir, 'dir');
            return 'symlink';
        } catch (err) {
            warnings.push(`camera 软链创建失败，退化为复制：${aliasDir} (${err?.message || err})`);
        }
    }
    try {
        fs.mkdirSync(aliasDir, { recursive: true });
    } catch (err) {
        warnings.push(`camera 别名目录不可用：${aliasDir} (${err?.message || err})`);
        return 'skipped';
    }
    return mirrorCameraModulesIntoDir(canonicalDir, aliasDir, warnings) > 0 ? 'copy' : 'skipped';
}

/**
 * 补丁落地后的摄像头模块布局归一：
 *   - 模块字节统一收拢到 <suite>/shared/camera-inject/（唯一真实副本）；
 *   - <suite>/camera/inject 与 <resources>/camera/inject 建成指向它的软链别名，
 *     这样新老 server.mjs / profile.js 的任一候选路径都解析到同一份模块与同一份 sources.json。
 * 失败只会记 warning，不打断已经成功的补丁安装。
 */
export function normalizeCameraInjectLayout(suiteDir, appliedFiles = []) {
    const result = { canonical: [], aliases: [], warnings: [] };
    const modules = new Map();
    for (const rel of appliedFiles) {
        const hit = matchCameraInjectModule(rel);
        if (hit) modules.set(hit.name, hit.prefix);
    }
    if (modules.size === 0) return result;

    const canonicalDir = path.join(suiteDir, CAMERA_INJECT_CANONICAL_DIR);
    try {
        fs.mkdirSync(canonicalDir, { recursive: true });
    } catch (err) {
        result.warnings.push(`camera canonical 目录不可用：${canonicalDir} (${err?.message || err})`);
        return result;
    }

    for (const [name, prefix] of modules) {
        const srcAbs = path.join(suiteDir, prefix, name);
        const dstAbs = path.join(canonicalDir, name);
        if (!fs.existsSync(srcAbs)) continue;
        try {
            // 补丁内容永远比 canonical 里的旧副本新，直接盖写
            copyCameraModule(srcAbs, dstAbs);
            result.canonical.push(`${CAMERA_INJECT_CANONICAL_DIR}/${name}`);
        } catch (err) {
            result.warnings.push(`camera 模块归一失败：${srcAbs} -> ${dstAbs} (${err?.message || err})`);
        }
    }

    // 1) <app>/Contents/Resources/resources/suite/camera/inject -> ../shared/camera-inject
    const suiteAlias = path.join(suiteDir, CAMERA_INJECT_LEGACY_DIR);
    result.aliases.push({
        path: suiteAlias,
        mode: ensureCameraInjectAlias(suiteAlias, `..${path.sep}${CAMERA_INJECT_CANONICAL_DIR}`, canonicalDir, result.warnings)
    });

    // 2) <app>/Contents/Resources/resources/camera/inject -> ../suite/shared/camera-inject
    //    仅当 suiteDir 形如 .../resources/suite 时才尝试（老版本 server.mjs 的 ../../camera/inject）
    if (path.basename(suiteDir) === 'suite') {
        const resourcesDir = path.dirname(suiteDir);
        if (resourcesDir && resourcesDir !== path.dirname(resourcesDir)) {
            const outerAlias = path.join(resourcesDir, CAMERA_INJECT_LEGACY_DIR);
            result.aliases.push({
                path: outerAlias,
                mode: ensureCameraInjectAlias(outerAlias, `..${path.sep}suite${path.sep}${CAMERA_INJECT_CANONICAL_DIR}`, canonicalDir, result.warnings)
            });
        }
    }

    return result;
}

export function validateAndApplyAppPatch(tarGzPath, rawSuiteDir) {
    const suiteDir = path.resolve(String(rawSuiteDir));
    const suiteLexPrefix = suiteDir === path.sep ? path.sep : `${suiteDir}${path.sep}`;
    const listing = execFileSync('tar', ['-tzvf', tarGzPath], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
    const lines = listing.split('\n').filter(Boolean);
    if (lines.length === 0) {
        throw new Error('热更新补丁包为空');
    }

    const expectedFiles = [];
    let cameraInject = { canonical: [], aliases: [], warnings: [] };
    for (const line of lines) {
        const typeChar = line[0];
        if (typeChar === 'l' || typeChar === 'h') {
            throw new Error(`安全拒绝：补丁包不允许包含软链/硬链 (${line.slice(0, 120)})`);
        }
        // Parse tar -tzvf path (after 5th/8th whitespace token — safer: re-list with -tzf)
    }

    const names = execFileSync('tar', ['-tzf', tarGzPath], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);

    for (const raw of names) {
        if (raw.includes('\0') || raw.includes('\\') || raw.startsWith('/')) {
            throw new Error(`安全拒绝：非法补丁路径 ${raw}`);
        }
        const { p, isDir } = normalizePatchEntry(raw);
        if (!p || p === '.') continue;
        const segments = p.split('/');
        if (segments.some((seg) => seg === '..')) {
            throw new Error(`安全拒绝：路径穿越 ${raw}`);
        }
        if (PROTECTED_PATCH_PATHS.has(p) || path.posix.basename(p).startsWith('.env')) {
            continue;
        }
        const allowed = ALLOWED_PATCH_PREFIXES.some(
            (prefix) => p === prefix.slice(0, -1) || p.startsWith(prefix) || (isDir && prefix.startsWith(`${p}/`))
        );
        if (!allowed) {
            throw new Error(`安全拒绝：补丁包含非白名单路径 ${p}`);
        }
        if (!isDir) expectedFiles.push(p);
    }

    const stageDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-app-patch-'));
    const backupDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-app-patch-bak-'));
    try {
        execFileSync('tar', ['-xzf', tarGzPath, '-C', stageDir], { stdio: 'pipe' });

        // Validate required desktop/package.json manifest exists and parses as valid JSON with valid semver
        if (!expectedFiles.includes('desktop/package.json')) {
            throw new Error('安全拒绝：热更新补丁缺少必需的 desktop/package.json 清单');
        }
        const stagedPkgPath = path.join(stageDir, 'desktop', 'package.json');
        if (!fs.existsSync(stagedPkgPath) || !fs.lstatSync(stagedPkgPath).isFile()) {
            throw new Error('安全拒绝：热更新补丁缺少有效的 desktop/package.json 文件');
        }
        let parsedPkg;
        try {
            parsedPkg = JSON.parse(fs.readFileSync(stagedPkgPath, 'utf8'));
        } catch (err) {
            throw new Error(`安全拒绝：补丁内 desktop/package.json JSON 格式无效 (${err?.message || err})`);
        }
        if (!parsedPkg || typeof parsedPkg !== 'object' || Array.isArray(parsedPkg)) {
            throw new Error('安全拒绝：补丁内 desktop/package.json 必须为 JSON 对象');
        }
        const pkgVer = String(parsedPkg.version || '').trim().replace(/^v/i, '');
        if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(pkgVer)) {
            throw new Error(`安全拒绝：补丁内 desktop/package.json 版本号非法 (${String(parsedPkg.version || '')})`);
        }

        // Preflight syntax check every staged .mjs file before mutating live bundle
        for (const rel of expectedFiles) {
            if (!rel.endsWith('.mjs')) continue;
            const stagedAbs = path.join(stageDir, rel);
            if (!fs.existsSync(stagedAbs)) continue;
            execFileSync(process.execPath, ['--check', stagedAbs], { stdio: 'pipe' });
        }

        // Preflight static relative-import completeness check (staged + existing suiteDir)
        // so a patch missing a newly imported module (e.g. desktop/camera-fingerprint.mjs)
        // is rejected cleanly before mutating the live app bundle.
        const staticImportRe = /(?:^|\n)\s*import\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]/g;
        const missingImports = [];
        for (const rel of expectedFiles) {
            if (!rel.startsWith('desktop/') || !rel.endsWith('.mjs')) continue;
            const stagedAbs = path.join(stageDir, rel);
            if (!fs.existsSync(stagedAbs)) continue;
            const srcText = fs.readFileSync(stagedAbs, 'utf8');
            let m;
            while ((m = staticImportRe.exec(srcText)) !== null) {
                const spec = m[1];
                const resolvedInStage = path.resolve(path.dirname(stagedAbs), spec);
                const relFromStage = path.relative(stageDir, resolvedInStage).replace(/\\/g, '/');
                if (!relFromStage.startsWith('desktop/') && !relFromStage.startsWith('src/') && !relFromStage.startsWith('shared/')) {
                    continue;
                }
                const resolvedInLive = path.resolve(suiteDir, relFromStage);
                if (!fs.existsSync(resolvedInStage) && !fs.existsSync(resolvedInLive)) {
                    missingImports.push(`${rel} -> ${spec} (missing ${relFromStage})`);
                }
            }
        }
        if (missingImports.length > 0) {
            throw new Error(`安全拒绝：补丁存在缺失的静态依赖模块（${missingImports.slice(0, 3).join('; ')}）`);
        }

        // Apply files atomically into suiteDir with full backup & rollback on mid-apply fault,
        // never overwriting desktop/cloud-defaults.json or .env* and strictly preventing symlink escape
        const suiteRootReal = fs.realpathSync(suiteDir);
        const isWithinSuiteReal = (candidateReal) => (
            candidateReal === suiteRootReal || candidateReal.startsWith(suiteRootReal + path.sep)
        );
        const verifyExistingPrefixWithinSuite = (absTarget, relLabel) => {
            let probe = absTarget;
            while (probe && probe !== path.dirname(probe)) {
                const st = fs.lstatSync(probe, { throwIfNoEntry: false });
                if (st) {
                    let probeReal;
                    try {
                        probeReal = fs.realpathSync(probe);
                    } catch {
                        throw new Error(`安全拒绝：目标路径包含悬空或循环软链接 (${relLabel})`);
                    }
                    if (!isWithinSuiteReal(probeReal)) {
                        throw new Error(`安全拒绝：目标路径软链接越界 (${relLabel})`);
                    }
                    return probeReal;
                }
                probe = path.dirname(probe);
            }
            throw new Error(`安全拒绝：无法校验目标祖先路径 (${relLabel})`);
        };
        const assertPatchTargetWithinSuiteReal = (rel) => {
            const segs = rel.split('/').filter(Boolean);
            let curLex = suiteDir;
            let parentReal = suiteRootReal;
            for (let i = 0; i < segs.length; i += 1) {
                const seg = segs[i];
                curLex = path.join(curLex, seg);
                const st = fs.lstatSync(curLex, { throwIfNoEntry: false });
                if (!st) {
                    const projected = path.resolve(parentReal, ...segs.slice(i));
                    if (!isWithinSuiteReal(projected)) {
                        throw new Error(`安全拒绝：目标路径越界 (${rel})`);
                    }
                    return;
                }
                if (st.isSymbolicLink()) {
                    const linkRaw = fs.readlinkSync(curLex);
                    const lexResolved = path.resolve(parentReal, linkRaw);
                    if (!isWithinSuiteReal(lexResolved)) {
                        throw new Error(`安全拒绝：目标路径软链接越界 (${rel})`);
                    }
                    let realResolved = null;
                    try {
                        realResolved = fs.realpathSync(curLex);
                    } catch (err) {
                        if (err?.code !== 'ENOENT') {
                            throw new Error(`安全拒绝：目标路径软链接非法 (${rel})`);
                        }
                        // Dangling intra-suite symlink: ensure its deepest existing ancestor stays inside suiteRootReal
                        verifyExistingPrefixWithinSuite(lexResolved, rel);
                        realResolved = lexResolved;
                    }
                    if (!isWithinSuiteReal(realResolved)) {
                        throw new Error(`安全拒绝：目标路径软链接越界 (${rel})`);
                    }
                    parentReal = realResolved;
                } else {
                    const realCur = fs.realpathSync(curLex);
                    if (!isWithinSuiteReal(realCur)) {
                        throw new Error(`安全拒绝：目标真实路径越界 (${rel})`);
                    }
                    parentReal = realCur;
                }
            }
        };

        const appliedRecords = [];
        const createdParentDirs = [];
        const createdParentDirSet = new Set();
        const ensureParentDirsTracked = (parentDirAbs) => {
            const missingChain = [];
            let cur = parentDirAbs;
            while (cur && cur !== suiteDir && cur !== path.dirname(cur)) {
                const st = fs.lstatSync(cur, { throwIfNoEntry: false });
                if (st) {
                    if (st.isSymbolicLink() && !fs.existsSync(cur)) {
                        // Dangling intra-suite directory symlink already verified within suiteRootReal
                        const targetInside = path.resolve(fs.realpathSync(path.dirname(cur)), fs.readlinkSync(cur));
                        if (!isWithinSuiteReal(targetInside)) {
                            throw new Error(`安全拒绝：目标父目录软链接越界 (${cur})`);
                        }
                        ensureParentDirsTracked(targetInside);
                    }
                    break;
                }
                missingChain.push(cur);
                cur = path.dirname(cur);
            }
            for (let k = missingChain.length - 1; k >= 0; k -= 1) {
                const dirToMake = missingChain[k];
                fs.mkdirSync(dirToMake);
                if (!createdParentDirSet.has(dirToMake)) {
                    createdParentDirSet.add(dirToMake);
                    createdParentDirs.push(dirToMake);
                }
            }
        };
        let pendingTmpDst = null;
        try {
            for (let idx = 0; idx < expectedFiles.length; idx += 1) {
                const rel = expectedFiles[idx];
                if (PROTECTED_PATCH_PATHS.has(rel)) continue;
                const srcAbs = path.join(stageDir, rel);
                const dstAbs = path.resolve(suiteDir, rel);
                if (!dstAbs.startsWith(suiteLexPrefix)) {
                    throw new Error(`越界目标路径: ${rel}`);
                }
                if (!fs.existsSync(srcAbs) || !fs.lstatSync(srcAbs).isFile()) continue;
                assertPatchTargetWithinSuiteReal(rel);
                const dstStat = fs.lstatSync(dstAbs, { throwIfNoEntry: false });
                if (dstStat && dstStat.isDirectory()) {
                    throw new Error(`目标路径与现有目录冲突: ${rel}`);
                }
                let backupPath = null;
                let wasSymlink = false;
                let symlinkTarget = null;
                if (dstStat && dstStat.isSymbolicLink()) {
                    wasSymlink = true;
                    symlinkTarget = fs.readlinkSync(dstAbs);
                } else if (dstStat && dstStat.isFile()) {
                    backupPath = path.join(backupDir, `bak-${idx}`);
                    fs.copyFileSync(dstAbs, backupPath);
                }
                ensureParentDirsTracked(path.dirname(dstAbs));
                const parentDirReal = fs.realpathSync(path.dirname(dstAbs));
                if (!isWithinSuiteReal(parentDirReal)) {
                    throw new Error(`安全拒绝：父目录真实路径越界 (${rel})`);
                }
                const tmpDst = `${dstAbs}.upd.${process.pid}.${Date.now()}.${idx}`;
                pendingTmpDst = tmpDst;
                fs.copyFileSync(srcAbs, tmpDst);
                fs.renameSync(tmpDst, dstAbs);
                pendingTmpDst = null;
                appliedRecords.push({
                    dstAbs,
                    existed: Boolean(dstStat),
                    backupPath,
                    wasSymlink,
                    symlinkTarget
                });
            }
        } catch (applyErr) {
            if (pendingTmpDst) {
                try { fs.rmSync(pendingTmpDst, { force: true }); } catch {}
                pendingTmpDst = null;
            }
            for (let i = appliedRecords.length - 1; i >= 0; i -= 1) {
                const rec = appliedRecords[i];
                try {
                    if (rec.existed && rec.wasSymlink && rec.symlinkTarget !== null) {
                        const rollbackLinkTmp = `${rec.dstAbs}.rblnk.${process.pid}.${i}`;
                        try {
                            try { fs.rmSync(rollbackLinkTmp, { force: true }); } catch {}
                            fs.symlinkSync(rec.symlinkTarget, rollbackLinkTmp);
                            fs.renameSync(rollbackLinkTmp, rec.dstAbs);
                        } finally {
                            try { fs.rmSync(rollbackLinkTmp, { force: true }); } catch {}
                        }
                    } else if (rec.existed && rec.backupPath && fs.existsSync(rec.backupPath)) {
                        const rollbackTmp = `${rec.dstAbs}.rb.${process.pid}.${i}`;
                        try {
                            fs.copyFileSync(rec.backupPath, rollbackTmp);
                            fs.renameSync(rollbackTmp, rec.dstAbs);
                        } finally {
                            try { fs.rmSync(rollbackTmp, { force: true }); } catch {}
                        }
                    } else if (!rec.existed) {
                        fs.rmSync(rec.dstAbs, { force: true });
                    }
                } catch {
                    // best-effort rollback for remaining records
                }
            }
            // Remove newly created nested directories bottom-up so mid-apply rollback leaves zero directory residue
            for (let i = createdParentDirs.length - 1; i >= 0; i -= 1) {
                try {
                    fs.rmdirSync(createdParentDirs[i]);
                } catch {
                    // non-empty or already removed
                }
            }
            throw applyErr;
        }

        // 摄像头注入模块布局归一：shared/camera-inject 为唯一真实副本，其余候选路径建成软链别名
        try {
            cameraInject = normalizeCameraInjectLayout(
                suiteDir,
                appliedRecords.map((rec) => path.relative(suiteDir, rec.dstAbs))
            );
        } catch (err) {
            cameraInject = {
                canonical: [],
                aliases: [],
                warnings: [`camera 布局归一跳过：${err?.message || err}`]
            };
        }

        // If staged patch includes desktop/dist/index.html, remove stale hashed assets not in staged dist/assets
        const stagedAssetsDir = path.join(stageDir, 'desktop', 'dist', 'assets');
        const liveAssetsDir = path.join(suiteDir, 'desktop', 'dist', 'assets');
        if (fs.existsSync(stagedAssetsDir) && fs.existsSync(liveAssetsDir)) {
            let liveAssetsReal = '';
            try {
                liveAssetsReal = fs.realpathSync(liveAssetsDir);
            } catch {
                liveAssetsReal = '';
            }
            if (liveAssetsReal && isWithinSuiteReal(liveAssetsReal)) {
                const keep = new Set(fs.readdirSync(stagedAssetsDir));
                for (const f of fs.readdirSync(liveAssetsDir)) {
                    if (!keep.has(f)) {
                        try { fs.rmSync(path.join(liveAssetsDir, f), { force: true }); } catch {}
                    }
                }
            }
        }
    } finally {
        fs.rmSync(stageDir, { recursive: true, force: true });
        fs.rmSync(backupDir, { recursive: true, force: true });
    }
    return { appliedFiles: expectedFiles.length, cameraInject };
}

function parseHdiutilMountPoint(plistXml) {
    const matches = [...String(plistXml || '').matchAll(/<key>mount-point<\/key>\s*<string>([^<]+)<\/string>/g)];
    for (const m of matches) {
        if (m[1] && fs.existsSync(m[1])) return m[1];
    }
    return null;
}

function spawnDetachedAppRelauncher({ appBundlePath, stagedNewAppPath = '', parentPid = 0, resignAdhoc = false }) {
    const scriptPath = path.join(os.tmpdir(), `cfx-relaunch-${process.pid}-${Date.now()}.sh`);
    const lines = [
        '#!/bin/sh',
        'set -e',
        `TARGET_APP=${JSON.stringify(appBundlePath)}`,
        `STAGED_APP=${JSON.stringify(stagedNewAppPath)}`,
        `PARENT_PID=${Number.isInteger(parentPid) && parentPid > 1 ? parentPid : 0}`,
        `RESIGN_ADHOC=${resignAdhoc ? 1 : 0}`,
        'if [ "$PARENT_PID" -gt 1 ]; then',
        '  kill -TERM "$PARENT_PID" 2>/dev/null || true',
        '  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do',
        '    kill -0 "$PARENT_PID" 2>/dev/null || break',
        '    sleep 0.3',
        '  done',
        'fi',
        'sleep 0.4',
        'if [ -n "$STAGED_APP" ] && [ -d "$STAGED_APP" ]; then',
        '  BACKUP_APP="${TARGET_APP}.old.$$"',
        '  rm -rf "$BACKUP_APP" 2>/dev/null || true',
        '  mv "$TARGET_APP" "$BACKUP_APP"',
        '  if ! mv "$STAGED_APP" "$TARGET_APP"; then',
        '    mv "$BACKUP_APP" "$TARGET_APP" || true',
        '    exit 1',
        '  fi',
        '  rm -rf "$BACKUP_APP" 2>/dev/null || true',
        'fi',
        'if [ "$RESIGN_ADHOC" = "1" ]; then',
        '  /usr/bin/codesign --force --sign - "$TARGET_APP" 2>/dev/null || true',
        'fi',
        '/usr/bin/xattr -dr com.apple.quarantine "$TARGET_APP" 2>/dev/null || true',
        '/usr/bin/open -n "$TARGET_APP"',
        `rm -f ${JSON.stringify(scriptPath)}`
    ];
    fs.writeFileSync(scriptPath, lines.join('\n') + '\n', { mode: 0o700 });
    const helper = spawn('/bin/sh', [scriptPath], {
        detached: true,
        stdio: 'ignore'
    });
    helper.unref();
}

export function createDesktopAppUpdater({
    edition = 'admin',
    currentVersion = '1.1.5',
    getCloudConfig,
    getAuthCredentials = null,
    requireAuth = false,
    baseDir,
    getActiveProfilesCount = () => 0,
    parentPid = Number.parseInt(String(process.env.CAMOUFOX_UI_PARENT_PID || ''), 10) || 0,
    stallTimeoutMs = 15_000,
    autoStallWatchdogMs = null,
    connectTimeoutMs = 12_000,
    maxResumeAttempts = 8,
    resumeRetryDelayMs = 600,
    cacheDir = ''
} = {}) {
    const cleanEdition = edition === 'client' ? 'client' : 'admin';
    const platformKey = detectPlatformKey();
    const resolvedStallTimeoutMs = Number.isFinite(Number(stallTimeoutMs)) && Number(stallTimeoutMs) > 0
        ? Number(stallTimeoutMs)
        : 15_000;
    const resolvedWatchdogMs = Number.isFinite(Number(autoStallWatchdogMs)) && Number(autoStallWatchdogMs) > 0
        ? Number(autoStallWatchdogMs)
        : resolvedStallTimeoutMs;
    const resolvedConnectTimeoutMs = Number.isFinite(Number(connectTimeoutMs)) && Number(connectTimeoutMs) > 0
        ? Number(connectTimeoutMs)
        : 12_000;
    const resolvedMaxResumeAttempts = Number.isFinite(Number(maxResumeAttempts)) && Number(maxResumeAttempts) >= 0
        ? Math.floor(Number(maxResumeAttempts))
        : 8;
    const resolvedResumeRetryDelayMs = Number.isFinite(Number(resumeRetryDelayMs)) && Number(resumeRetryDelayMs) >= 0
        ? Number(resumeRetryDelayMs)
        : 600;
    const resolvedCacheDir = cacheDir
        ? path.resolve(cacheDir)
        : path.join(os.tmpdir(), `cfx-upd-cache-${typeof process.getuid === 'function' ? process.getuid() : 'u'}`);

    let cachedCheck = null;
    let inFlightPromise = null;
    let lastProgressAt = 0;
    let abortActiveTransfer = null;
    let progress = {
        stage: 'idle',
        received: 0,
        total: null,
        error: null,
        version: null,
        filename: null,
        edition: cleanEdition,
        message: null
    };

    function setProgress(patch) {
        progress = { ...progress, ...patch };
        lastProgressAt = Date.now();
    }

    function getProgress() {
        return { ...progress };
    }

    function resolveAuthContext(serverUrl = '', authOverride = null) {
        const raw = (authOverride && typeof authOverride === 'object')
            ? authOverride
            : (typeof getAuthCredentials === 'function' ? getAuthCredentials(serverUrl) : null);
        const cookie = typeof raw === 'string'
            ? raw.trim()
            : (typeof raw?.cookie === 'string' ? raw.cookie.trim() : '');
        const bearerToken = typeof raw?.bearerToken === 'string' ? raw.bearerToken.trim() : '';
        const hasAuth = Boolean(cookie || bearerToken);
        return { cookie, bearerToken, hasAuth };
    }

    async function checkUpdate({ allowAutoKnock = false, authOverride = null, configOverride = null } = {}) {
        const rawCfg = configOverride || (getCloudConfig ? getCloudConfig() : {});
        const cfg = {
            ...normalizeCloudConfig(rawCfg),
            ...(rawCfg?.updateServerUrl ? { updateServerUrl: String(rawCfg.updateServerUrl).trim() } : {})
        };
        const serverUrl = cfg.serverUrl;
        if (!serverUrl) {
            return {
                current: currentVersion,
                latest: null,
                url: null,
                download: null,
                notes: null,
                status: 'unpublished',
                message: '未配置云端更新服务器地址。',
                edition: cleanEdition,
                asset: null
            };
        }

        const auth = resolveAuthContext(serverUrl, authOverride);
        if (requireAuth && !auth.hasAuth) {
            cachedCheck = null;
            return {
                current: currentVersion,
                latest: null,
                url: null,
                download: null,
                notes: null,
                status: 'unauthenticated',
                code: 'update_auth_required',
                message: '未认证：请先登录云端账号后再检查与下载更新。',
                edition: cleanEdition,
                asset: null
            };
        }

        const knockFreeBaseUrl = deriveKnockFreeUpdateServerUrl(serverUrl, cfg.updateServerUrl);
        let effectiveBaseUrl = serverUrl;
        let effectiveTlsPin = cfg.tlsFingerprintSha256;
        let resp = null;
        let primaryErr = null;
        let knockFreeEndpointUnsupported = false;

        // 1) Always use the knock-free authenticated update listener (:8444 / :9444) without port knocking!
        if (knockFreeBaseUrl && knockFreeBaseUrl !== serverUrl) {
            const kfCandidates = [{ baseUrl: knockFreeBaseUrl, pin: cfg.tlsFingerprintSha256 }];
            if (serverUrl.includes('156.238.245.223')) {
                kfCandidates.push({
                    baseUrl: 'https://156.240.236.16:8444',
                    pin: OFFICIAL_CLOUD_GATEWAY_PINS['https://156.240.236.16:8444'] || OFFICIAL_CLOUD_GATEWAY_PINS['https://156.240.236.16:8443'] || ''
                });
            }
            for (const cand of kfCandidates) {
                try {
                    const kfResp = await fetchCloudJson(
                        `${cand.baseUrl}/api/releases/latest?edition=${encodeURIComponent(cleanEdition)}`,
                        {
                            tlsFingerprintSha256: cand.pin,
                            timeoutMs: 15_000,
                            auth
                        }
                    );
                    if (kfResp && kfResp.status === 404) {
                        knockFreeEndpointUnsupported = true;
                        continue;
                    }
                    if (kfResp) {
                        resp = kfResp;
                        effectiveBaseUrl = cand.baseUrl;
                        effectiveTlsPin = cand.pin;
                        break;
                    }
                } catch (kfErr) {
                    if (kfErr?.code === 'ERR_TLS_PIN_MISMATCH' || kfErr?.code === 'ERR_INVALID_TLS_FINGERPRINT') {
                        return {
                            current: currentVersion,
                            latest: null,
                            url: null,
                            download: null,
                            notes: null,
                            status: 'unreachable',
                            message: `无法连接更新服务器：${kfErr.message}`,
                            edition: cleanEdition,
                            asset: null
                        };
                    }
                    primaryErr = kfErr;
                }
            }
        }

        // 2) Fallback to main gateway URL ONLY for single-port local test servers (or if :8444 returned 404).
        //    When a dedicated knock-free update port (:8444 / :9444) is configured, NEVER knock :8443 / :9443!
        const hasDedicatedKnockFreePort = Boolean(knockFreeBaseUrl && knockFreeBaseUrl !== serverUrl && !knockFreeEndpointUnsupported);
        if (!resp && hasDedicatedKnockFreePort) {
            return {
                current: currentVersion,
                latest: null,
                url: null,
                download: null,
                notes: null,
                status: 'unreachable',
                message: `无法连接免敲门更新服务器：${primaryErr?.message || '连接超时'}`,
                edition: cleanEdition,
                asset: null
            };
        }
        if (!resp) {
            const latestUrl = `${serverUrl}/api/releases/latest?edition=${encodeURIComponent(cleanEdition)}`;
            try {
                resp = await fetchCloudJson(latestUrl, {
                    tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                    timeoutMs: 6_000,
                    auth
                });
                effectiveBaseUrl = serverUrl;
            } catch (err) {
                const parsedToken = allowAutoKnock ? decodeKnockToken(cfg.knockToken) : null;
                if (parsedToken) {
                    try {
                        await sendCloudKnockSequence({
                            host: parsedToken.host,
                            ports: parsedToken.ports,
                            secret: parsedToken.secret,
                            delayMs: 100
                        });
                        await new Promise((r) => setTimeout(r, 200));
                        resp = await fetchCloudJson(latestUrl, {
                            tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                            timeoutMs: 6_000,
                            auth
                        });
                        effectiveBaseUrl = serverUrl;
                    } catch (retryErr) {
                        return {
                            current: currentVersion,
                            latest: null,
                            url: null,
                            download: null,
                            notes: null,
                            status: 'unreachable',
                            message: `无法连接更新服务器：${retryErr?.message || err?.message || primaryErr?.message || '网络不可达'}`,
                            edition: cleanEdition,
                            asset: null
                        };
                    }
                } else {
                    return {
                        current: currentVersion,
                        latest: null,
                        url: null,
                        download: null,
                        notes: null,
                        status: 'unreachable',
                        message: `无法连接更新服务器：${err?.message || primaryErr?.message || '超时'}`,
                        edition: cleanEdition,
                        asset: null
                    };
                }
            }
        }

        if (resp?.status === 401 || resp?.status === 403) {
            cachedCheck = null;
            const errMsg = resp?.json?.error
                || (resp.status === 401
                    ? '未登录或认证会话已失效，请先登录云端账号后再检查与下载更新。'
                    : '当前账号无权获取该版本更新包。');
            return {
                current: currentVersion,
                latest: null,
                url: null,
                download: null,
                notes: null,
                status: 'unauthenticated',
                code: resp.status === 401 ? 'update_auth_required' : (resp?.json?.code || 'update_auth_forbidden'),
                httpStatus: resp.status,
                message: errMsg,
                edition: cleanEdition,
                asset: null
            };
        }

        if (!resp || resp.status !== 200 || !resp.json?.ok) {
            return {
                current: currentVersion,
                latest: null,
                url: null,
                download: null,
                notes: null,
                status: 'unreachable',
                message: `更新服务器返回异常状态 (HTTP ${resp?.status || 0})`,
                edition: cleanEdition,
                asset: null
            };
        }

        const release = resp.json.release || resp.json.editions?.[cleanEdition] || null;
        if (!release || !release.version) {
            cachedCheck = null;
            return {
                current: currentVersion,
                latest: null,
                url: null,
                download: null,
                notes: null,
                status: 'current',
                message: '当前已是最新版本（云端尚未发布新桌面版本）。',
                edition: cleanEdition,
                asset: null
            };
        }

        const asset = selectAssetFromRelease(release, platformKey);
        const newer = compareSemver(release.version, currentVersion) > 0;
        const downloadUrl = asset?.downloadPath ? `${effectiveBaseUrl}${asset.downloadPath}` : null;
        const result = {
            current: currentVersion,
            latest: release.version,
            url: downloadUrl,
            download: downloadUrl,
            notes: release.notes || null,
            status: newer && asset ? 'available' : 'current',
            message: newer && asset
                ? `发现新版本 v${release.version}（当前 v${currentVersion}）`
                : `当前已是最新版本 (v${currentVersion})`,
            edition: cleanEdition,
            asset: asset || null,
            publishedAt: release.publishedAt || null
        };
        cachedCheck = {
            ...result,
            serverUrl: effectiveBaseUrl,
            tlsFingerprintSha256: effectiveTlsPin
        };
        return {
            ...result,
            tlsFingerprintSha256: effectiveTlsPin
        };
    }

    async function runInstallUpdate({ authOverride = null, configOverride = null, allowAutoKnock = false } = {}) {
        setProgress({
            stage: 'checking',
            received: 0,
            total: null,
            error: null,
            version: null,
            filename: null,
            message: '正在检查最新版本…'
        });

        let partPath = '';
        let mountedPoint = '';
        try {
            const rawPreCfg = configOverride || (getCloudConfig ? getCloudConfig() : {});
            const preCfg = {
                ...normalizeCloudConfig(rawPreCfg),
                ...(rawPreCfg?.updateServerUrl ? { updateServerUrl: String(rawPreCfg.updateServerUrl).trim() } : {})
            };
            const preAuth = resolveAuthContext(preCfg.serverUrl, authOverride);
            if (requireAuth && !preAuth.hasAuth) {
                throw Object.assign(
                    new Error('未认证：请先登录云端账号后再下载安装更新。'),
                    { status: 401, code: 'update_auth_required' }
                );
            }
            const check = await checkUpdate({ allowAutoKnock, authOverride, configOverride: preCfg });
            if (check.status === 'unauthenticated') {
                throw Object.assign(
                    new Error(check.message || '未登录或认证已失效，请先登录账号后再更新。'),
                    {
                        status: check.httpStatus === 403 ? 403 : 401,
                        code: check.code || 'update_auth_required'
                    }
                );
            }
            if (check.status === 'unreachable') {
                throw Object.assign(new Error(check.message), { code: 'update_unreachable' });
            }
            if (check.status !== 'available' || !check.asset || !check.download) {
                setProgress({ stage: 'idle', message: check.message || '当前已是最新版本' });
                return { ok: true, upToDate: true, message: check.message || '当前已是最新版本' };
            }

            const asset = check.asset;
            if (requireAuth && (!/^\/api\/releases\/download\/[A-Za-z0-9._-]+$/.test(asset.downloadPath)
                || !/^[a-f0-9]{64}$/i.test(asset.sha256 || ''))) {
                throw new Error('更新清单缺少有效的受保护下载路径或 SHA-256。');
            }
            const rawCfg = configOverride || (getCloudConfig ? getCloudConfig() : {});
            const cfg = {
                ...normalizeCloudConfig(rawCfg),
                ...(rawCfg?.updateServerUrl ? { updateServerUrl: String(rawCfg.updateServerUrl).trim() } : {})
            };
            const auth = resolveAuthContext(cfg.serverUrl, authOverride);
            if (requireAuth && !auth.hasAuth) {
                throw Object.assign(
                    new Error('未认证：请先登录云端账号后再下载安装更新。'),
                    { status: 401, code: 'update_auth_required' }
                );
            }
            const safeBaseName = path.basename(asset.filename || 'camoufox-update.bin').replace(/[^A-Za-z0-9._-]/g, '_');
            const sha12 = String(asset.sha256 || '').trim().toLowerCase().slice(0, 12)
                || crypto.createHash('sha256').update(`${check.latest || ''}:${safeBaseName}:${asset.size || 0}`).digest('hex').slice(0, 12);

            fs.mkdirSync(resolvedCacheDir, { recursive: true, mode: 0o700 });
            try { fs.chmodSync(resolvedCacheDir, 0o700); } catch {}
            partPath = path.join(resolvedCacheDir, `${sha12}-${safeBaseName}.part`);

            let initialReceived = 0;
            try {
                if (fs.existsSync(partPath)) {
                    const st = fs.statSync(partPath);
                    if (st.isFile() && (!asset.size || st.size <= asset.size)) {
                        initialReceived = st.size;
                    }
                }
            } catch {}

            setProgress({
                stage: 'downloading',
                received: initialReceived,
                total: asset.size || null,
                version: check.latest,
                filename: asset.filename,
                message: initialReceived > 0
                    ? `正在断点续传 v${check.latest} (${asset.filename})…`
                    : `正在下载 v${check.latest} (${asset.filename})…`
            });

            const dlKnockFree = Boolean(deriveKnockFreeUpdateServerUrl(cfg.serverUrl, cfg.updateServerUrl));
            const dl = await downloadCloudFileResumable(check.download, partPath, {
                tlsFingerprintSha256: check.tlsFingerprintSha256 || cfg.tlsFingerprintSha256,
                auth,
                expectedSize: Number(asset.size) > 0 ? Number(asset.size) : 0,
                expectedSha256: asset.sha256 || '',
                knockToken: (!allowAutoKnock || dlKnockFree) ? '' : (cfg.knockToken || ''),
                connectTimeoutMs: resolvedConnectTimeoutMs,
                stallTimeoutMs: resolvedWatchdogMs,
                maxResumeAttempts: resolvedMaxResumeAttempts,
                resumeRetryDelayMs: resolvedResumeRetryDelayMs,
                onProgress: ({ received, total, message }) => {
                    const patch = {
                        stage: 'downloading',
                        received,
                        total: total || asset.size || null
                    };
                    if (message) {
                        patch.message = message;
                    } else {
                        patch.message = `正在下载 v${check.latest} (${asset.filename})…`;
                    }
                    setProgress(patch);
                },
                registerAbort: (fn) => {
                    abortActiveTransfer = fn;
                }
            });

            setProgress({
                stage: 'installing',
                received: dl.size,
                total: dl.size,
                message: '正在安装新版本…'
            });

            const bundleInfo = locateEnclosingAppBundle(baseDir);
            const lowerName = String(asset.filename || '').toLowerCase();
            const isTarPatch = asset.kind === 'app-patch' || lowerName.endsWith('.tar.gz') || lowerName.endsWith('.tgz');
            const isDmg = asset.kind === 'dmg' || lowerName.endsWith('.dmg');

            if (isTarPatch) {
                const targetSuiteDir = bundleInfo?.suiteDir || path.resolve(baseDir, '..');
                if (!isWritableDirectory(targetSuiteDir)) {
                    throw new Error(`应用目录无写权限：${targetSuiteDir}（请先将 App 拖入可写目录如 /Applications）`);
                }
                const applied = validateAndApplyAppPatch(partPath, targetSuiteDir);
                try { fs.rmSync(partPath, { force: true }); } catch {}
                partPath = '';

                if (bundleInfo?.appBundlePath && parentPid > 1) {
                    setProgress({
                        stage: 'restarting',
                        message: `已更新 ${applied.appliedFiles} 个文件，正在重启应用…`
                    });
                    spawnDetachedAppRelauncher({
                        appBundlePath: bundleInfo.appBundlePath,
                        parentPid,
                        resignAdhoc: true
                    });
                    return {
                        ok: true,
                        mode: 'app-patch',
                        version: check.latest,
                        restarting: true,
                        appliedFiles: applied.appliedFiles,
                        cameraInject: applied.cameraInject
                    };
                }

                setProgress({
                    stage: 'idle',
                    message: `已热更新至 v${check.latest}（更新 ${applied.appliedFiles} 个文件），请重启应用生效。`
                });
                return {
                    ok: true,
                    mode: 'app-patch',
                    version: check.latest,
                    restarting: false,
                    appliedFiles: applied.appliedFiles,
                    cameraInject: applied.cameraInject
                };
            }

            if (isDmg && process.platform === 'darwin') {
                const canSwapInPlace = Boolean(
                    bundleInfo?.appBundlePath
                    && isWritableDirectory(path.dirname(bundleInfo.appBundlePath))
                    && isWritableDirectory(bundleInfo.appBundlePath)
                );

                if (canSwapInPlace) {
                    const { stdout: plistOut } = await execFileAsync('/usr/bin/hdiutil', [
                        'attach', '-nobrowse', '-readonly', '-plist', partPath
                    ]);
                    mountedPoint = parseHdiutilMountPoint(plistOut);
                    if (!mountedPoint) {
                        throw new Error('无法挂载更新 DMG 镜像');
                    }
                    const appEntry = fs.readdirSync(mountedPoint).find((f) => f.endsWith('.app'));
                    if (!appEntry) {
                        throw new Error('更新 DMG 中未找到 .app 应用包');
                    }
                    const mountedApp = path.join(mountedPoint, appEntry);
                    // Verify CFBundleIdentifier matches the current edition so a mis-published DMG can never cross-replace Admin/Client
                    const expectedBundleId = cleanEdition === 'client' ? 'dev.camoufox.cloud-client' : 'dev.camoufox.studio';
                    const mountedInfoPlist = path.join(mountedApp, 'Contents', 'Info.plist');
                    if (fs.existsSync(mountedInfoPlist)) {
                        let actualBundleId = '';
                        try {
                            const { stdout: plistIdOut } = await execFileAsync('/usr/bin/plutil', [
                                '-extract', 'CFBundleIdentifier', 'raw', '-o', '-', mountedInfoPlist
                            ]);
                            actualBundleId = String(plistIdOut || '').trim();
                        } catch {
                            try {
                                const rawPlist = fs.readFileSync(mountedInfoPlist, 'utf8');
                                const m = rawPlist.match(/<key>CFBundleIdentifier<\/key>\s*<string>([^<]+)<\/string>/);
                                actualBundleId = m ? String(m[1]).trim() : '';
                            } catch {}
                        }
                        if (actualBundleId && actualBundleId !== expectedBundleId) {
                            throw new Error(`更新包版本通道不匹配（期望 ${expectedBundleId}，实际 ${actualBundleId}），已中止安装。`);
                        }
                    }
                    // Verify code signature of the mounted app before swapping
                    await execFileAsync('/usr/bin/codesign', ['--verify', '--deep', '--strict', mountedApp]);

                    const stagedNewApp = `${bundleInfo.appBundlePath}.new.${process.pid}`;
                    fs.rmSync(stagedNewApp, { recursive: true, force: true });
                    await execFileAsync('/usr/bin/ditto', [mountedApp, stagedNewApp]);

                    // Preserve existing cloud-defaults.json if the incoming DMG doesn't embed one
                    const curDefaults = path.join(bundleInfo.appBundlePath, 'Contents', 'Resources', 'resources', 'suite', 'desktop', 'cloud-defaults.json');
                    const newDefaults = path.join(stagedNewApp, 'Contents', 'Resources', 'resources', 'suite', 'desktop', 'cloud-defaults.json');
                    if (fs.existsSync(curDefaults) && !fs.existsSync(newDefaults)) {
                        fs.mkdirSync(path.dirname(newDefaults), { recursive: true });
                        fs.copyFileSync(curDefaults, newDefaults);
                    }

                    try { await execFileAsync('/usr/bin/hdiutil', ['detach', mountedPoint, '-force']); } catch {}
                    mountedPoint = '';
                    try { fs.rmSync(partPath, { force: true }); } catch {}
                    partPath = '';

                    setProgress({
                        stage: 'restarting',
                        message: `已校验并就绪 v${check.latest}，正在替换应用并自动重启…`
                    });
                    spawnDetachedAppRelauncher({
                        appBundlePath: bundleInfo.appBundlePath,
                        stagedNewAppPath: stagedNewApp,
                        parentPid,
                        resignAdhoc: false
                    });
                    return {
                        ok: true,
                        mode: 'dmg-swap',
                        version: check.latest,
                        restarting: true
                    };
                }

                // Fallback when running from dev repo or read-only volume: move verified DMG to ~/Downloads & open
                const downloadsDir = path.join(os.homedir(), 'Downloads');
                fs.mkdirSync(downloadsDir, { recursive: true });
                const finalDmg = path.join(downloadsDir, safeBaseName);
                try {
                    fs.renameSync(partPath, finalDmg);
                } catch {
                    fs.copyFileSync(partPath, finalDmg);
                    fs.rmSync(partPath, { force: true });
                }
                partPath = '';
                spawn('/usr/bin/open', [finalDmg], { detached: true, stdio: 'ignore' }).unref();
                setProgress({
                    stage: 'idle',
                    message: `已校验并下载到 ${finalDmg}，已为你打开安装包。`
                });
                return {
                    ok: true,
                    mode: 'dmg-open',
                    version: check.latest,
                    restarting: false,
                    downloadPath: finalDmg
                };
            }

            // Generic fallback
            const downloadsDir = path.join(os.homedir(), 'Downloads');
            fs.mkdirSync(downloadsDir, { recursive: true });
            const finalPath = path.join(downloadsDir, safeBaseName);
            try {
                fs.renameSync(partPath, finalPath);
            } catch {
                fs.copyFileSync(partPath, finalPath);
                fs.rmSync(partPath, { force: true });
            }
            partPath = '';
            setProgress({
                stage: 'idle',
                message: `更新包已校验并保存到 ${finalPath}`
            });
            return { ok: true, mode: 'download', version: check.latest, restarting: false, downloadPath: finalPath };
        } catch (err) {
            if (mountedPoint) {
                try { await execFileAsync('/usr/bin/hdiutil', ['detach', mountedPoint, '-force']); } catch {}
            }
            // Keep .part file on disk for transient failures so a subsequent click resumes cleanly.
            // Confirmed SHA-256 mismatches are already unlinked inside downloadCloudFileResumable.
            const msg = err?.message || String(err);
            setProgress({ stage: 'failed', error: msg, message: msg });
            throw err;
        }
    }

    async function installUpdate(installOpts = {}) {
        if (inFlightPromise) {
            if (
                progress.stage === 'downloading'
                && lastProgressAt > 0
                && (Date.now() - lastProgressAt) >= resolvedStallTimeoutMs
                && typeof abortActiveTransfer === 'function'
            ) {
                abortActiveTransfer('manual-nudge-stall');
            }
            return await inFlightPromise;
        }
        const openProfiles = Number(getActiveProfilesCount ? getActiveProfilesCount() : 0);
        if (openProfiles > 0) {
            throw Object.assign(
                new Error(`当前有 ${openProfiles} 个本地浏览器正在运行，请先关闭后再更新`),
                { status: 409, code: 'profiles_open' }
            );
        }

        const promise = runInstallUpdate(installOpts).finally(() => {
            if (inFlightPromise === promise) {
                inFlightPromise = null;
            }
            abortActiveTransfer = null;
        });
        inFlightPromise = promise;
        return await promise;
    }

    return {
        checkUpdate,
        installUpdate,
        getProgress
    };
}
