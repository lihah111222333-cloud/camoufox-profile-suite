// SPDX-License-Identifier: AGPL-3.0-or-later
// Local Runner + Automatic Compressed Cloud Sync Manager
// Enables zero-latency local Camoufox execution for cloud profiles (both Client & Admin editions)
// with automatic Zstd-LDM (tar.zst) + CFXS binary frame sync on browser close,
// write-ahead disk persistence, per-profile mutex, leaseToken + baseArchiveSha256 conflict protection,
// async streaming content digest, auto-reknock, and account/server-scoped retry queue.

import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import {
    SYNC_FRAME_CONTENT_TYPE,
    decodeSyncBinaryFrame,
    encodeSyncBinaryFrame
} from '../shared/zstd-duplex-dict.mjs';
import {
    decodeKnockToken,
    normalizeCloudConfig,
    requestCloudGatewayBinary,
    sendCloudKnockSequence
} from './cloud-bridge.mjs';
import {
    SYNC_EXCLUDED_PATTERNS,
    computeProfileDirContentDigestAsync,
    exportProfileSyncBundle,
    importProfileSyncBundle
} from './profile-sync.mjs';

export { computeProfileDirContentDigestAsync };

const execFileAsync = promisify(execFile);

const LEASE_HEARTBEAT_INTERVAL_MS = 30_000;
const LOCK_WAIT_POLL_MS = 150;
const LOCK_WAIT_MAX_MS = 5_000;
const SQLITE_SETTLE_DELAY_MS = 300;
const MAX_RECENT_SYNCS = 40;
const RETRY_BACKOFF_MS = [5_000, 15_000, 45_000, 120_000];

function normalizeServerOrigin(serverUrl) {
    try {
        return new URL(String(serverUrl || '').trim()).origin;
    } catch {
        return String(serverUrl || '').trim().replace(/\/+$/, '');
    }
}

function normalizeAccountUser(raw) {
    return String(raw || '').trim().toLowerCase();
}

export function computeSavedPct(rawBytes, wireBytes) {
    const raw = Number(rawBytes) || 0;
    const wire = Number(wireBytes) || 0;
    if (raw <= 0 || wire <= 0 || wire >= raw) return 0;
    return Math.round(((raw - wire) / raw) * 1000) / 10;
}

function isTransientNetworkError(err) {
    const msg = String(err?.message || err || '');
    const code = String(err?.code || '');
    return (
        /ECONNREFUSED|ECONNRESET|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|EPIPE|socket hang up|超时|timeout/i.test(msg) ||
        ['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EPIPE'].includes(code)
    );
}

function isPidAlive(pid) {
    const n = Number(pid);
    if (!Number.isInteger(n) || n <= 1) return false;
    try {
        process.kill(n, 0);
        return true;
    } catch (err) {
        return err?.code === 'EPERM';
    }
}

function isWinFileActivelyLocked(filePath) {
    try {
        const fd = fs.openSync(filePath, 'r+');
        fs.closeSync(fd);
        return false;
    } catch (err) {
        if (err?.code === 'ENOENT') return false;
        return err?.code === 'EBUSY' || err?.code === 'EACCES' || err?.code === 'EPERM';
    }
}

function isLinuxFileActivelyLocked(filePath, statBigInt) {
    if (!statBigInt || typeof statBigInt.ino !== 'bigint' || typeof statBigInt.dev !== 'bigint') {
        return false;
    }
    let text = '';
    try {
        text = fs.readFileSync('/proc/locks', 'utf8');
    } catch {
        return false;
    }
    const dev = statBigInt.dev;
    const major = ((dev >> 8n) & 0xfffn) | ((dev >> 32n) & ~0xfffn);
    const minor = (dev & 0xffn) | ((dev >> 12n) & ~0xffn);
    const targetIno = statBigInt.ino;

    for (const rawLine of text.split('\n')) {
        const line = rawLine.trim();
        if (!line) continue;
        // Format: "1: POSIX  ADVISORY  WRITE 12345 08:01:987654 0 EOF"
        // (blocked waiters may have "->" as token 1, so locate the <maj>:<min>:<ino> token dynamically)
        const parts = line.split(/\s+/);
        let devInoIdx = -1;
        for (let i = 4; i < parts.length; i += 1) {
            if (/^[0-9a-fA-F]+:[0-9a-fA-F]+:\d+$/.test(parts[i])) {
                devInoIdx = i;
                break;
            }
        }
        if (devInoIdx < 1) continue;
        const [majHex, minHex, inoStr] = parts[devInoIdx].split(':');
        try {
            if (BigInt(inoStr) !== targetIno) continue;
            if (BigInt(`0x${majHex}`) !== major || BigInt(`0x${minHex}`) !== minor) continue;
        } catch {
            continue;
        }
        const holderPid = Number(parts[devInoIdx - 1]);
        // OFD locks report pid -1 while held open by kernel; classic POSIX/FLOCK locks report holder PID
        if (holderPid === -1 || isPidAlive(holderPid)) {
            return true;
        }
    }
    return false;
}

async function isMacFileHeldOpenAsync(filePath) {
    try {
        const { stdout } = await execFileAsync('/usr/sbin/lsof', ['-F', 'p', '--', filePath], {
            encoding: 'utf8',
            timeout: 1500,
            maxBuffer: 512 * 1024
        });
        return /^p\d+$/m.test(String(stdout || ''));
    } catch (err) {
        // lsof exits with code 1 when no process holds the file open
        if (err?.code === 1 || err?.status === 1) return false;
        return false;
    }
}

/**
 * Checks whether Firefox/Camoufox ACTIVELY holds a profile lock in `profileDir`.
 * IMPORTANT: On macOS (and Linux), Firefox (`nsProfileLock`) leaves a 0-byte `.parentlock`
 * file on disk permanently after clean exit and only holds an fcntl/open-fd lock while running.
 * Checking bare file existence causes a permanent sync deadlock after the first launch.
 */
export async function hasFirefoxProfileLockAsync(profileDir, { platform = process.platform } = {}) {
    if (!profileDir) return false;

    // 1. Linux/Unix symlink lock (`lock` -> `<ip>:+<pid>`, removed on clean exit)
    try {
        const unixLockPath = path.join(profileDir, 'lock');
        const st = fs.lstatSync(unixLockPath, { throwIfNoEntry: false });
        if (st?.isSymbolicLink()) {
            const target = fs.readlinkSync(unixLockPath);
            const match = target.match(/:\+(\d+)$/);
            if (match) {
                if (isPidAlive(Number(match[1]))) return true;
                // Dead PID -> stale crash symlink, not actively locked
            } else {
                return true;
            }
        }
    } catch {
        // ignore races if file disappeared mid-check
    }

    // 2. macOS/Linux `.parentlock` & Windows `parent.lock`: verify ACTIVE lock/holder, never bare existence
    for (const name of ['.parentlock', 'parent.lock']) {
        try {
            const lockPath = path.join(profileDir, name);
            const st = fs.lstatSync(lockPath, { throwIfNoEntry: false, bigint: true });
            if (!st || !st.isFile()) continue;
            if (platform === 'darwin') {
                if (await isMacFileHeldOpenAsync(lockPath)) return true;
            } else if (platform === 'linux') {
                if (isLinuxFileActivelyLocked(lockPath, st)) return true;
            } else if (platform === 'win32') {
                if (isWinFileActivelyLocked(lockPath)) return true;
            }
        } catch {
            // ignore races if file disappeared mid-check
        }
    }
    return false;
}

const EXCLUDED_EXACT_NAMES = new Set(SYNC_EXCLUDED_PATTERNS.filter((p) => !p.includes('/') && !p.includes('*')));
const EXCLUDED_REL_PREFIXES = SYNC_EXCLUDED_PATTERNS.filter((p) => p.includes('/') && !p.includes('*'));

function isExcludedSyncEntry(relPosix, entryName) {
    if (EXCLUDED_EXACT_NAMES.has(entryName)) return true;
    if (entryName.endsWith('.tmp')) return true;
    for (const pref of EXCLUDED_REL_PREFIXES) {
        if (relPosix === pref || relPosix.startsWith(`${pref}/`)) return true;
    }
    return false;
}

// Legacy sync alias retained for any external caller; internal paths use computeProfileDirContentDigestAsync from profile-sync.mjs
export function computeProfileDirContentDigest(profileDir) {
    if (!profileDir || !fs.existsSync(profileDir)) return '';
    const files = [];
    const walk = (absDir, relPrefix) => {
        const entries = fs.readdirSync(absDir, { withFileTypes: true });
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const ent of entries) {
            const relPosix = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
            if (isExcludedSyncEntry(relPosix, ent.name)) continue;
            const full = path.join(absDir, ent.name);
            const st = fs.lstatSync(full);
            if (st.isSymbolicLink()) continue;
            if (st.isDirectory()) walk(full, relPosix);
            else if (st.isFile()) files.push({ relPosix, full, size: st.size });
        }
    };
    try {
        walk(profileDir, '');
        const h = crypto.createHash('sha256');
        for (const f of files) {
            h.update(f.relPosix);
            h.update('\0');
            h.update(String(f.size));
            h.update('\0');
            h.update(fs.readFileSync(f.full));
            h.update('\0');
        }
        return h.digest('hex');
    } catch {
        return '';
    }
}

function defaultSleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

export function createLocalCloudSyncManager({
    stateDir,
    getCloudConfig,
    getSessionCookie,
    setSessionCookie,
    getAccountUser = null,
    loadStudioState,
    saveStudioState,
    resolveProfileDir,
    isProfileRunning,
    getSyncDuplex,
    buildZstdAcceptHeaders,
    syncServerDictFromHeaders,
    pushClientTxDict,
    requestGatewayBinary = requestCloudGatewayBinary,
    sendKnockSequence = sendCloudKnockSequence,
    exportBundleFn = exportProfileSyncBundle,
    importBundleFn = importProfileSyncBundle,
    machineName = os.hostname(),
    sleep = defaultSleep,
    heartbeatIntervalMs = LEASE_HEARTBEAT_INTERVAL_MS,
    lockWaitMaxMs = LOCK_WAIT_MAX_MS,
    sqliteSettleDelayMs = SQLITE_SETTLE_DELAY_MS,
    onEvent = null
} = {}) {
    const persistFile = stateDir ? path.join(stateDir, 'local-cloud-sync-state.json') : null;

    let persisted = {
        autoSyncOnClose: true,
        profileHashes: {},     // `${origin}::${profileId}` -> { sha256, localDigest, profileName, accountUser, updatedAt }
        activeSessionJournal: {}, // profileId -> { profileId, profileName, serverUrl, accountUser, leaseToken, baseArchiveSha256, autoSync, launchedAt }
        pendingQueue: [],      // [{ key, profileId, profileName, serverUrl, accountUser, leaseToken, baseArchiveSha256, queuedAt, attempts, nextRetryAt, lastError, authRequired }]
        recentSyncs: [],       // [...]
        manualSyncableIds: []  // profiles closed while autoSyncOnClose=false so UI can offer manual upload
    };

    const trackedSessions = new Map();     // profileId -> { profileId, profileName, serverUrl, accountUser, leaseToken, baseArchiveSha256, launchedAt, heartbeatTimer, autoSync }
    const inFlightOps = new Map();         // profileId -> { phase: 'pulling' | 'pushing', profileId, profileName, startedAt }
    const inFlightClosePromises = new Map(); // profileId -> Promise
    const profileMutexChains = new Map();  // profileId -> Promise tail
    const retryTimers = new Map();         // queueKey -> Timeout
    const lastCookieByOrigin = new Map();  // origin -> cookie string (dedup cookie-change trigger)
    let pendingFlushPromise = null;
    let disposed = false;

    function queueKeyFor(serverUrl, accountUser, profileId) {
        return `${normalizeServerOrigin(serverUrl)}::${normalizeAccountUser(accountUser)}::${String(profileId || '').trim()}`;
    }

    function hashKey(serverUrl, profileId) {
        return `${normalizeServerOrigin(serverUrl)}::${String(profileId || '').trim()}`;
    }

    function savePersistedState() {
        if (!persistFile) return;
        try {
            fs.mkdirSync(path.dirname(persistFile), { recursive: true, mode: 0o700 });
            const tmp = `${persistFile}.${process.pid}.${Date.now()}.tmp`;
            fs.writeFileSync(tmp, JSON.stringify(persisted, null, 2) + '\n', { mode: 0o600 });
            fs.renameSync(tmp, persistFile);
        } catch (err) {
            console.warn(`[local-cloud-sync] Failed to persist sync state: ${err?.message || err}`);
        }
    }

    function loadPersistedState() {
        if (!persistFile) return;
        try {
            if (!fs.existsSync(persistFile)) return;
            const raw = JSON.parse(fs.readFileSync(persistFile, 'utf8'));
            if (raw && typeof raw === 'object') {
                persisted.autoSyncOnClose = raw.autoSyncOnClose !== false;
                persisted.profileHashes = (raw.profileHashes && typeof raw.profileHashes === 'object' && !Array.isArray(raw.profileHashes))
                    ? raw.profileHashes
                    : {};
                persisted.activeSessionJournal = (raw.activeSessionJournal && typeof raw.activeSessionJournal === 'object' && !Array.isArray(raw.activeSessionJournal))
                    ? raw.activeSessionJournal
                    : {};
                persisted.pendingQueue = Array.isArray(raw.pendingQueue) ? raw.pendingQueue : [];
                persisted.recentSyncs = Array.isArray(raw.recentSyncs) ? raw.recentSyncs.slice(0, MAX_RECENT_SYNCS) : [];
                persisted.manualSyncableIds = Array.isArray(raw.manualSyncableIds) ? raw.manualSyncableIds : [];
            }
            // Crash/SIGKILL recovery: any previously active cloud-managed session left in journal
            // from an unclean exit is promoted into pendingQueue so changes are NEVER lost!
            const recovered = Object.values(persisted.activeSessionJournal || {});
            if (recovered.length > 0) {
                for (const sess of recovered) {
                    if (!sess?.profileId || !sess.autoSync) continue;
                    const qKey = queueKeyFor(sess.serverUrl, sess.accountUser, sess.profileId);
                    if (!persisted.pendingQueue.some((x) => x && (x.key === qKey || (x.profileId === sess.profileId && normalizeServerOrigin(x.serverUrl) === normalizeServerOrigin(sess.serverUrl))))) {
                        persisted.pendingQueue.push({
                            key: qKey,
                            profileId: sess.profileId,
                            profileName: sess.profileName || sess.profileId,
                            serverUrl: sess.serverUrl || '',
                            accountUser: sess.accountUser || '',
                            leaseToken: sess.leaseToken || '',
                            baseArchiveSha256: sess.baseArchiveSha256 || '',
                            queuedAt: new Date().toISOString(),
                            attempts: 0,
                            nextRetryAt: null,
                            lastError: '上次退出前尚未完成云端同步，等待自动补传',
                            authRequired: false
                        });
                    }
                }
                persisted.activeSessionJournal = {};
                savePersistedState();
            }
        } catch {
            // ignore corrupted persisted sync state
        }
    }

    loadPersistedState();

    function withProfileLock(profileId, fn) {
        const key = String(profileId || '').trim();
        const prev = profileMutexChains.get(key) || Promise.resolve();
        const next = prev.catch(() => {}).then(fn);
        const tail = next.catch(() => {});
        profileMutexChains.set(key, tail);
        tail.finally(() => {
            if (profileMutexChains.get(key) === tail) {
                profileMutexChains.delete(key);
            }
        });
        return next;
    }

    function getCachedCloudSha256(serverUrl, profileId) {
        const entry = persisted.profileHashes[hashKey(serverUrl, profileId)];
        return entry?.sha256 ? String(entry.sha256).trim().toLowerCase() : '';
    }

    function getCachedLocalDigest(serverUrl, profileId) {
        const entry = persisted.profileHashes[hashKey(serverUrl, profileId)];
        return entry?.localDigest ? String(entry.localDigest).trim().toLowerCase() : '';
    }

    function setCachedSyncState(serverUrl, profileId, { sha256 = '', localDigest = '', profileName = '', accountUser = '' } = {}) {
        const key = hashKey(serverUrl, profileId);
        const prev = persisted.profileHashes[key] || {};
        const cleanSha = String(sha256 || '').trim().toLowerCase();
        const cleanDigest = String(localDigest || '').trim().toLowerCase();
        persisted.profileHashes[key] = {
            sha256: /^[0-9a-f]{64}$/.test(cleanSha) ? cleanSha : (prev.sha256 || ''),
            localDigest: /^[0-9a-f]{64}$/.test(cleanDigest) ? cleanDigest : (prev.localDigest || ''),
            profileName: String(profileName || prev.profileName || '').trim(),
            accountUser: normalizeAccountUser(accountUser || prev.accountUser || ''),
            updatedAt: new Date().toISOString()
        };
        savePersistedState();
    }

    function recordRecentSync(entry) {
        persisted.recentSyncs.unshift({
            ...entry,
            at: entry.at || new Date().toISOString()
        });
        if (persisted.recentSyncs.length > MAX_RECENT_SYNCS) {
            persisted.recentSyncs.length = MAX_RECENT_SYNCS;
        }
        savePersistedState();
        if (typeof onEvent === 'function') {
            try { onEvent(entry); } catch {}
        }
    }

    function findPendingForProfile(serverUrl, profileId) {
        const origin = normalizeServerOrigin(serverUrl);
        return persisted.pendingQueue.find(
            (x) => x && x.profileId === profileId && (!x.serverUrl || normalizeServerOrigin(x.serverUrl) === origin)
        ) || null;
    }

    function upsertPendingQueue(item) {
        const key = item.key || queueKeyFor(item.serverUrl, item.accountUser, item.profileId);
        const normalized = { ...item, key };
        const idx = persisted.pendingQueue.findIndex(
            (x) => x && (x.key === key || (x.profileId === item.profileId && normalizeServerOrigin(x.serverUrl) === normalizeServerOrigin(item.serverUrl)))
        );
        if (idx >= 0) {
            persisted.pendingQueue[idx] = { ...persisted.pendingQueue[idx], ...normalized };
        } else {
            persisted.pendingQueue.push(normalized);
        }
        savePersistedState();
    }

    function removeFromPendingQueue(profileId, serverUrl = '') {
        const targetOrigin = serverUrl ? normalizeServerOrigin(serverUrl) : '';
        const before = persisted.pendingQueue.length;
        const removedKeys = [];
        persisted.pendingQueue = persisted.pendingQueue.filter((x) => {
            if (!x || x.profileId !== profileId) return true;
            if (targetOrigin && x.serverUrl && normalizeServerOrigin(x.serverUrl) !== targetOrigin) return true;
            if (x.key) removedKeys.push(x.key);
            return false;
        });
        if (persisted.pendingQueue.length !== before) {
            savePersistedState();
        }
        for (const k of [profileId, ...removedKeys]) {
            const timer = retryTimers.get(k);
            if (timer) {
                clearTimeout(timer);
                retryTimers.delete(k);
            }
        }
    }

    function markManualSyncable(profileId, add = true) {
        const id = String(profileId || '').trim();
        if (!id) return;
        const set = new Set(persisted.manualSyncableIds || []);
        if (add) set.add(id);
        else set.delete(id);
        persisted.manualSyncableIds = [...set];
        savePersistedState();
    }

    function resolveCfg() {
        const raw = typeof getCloudConfig === 'function' ? getCloudConfig() : {};
        return normalizeCloudConfig(raw || {});
    }

    function resolveCurrentAccountUser() {
        if (typeof getAccountUser === 'function') {
            try {
                return normalizeAccountUser(getAccountUser());
            } catch {
                return '';
            }
        }
        return '';
    }

    async function maybeAutoReknock(cfg) {
        const parsed = decodeKnockToken(cfg.knockToken);
        if (!parsed) return false;
        try {
            await sendKnockSequence({
                host: parsed.host,
                ports: parsed.ports,
                secret: parsed.secret,
                delayMs: 100
            });
            await sleep(180);
            return true;
        } catch {
            return false;
        }
    }

    async function requestWithReknock(cfg, opts) {
        try {
            return await requestGatewayBinary(cfg.serverUrl, {
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                ...opts
            });
        } catch (err) {
            if (isTransientNetworkError(err) && await maybeAutoReknock(cfg)) {
                return await requestGatewayBinary(cfg.serverUrl, {
                    tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                    ...opts
                });
            }
            throw err;
        }
    }

    function stopHeartbeat(profileId) {
        const sess = trackedSessions.get(profileId);
        if (sess?.heartbeatTimer) {
            clearInterval(sess.heartbeatTimer);
            sess.heartbeatTimer = null;
        }
    }

    function startHeartbeat(profileId) {
        const sess = trackedSessions.get(profileId);
        if (!sess || disposed) return;
        stopHeartbeat(profileId);
        const timer = setInterval(() => {
            if (disposed || !trackedSessions.has(profileId)) {
                clearInterval(timer);
                return;
            }
            const activeSess = trackedSessions.get(profileId);
            if (!activeSess) {
                clearInterval(timer);
                return;
            }
            const cfg = resolveCfg();
            if (normalizeServerOrigin(cfg.serverUrl) !== normalizeServerOrigin(activeSess.serverUrl)) {
                return;
            }
            const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(activeSess.serverUrl) : '';
            if (!cookie) return;
            void requestWithReknock(cfg, {
                path: `/api/sync/lease/${encodeURIComponent(profileId)}/heartbeat`,
                method: 'POST',
                cookie,
                contentType: 'application/json; charset=utf-8',
                accept: 'application/json',
                body: Buffer.from(JSON.stringify({
                    machineName,
                    leaseToken: activeSess.leaseToken || undefined
                }), 'utf8'),
                timeoutMs: 12_000
            }).then((res) => {
                if (res.status === 401 || res.status === 403 || res.status === 409) {
                    activeSess.leaseLost = true;
                    activeSess.leaseLostReason = res.json?.error || `HTTP ${res.status}`;
                    if (res.status === 401 || res.status === 403) {
                        stopHeartbeat(profileId);
                    }
                }
            }).catch(() => {});
        }, Math.max(1_000, Number(heartbeatIntervalMs) || LEASE_HEARTBEAT_INTERVAL_MS));
        timer.unref?.();
        sess.heartbeatTimer = timer;
    }

    async function releaseCloudLease(profileId, { leaseToken = '', serverUrl = '' } = {}) {
        const cfg = resolveCfg();
        const effectiveUrl = serverUrl || cfg.serverUrl;
        const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(effectiveUrl) : '';
        if (!cookie) return { ok: false, reason: 'no_cookie' };
        try {
            const res = await requestWithReknock({ ...cfg, serverUrl: effectiveUrl }, {
                path: `/api/sync/lease/${encodeURIComponent(profileId)}/release`,
                method: 'POST',
                cookie,
                contentType: 'application/json; charset=utf-8',
                accept: 'application/json',
                body: Buffer.from(JSON.stringify({ leaseToken: leaseToken || undefined }), 'utf8'),
                timeoutMs: 15_000
            });
            return { ok: res.status === 200, status: res.status };
        } catch (err) {
            return { ok: false, error: err?.message || String(err) };
        }
    }

    /**
     * Pull a cloud profile (Zstd-LDM tar.zst + CFXS binary frame, with verified SHA-256 skip)
     * and import it into local Studio state ready for local Camoufox launch.
     */
    async function pullAndPrepareProfile({
        profileId,
        profileName = '',
        forceStopCloud = false,
        forceTakeover = false,
        forceDiscardLocal = false
    } = {}) {
        const id = String(profileId || '').trim();
        if (!id) {
            throw Object.assign(new Error('请提供有效的 profileId'), { status: 400, code: 'missing_profile_id' });
        }
        return withProfileLock(id, async () => {
            const existingOp = inFlightOps.get(id);
            if (existingOp) {
                throw Object.assign(
                    new Error(existingOp.phase === 'pulling' ? '该环境正在拉取中，请稍候…' : '该环境正在上传同步到云端，请稍候完成后再打开。'),
                    { status: 409, code: 'sync_in_progress' }
                );
            }

            const cfg = resolveCfg();
            const pending = findPendingForProfile(cfg.serverUrl, id);
            if (pending && !forceDiscardLocal) {
                throw Object.assign(
                    new Error('该环境存在尚未上传到云端的本地改动，为防止覆盖丢失，请先点击「重试同步」上传后再打开。'),
                    { status: 409, code: 'pending_local_changes' }
                );
            }

            const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(cfg.serverUrl) : '';
            if (!cookie) {
                throw Object.assign(
                    new Error('请先在云端控制台登录账号后再本地打开环境。'),
                    { status: 401, code: 'cloud_unauthenticated' }
                );
            }

            // Compute deterministic cross-platform content digest of existing local profile dir so pull
            // hits 0-byte cache even immediately after a macOS -> Linux push (where tar.zst bytes differ!).
            let clientArchiveSha256 = '';
            let verifiedLocalDigest = '';
            try {
                const currentState = loadStudioState();
                const existingLocal = (currentState?.profiles || []).find((p) => p && p.id === id);
                if (existingLocal && typeof resolveProfileDir === 'function') {
                    const localDir = await Promise.resolve(resolveProfileDir(existingLocal, { forExport: true }));
                    if (localDir && fs.existsSync(localDir)) {
                        const actualDigest = await computeProfileDirContentDigestAsync(localDir);
                        if (actualDigest) {
                            verifiedLocalDigest = actualDigest;
                            const expectedDigest = getCachedLocalDigest(cfg.serverUrl, id);
                            if (expectedDigest && actualDigest === expectedDigest) {
                                clientArchiveSha256 = getCachedCloudSha256(cfg.serverUrl, id);
                            }
                        }
                    }
                }
            } catch {
                clientArchiveSha256 = '';
                verifiedLocalDigest = '';
            }

            const startedAt = Date.now();
            inFlightOps.set(id, { phase: 'pulling', profileId: id, profileName: profileName || id, startedAt });
            const syncDuplex = typeof getSyncDuplex === 'function' ? getSyncDuplex() : null;

            try {
                const pullRes = await requestWithReknock(cfg, {
                    path: '/api/sync/pull-profile',
                    method: 'POST',
                    cookie,
                    contentType: 'application/json; charset=utf-8',
                    accept: `${SYNC_FRAME_CONTENT_TYPE}, application/json`,
                    headers: { 'Accept-Encoding': 'zstd, gzip' },
                    body: Buffer.from(JSON.stringify({
                        profileId: id,
                        clientContentDigest: verifiedLocalDigest || undefined,
                        clientArchiveSha256: clientArchiveSha256 || undefined,
                        machineName,
                        acquireLease: true,
                        forceStopCloud: Boolean(forceStopCloud),
                        forceTakeover: Boolean(forceTakeover)
                    }), 'utf8'),
                    duplex: syncDuplex,
                    timeoutMs: 180_000
                });

                if (pullRes.status === 401) {
                    if (typeof setSessionCookie === 'function') setSessionCookie(cfg.serverUrl, '');
                    throw Object.assign(
                        new Error(pullRes.json?.error || '云端登录已过期，请重新登录后再试。'),
                        { status: 401, code: 'cloud_unauthenticated' }
                    );
                }

                let bundle = null;
                let archiveBuffer = null;
                let leaseInfo = null;
                let wireBytes = pullRes.wireBytes || 0;
                let archiveUnchanged = false;

                if (pullRes.status === 200 && pullRes.contentType.includes(SYNC_FRAME_CONTENT_TYPE)) {
                    const decoded = decodeSyncBinaryFrame(pullRes.rawBody, { duplex: syncDuplex });
                    bundle = decoded.meta?.bundle || null;
                    leaseInfo = decoded.meta?.lease || null;
                    archiveBuffer = decoded.archiveBuffer;
                    wireBytes = decoded.wireBytes;
                    archiveUnchanged = Boolean(decoded.meta?.archiveUnchanged || bundle?.archiveUnchanged);
                } else if (pullRes.status === 200 && pullRes.json?.ok && pullRes.json?.bundle) {
                    bundle = pullRes.json.bundle;
                    leaseInfo = pullRes.json.lease || null;
                    archiveUnchanged = Boolean(pullRes.json.archiveUnchanged || bundle?.archiveUnchanged);
                } else {
                    throw Object.assign(
                        new Error(pullRes.json?.error || `从云端拉取环境失败 (HTTP ${pullRes.status})`),
                        { status: pullRes.status || 502, code: pullRes.json?.code || 'pull_failed' }
                    );
                }

                if (!bundle || typeof bundle !== 'object') {
                    throw Object.assign(new Error('云端返回的环境同步包无效'), { status: 502, code: 'invalid_bundle' });
                }

                const resolvedName = bundle.profile?.name || profileName || id;
                const imported = await importBundleFn({
                    state: loadStudioState(),
                    saveState: (nextState) => saveStudioState(nextState, { immediate: true }),
                    bundle,
                    archiveBuffer,
                    resolveProfileDir: (profile) => resolveProfileDir(profile, { forExport: false }),
                    isProfileRunning,
                    mode: 'upsert',
                    targetProjectId: bundle.project?.id ?? bundle.profile?.project_id ?? null
                });

                // Only recompute local digest when we actually unpacked an archive (on cacheHit, keep verifiedLocalDigest!)
                let localDigestAfterPull = verifiedLocalDigest;
                if (!archiveUnchanged) {
                    try {
                        const postState = loadStudioState();
                        const importedProf = (postState?.profiles || []).find((p) => p && p.id === (imported.profileId || id));
                        if (importedProf && typeof resolveProfileDir === 'function') {
                            const localDir = await Promise.resolve(resolveProfileDir(importedProf, { forExport: true }));
                            localDigestAfterPull = await computeProfileDirContentDigestAsync(localDir);
                        }
                    } catch {
                        localDigestAfterPull = '';
                    }
                }
                const accountUser = normalizeAccountUser(leaseInfo?.username || resolveCurrentAccountUser());
                if (bundle.dataArchiveSha256 || localDigestAfterPull) {
                    setCachedSyncState(cfg.serverUrl, id, {
                        sha256: bundle.dataArchiveSha256 || '',
                        localDigest: localDigestAfterPull,
                        profileName: resolvedName,
                        accountUser
                    });
                }

                const compressedBytes = archiveUnchanged ? 0 : Number(imported.dataBytes ?? bundle.dataArchiveBytes ?? 0);
                const rawBytes = archiveUnchanged ? 0 : Number(
                    imported.rawBytes
                    || bundle.dataArchiveRawBytes
                    || Number(pullRes.headers['x-sync-raw-bytes'])
                    || 0
                );
                const codec = archiveUnchanged
                    ? 'unchanged'
                    : (imported.codec || bundle.dataArchiveCodec || String(pullRes.headers['x-sync-codec'] || '') || (compressedBytes > 0 ? 'tar.zst' : 'none'));
                const savedPct = computeSavedPct(rawBytes, wireBytes);
                const durationMs = Date.now() - startedAt;

                recordRecentSync({
                    profileId: id,
                    profileName: resolvedName,
                    direction: 'pull',
                    status: 'ok',
                    codec,
                    rawBytes,
                    compressedBytes,
                    wireBytes,
                    savedPct,
                    cacheHit: archiveUnchanged,
                    durationMs,
                    error: null
                });

                return {
                    ok: true,
                    profileId: imported.profileId || id,
                    profileName: imported.profileName || resolvedName,
                    action: imported.action,
                    cacheHit: archiveUnchanged,
                    codec,
                    rawBytes,
                    compressedBytes,
                    wireBytes,
                    savedPct,
                    durationMs,
                    leaseToken: leaseInfo?.leaseToken || '',
                    baseArchiveSha256: bundle.dataContentDigest || bundle.dataArchiveSha256 || leaseInfo?.baseArchiveSha256 || '',
                    accountUser
                };
            } catch (err) {
                recordRecentSync({
                    profileId: id,
                    profileName: profileName || id,
                    direction: 'pull',
                    status: 'error',
                    codec: null,
                    rawBytes: 0,
                    compressedBytes: 0,
                    wireBytes: 0,
                    savedPct: 0,
                    cacheHit: false,
                    durationMs: Date.now() - startedAt,
                    error: err?.message || String(err)
                });
                throw err;
            } finally {
                inFlightOps.delete(id);
            }
        });
    }

    function markSessionLaunched(profileId, {
        profileName = '',
        autoSync = true,
        leaseToken = '',
        baseArchiveSha256 = '',
        accountUser = ''
    } = {}) {
        const id = String(profileId || '').trim();
        if (!id) return;
        const cfg = resolveCfg();
        const resolvedUser = normalizeAccountUser(accountUser || resolveCurrentAccountUser());
        stopHeartbeat(id);
        const sess = {
            profileId: id,
            profileName: String(profileName || id),
            serverUrl: cfg.serverUrl,
            accountUser: resolvedUser,
            leaseToken: String(leaseToken || '').trim(),
            baseArchiveSha256: String(baseArchiveSha256 || '').trim().toLowerCase(),
            launchedAt: new Date().toISOString(),
            autoSync: Boolean(autoSync),
            leaseLost: false,
            leaseLostReason: null,
            heartbeatTimer: null
        };
        trackedSessions.set(id, sess);
        // Write-ahead session journal so an unclean crash/SIGKILL recovers into pendingQueue on restart!
        persisted.activeSessionJournal[id] = {
            profileId: sess.profileId,
            profileName: sess.profileName,
            serverUrl: sess.serverUrl,
            accountUser: sess.accountUser,
            leaseToken: sess.leaseToken,
            baseArchiveSha256: sess.baseArchiveSha256,
            autoSync: sess.autoSync,
            launchedAt: sess.launchedAt
        };
        markManualSyncable(id, false);
        savePersistedState();
        startHeartbeat(id);
    }

    async function waitForProfileUnlock(profileId) {
        const deadline = Date.now() + Math.max(0, Number(lockWaitMaxMs) || 0);
        let profileDir = null;
        try {
            const st = loadStudioState();
            const prof = (st?.profiles || []).find((p) => p && p.id === profileId);
            if (prof && typeof resolveProfileDir === 'function') {
                profileDir = await Promise.resolve(resolveProfileDir(prof, { forExport: true }));
            }
        } catch {
            profileDir = null;
        }

        let stillRunning = false;
        let stillLocked = false;
        while (true) {
            stillRunning = typeof isProfileRunning === 'function'
                ? Boolean(await Promise.resolve(isProfileRunning(profileId)))
                : false;
            stillLocked = stillRunning ? false : await hasFirefoxProfileLockAsync(profileDir);
            if (!stillRunning && !stillLocked) break;
            if (Date.now() >= deadline) {
                return { unlocked: false, stillRunning, stillLocked };
            }
            await sleep(LOCK_WAIT_POLL_MS);
        }
        if (sqliteSettleDelayMs > 0) {
            await sleep(sqliteSettleDelayMs);
        }
        // Final post-settle lock verification
        stillRunning = typeof isProfileRunning === 'function'
            ? Boolean(await Promise.resolve(isProfileRunning(profileId)))
            : false;
        stillLocked = stillRunning ? false : await hasFirefoxProfileLockAsync(profileDir);
        return { unlocked: !stillRunning && !stillLocked, stillRunning, stillLocked };
    }

    function schedulePendingRetry(qKey, profileId, attempts, meta = {}) {
        if (disposed) return;
        const prev = retryTimers.get(qKey);
        if (prev) clearTimeout(prev);
        const delayMs = RETRY_BACKOFF_MS[Math.min(Math.max(0, attempts - 1), RETRY_BACKOFF_MS.length - 1)];
        const nextRetryAt = new Date(Date.now() + delayMs).toISOString();
        const existing = persisted.pendingQueue.find((x) => x && x.key === qKey);
        if (existing) {
            existing.nextRetryAt = nextRetryAt;
            savePersistedState();
        }
        const timer = setTimeout(() => {
            retryTimers.delete(qKey);
            if (disposed) return;
            const queued = persisted.pendingQueue.find((x) => x && x.key === qKey);
            if (!queued || queued.authRequired) return;
            const cfg = resolveCfg();
            if (queued.serverUrl && normalizeServerOrigin(queued.serverUrl) !== normalizeServerOrigin(cfg.serverUrl)) {
                return;
            }
            const curUser = resolveCurrentAccountUser();
            if (queued.accountUser && curUser && normalizeAccountUser(queued.accountUser) !== curUser) {
                return;
            }
            void pushProfileToCloud(profileId, {
                auto: true,
                forcePush: true,
                profileName: queued.profileName || meta.profileName || '',
                serverUrl: queued.serverUrl || cfg.serverUrl,
                accountUser: queued.accountUser || '',
                leaseToken: queued.leaseToken || '',
                baseArchiveSha256: queued.baseArchiveSha256 || ''
            }).catch(() => {});
        }, delayMs);
        timer.unref?.();
        retryTimers.set(qKey, timer);
    }

    /**
     * Compress local profile directory with Zstd-LDM (tar.zst) + CFXS binary frame (plain Zstd metadata,
     * never training shared dict with credentials!) and upload to cloud POST /api/sync/push-profile.
     */
    async function pushProfileToCloud(profileId, {
        auto = false,
        forcePush = false,
        forceOverwrite = false,
        profileName = '',
        serverUrl = '',
        accountUser = '',
        leaseToken = '',
        baseArchiveSha256 = ''
    } = {}) {
        const id = String(profileId || '').trim();
        if (!id) {
            throw Object.assign(new Error('请提供有效的 profileId'), { status: 400, code: 'missing_profile_id' });
        }

        return withProfileLock(id, async () => {
            const cfg = resolveCfg();
            const targetServerUrl = serverUrl || cfg.serverUrl;
            const targetOrigin = normalizeServerOrigin(targetServerUrl);
            const currentOrigin = normalizeServerOrigin(cfg.serverUrl);
            const targetUser = normalizeAccountUser(accountUser || '');
            const currentUser = resolveCurrentAccountUser();

            const currentState = loadStudioState();
            const localMeta = (currentState?.profiles || []).find((p) => p && p.id === id);
            const resolvedName = localMeta?.name || profileName || id;
            const startedAt = Date.now();
            const qKey = queueKeyFor(targetServerUrl, targetUser, id);

            // Prevent cross-server or cross-account mis-upload of pending snapshots
            if (targetOrigin && currentOrigin && targetOrigin !== currentOrigin) {
                throw Object.assign(
                    new Error(`该待同步环境属于服务器 ${targetOrigin}，与当前连接的 ${currentOrigin} 不一致，已暂停上传。`),
                    { status: 409, code: 'server_mismatch' }
                );
            }
            if (targetUser && currentUser && targetUser !== currentUser) {
                throw Object.assign(
                    new Error(`该待同步环境属于账号 ${targetUser}，与当前登录账号 ${currentUser} 不一致，已暂停上传。`),
                    { status: 409, code: 'account_mismatch' }
                );
            }

            const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(targetServerUrl) : '';
            if (!cookie) {
                const errMsg = '云端登录已过期，本地改动已安全保留在待同步队列，重新登录后将自动压缩上传。';
                const prev = persisted.pendingQueue.find((x) => x && x.key === qKey);
                upsertPendingQueue({
                    key: qKey,
                    profileId: id,
                    profileName: resolvedName,
                    serverUrl: targetServerUrl,
                    accountUser: targetUser,
                    leaseToken,
                    baseArchiveSha256,
                    queuedAt: prev?.queuedAt || new Date().toISOString(),
                    attempts: (prev?.attempts || 0) + 1,
                    nextRetryAt: null,
                    lastError: errMsg,
                    authRequired: true
                });
                recordRecentSync({
                    profileId: id,
                    profileName: resolvedName,
                    direction: 'push',
                    status: 'auth_required',
                    codec: null,
                    rawBytes: 0,
                    compressedBytes: 0,
                    wireBytes: 0,
                    savedPct: 0,
                    cacheHit: false,
                    durationMs: Date.now() - startedAt,
                    error: errMsg
                });
                throw Object.assign(new Error(errMsg), { status: 401, code: 'cloud_unauthenticated' });
            }

            inFlightOps.set(id, { phase: 'pushing', profileId: id, profileName: resolvedName, startedAt });
            const syncDuplex = typeof getSyncDuplex === 'function' ? getSyncDuplex() : null;

            try {
                // Enforce browser exit & Firefox parent.lock release on EVERY upload entry point!
                const lockCheck = await waitForProfileUnlock(id);
                if (!lockCheck.unlocked) {
                    throw Object.assign(
                        new Error(lockCheck.stillRunning
                            ? '本地浏览器进程尚未完全退出，稍后将自动重试压缩上传。'
                            : '浏览器目录锁文件（parent.lock）尚未释放，稍后将自动重试压缩上传。'),
                        { status: 409, code: 'profile_locked', retryable: true }
                    );
                }

                let currentLocalDigest = '';
                try {
                    if (localMeta && typeof resolveProfileDir === 'function') {
                        const localDir = await Promise.resolve(resolveProfileDir(localMeta, { forExport: true }));
                        currentLocalDigest = await computeProfileDirContentDigestAsync(localDir);
                    }
                } catch {
                    currentLocalDigest = '';
                }

                const cachedLocalDigest = getCachedLocalDigest(targetServerUrl, id);
                if (!forcePush && cachedLocalDigest && currentLocalDigest && cachedLocalDigest === currentLocalDigest) {
                    const releaseRes = await releaseCloudLease(id, { leaseToken, serverUrl: targetServerUrl });
                    removeFromPendingQueue(id, targetServerUrl);
                    markManualSyncable(id, false);
                    const durationMs = Date.now() - startedAt;
                    recordRecentSync({
                        profileId: id,
                        profileName: resolvedName,
                        direction: 'push',
                        status: 'unchanged',
                        codec: 'unchanged',
                        rawBytes: 0,
                        compressedBytes: 0,
                        wireBytes: 0,
                        savedPct: 0,
                        cacheHit: true,
                        leaseReleased: Boolean(releaseRes.ok),
                        durationMs,
                        error: releaseRes.ok ? null : (releaseRes.error || '释放云端占用失败，将在租约到期后自动释放')
                    });
                    return {
                        ok: true,
                        profileId: id,
                        profileName: resolvedName,
                        unchanged: true,
                        leaseReleased: Boolean(releaseRes.ok),
                        codec: 'unchanged',
                        rawBytes: 0,
                        compressedBytes: 0,
                        wireBytes: 0,
                        savedPct: 0,
                        durationMs
                    };
                }

                const bundle = await exportBundleFn({
                    state: currentState,
                    profileId: id,
                    resolveProfileDir: (profile) => resolveProfileDir(profile, { forExport: true }),
                    isProfileRunning,
                    archiveCodec: 'tar.zst',
                    returnBinaryBuffer: true
                });

                const cachedSha = getCachedCloudSha256(targetServerUrl, id);
                const currentSha = String(bundle?.dataArchiveSha256 || '').trim().toLowerCase();

                if (!forcePush && cachedSha && currentSha && cachedSha === currentSha) {
                    const releaseRes = await releaseCloudLease(id, { leaseToken, serverUrl: targetServerUrl });
                    removeFromPendingQueue(id, targetServerUrl);
                    markManualSyncable(id, false);
                    const durationMs = Date.now() - startedAt;
                    recordRecentSync({
                        profileId: id,
                        profileName: bundle.profile?.name || resolvedName,
                        direction: 'push',
                        status: 'unchanged',
                        codec: 'unchanged',
                        rawBytes: 0,
                        compressedBytes: 0,
                        wireBytes: 0,
                        savedPct: 0,
                        cacheHit: true,
                        leaseReleased: Boolean(releaseRes.ok),
                        durationMs,
                        error: null
                    });
                    return {
                        ok: true,
                        profileId: id,
                        profileName: bundle.profile?.name || resolvedName,
                        unchanged: true,
                        leaseReleased: Boolean(releaseRes.ok),
                        codec: 'unchanged',
                        rawBytes: 0,
                        compressedBytes: 0,
                        wireBytes: 0,
                        savedPct: 0,
                        durationMs
                    };
                }

                const archiveBuffer = bundle.archiveBuffer || null;
                const frameMeta = {
                    bundle,
                    mode: 'upsert',
                    dataOnly: true,
                    targetProjectId: bundle.project?.id ?? bundle.profile?.project_id ?? null,
                    releaseLease: true,
                    leaseToken: leaseToken || undefined,
                    baseArchiveSha256: baseArchiveSha256 || undefined,
                    forceOverwrite: Boolean(forceOverwrite)
                };
                // Never feed credential-bearing sync metadata into shared Zstd dictionary; use plain Zstd metadata + tar.zst archive!
                const encoded = encodeSyncBinaryFrame({
                    meta: frameMeta,
                    archiveBuffer,
                    duplex: null,
                    allowDict: false,
                    feedToTrainer: false
                });
                let usedWireBytes = encoded.wireBytes;

                let pushRes = await requestWithReknock({ ...cfg, serverUrl: targetServerUrl }, {
                    path: '/api/sync/push-profile',
                    method: 'POST',
                    cookie,
                    contentType: SYNC_FRAME_CONTENT_TYPE,
                    accept: 'application/json',
                    headers: { 'Accept-Encoding': 'zstd, gzip' },
                    body: encoded.frame,
                    duplex: syncDuplex,
                    timeoutMs: 180_000
                });

                // Fallback to JSON if an older gateway rejects binary frame with 415
                if (pushRes.status === 415) {
                    const legacyBundle = {
                        ...bundle,
                        dataArchiveBase64: archiveBuffer ? archiveBuffer.toString('base64') : null
                    };
                    const legacyBody = Buffer.from(JSON.stringify({
                        bundle: legacyBundle,
                        mode: 'upsert',
                        dataOnly: true,
                        targetProjectId: frameMeta.targetProjectId,
                        releaseLease: true,
                        leaseToken: leaseToken || undefined,
                        baseArchiveSha256: baseArchiveSha256 || undefined,
                        forceOverwrite: Boolean(forceOverwrite)
                    }), 'utf8');
                    usedWireBytes = legacyBody.length;
                    pushRes = await requestWithReknock({ ...cfg, serverUrl: targetServerUrl }, {
                        path: '/api/sync/push-profile',
                        method: 'POST',
                        cookie,
                        contentType: 'application/json; charset=utf-8',
                        accept: 'application/json',
                        body: legacyBody,
                        duplex: syncDuplex,
                        timeoutMs: 180_000
                    });
                }

                if (pushRes.status === 401) {
                    if (typeof setSessionCookie === 'function') setSessionCookie(targetServerUrl, '');
                    const errMsg = pushRes.json?.error || '云端登录已过期，重新登录后将自动继续上传同步。';
                    const prev = persisted.pendingQueue.find((x) => x && x.key === qKey);
                    upsertPendingQueue({
                        key: qKey,
                        profileId: id,
                        profileName: bundle.profile?.name || resolvedName,
                        serverUrl: targetServerUrl,
                        accountUser: targetUser,
                        leaseToken,
                        baseArchiveSha256,
                        queuedAt: prev?.queuedAt || new Date().toISOString(),
                        attempts: (prev?.attempts || 0) + 1,
                        nextRetryAt: null,
                        lastError: errMsg,
                        authRequired: true
                    });
                    throw Object.assign(new Error(errMsg), { status: 401, code: 'cloud_unauthenticated' });
                }

                if (pushRes.status !== 200 || !pushRes.json?.ok) {
                    throw Object.assign(
                        new Error(pushRes.json?.error || `上传同步失败 (HTTP ${pushRes.status})`),
                        { status: pushRes.status || 502, code: pushRes.json?.code || 'push_failed' }
                    );
                }

                if (currentSha || currentLocalDigest) {
                    setCachedSyncState(targetServerUrl, id, {
                        sha256: currentSha,
                        localDigest: currentLocalDigest,
                        profileName: bundle.profile?.name || resolvedName,
                        accountUser: targetUser
                    });
                }
                removeFromPendingQueue(id, targetServerUrl);
                markManualSyncable(id, false);

                const compressedBytes = Number(pushRes.json.dataBytes ?? bundle.dataArchiveBytes ?? 0);
                const rawBytes = Number(pushRes.json.rawBytes ?? bundle.dataArchiveRawBytes ?? 0);
                const wireBytes = Number(pushRes.json.wireBytes ?? usedWireBytes ?? compressedBytes);
                const codec = pushRes.json.codec || bundle.dataArchiveCodec || (compressedBytes > 0 ? 'tar.zst' : 'none');
                const savedPct = computeSavedPct(rawBytes, wireBytes);
                const durationMs = Date.now() - startedAt;

                recordRecentSync({
                    profileId: id,
                    profileName: pushRes.json.profileName || bundle.profile?.name || resolvedName,
                    direction: 'push',
                    status: 'ok',
                    codec,
                    rawBytes,
                    compressedBytes,
                    wireBytes,
                    savedPct,
                    cacheHit: false,
                    durationMs,
                    error: null
                });

                return {
                    ok: true,
                    profileId: pushRes.json.profileId || id,
                    profileName: pushRes.json.profileName || bundle.profile?.name || resolvedName,
                    action: pushRes.json.action || 'updated',
                    codec,
                    rawBytes,
                    compressedBytes,
                    wireBytes,
                    savedPct,
                    durationMs
                };
            } catch (err) {
                const isAuthErr = err?.status === 401 || err?.code === 'cloud_unauthenticated';
                const isPermanentReject =
                    (err?.status === 403 || err?.status === 404 || err?.status === 413) ||
                    (err?.status === 409 && !err?.retryable && err?.code !== 'cloud_session_active');
                const prev = persisted.pendingQueue.find((x) => x && x.key === qKey);
                const attempts = (prev?.attempts || 0) + 1;
                const errMsg = err?.message || String(err);

                if (isPermanentReject) {
                    // Keep visible in pendingQueue as non-auto-retrying error so user sees failure & can resolve/force-sync
                    upsertPendingQueue({
                        key: qKey,
                        profileId: id,
                        profileName: resolvedName,
                        serverUrl: targetServerUrl,
                        accountUser: targetUser,
                        leaseToken,
                        baseArchiveSha256,
                        queuedAt: prev?.queuedAt || new Date().toISOString(),
                        attempts,
                        nextRetryAt: null,
                        lastError: errMsg,
                        authRequired: false,
                        permanentFailure: true
                    });
                } else {
                    upsertPendingQueue({
                        key: qKey,
                        profileId: id,
                        profileName: resolvedName,
                        serverUrl: targetServerUrl,
                        accountUser: targetUser,
                        leaseToken,
                        baseArchiveSha256,
                        queuedAt: prev?.queuedAt || new Date().toISOString(),
                        attempts,
                        nextRetryAt: null,
                        lastError: errMsg,
                        authRequired: isAuthErr,
                        permanentFailure: false
                    });
                    if (!isAuthErr && (auto || err?.retryable)) {
                        schedulePendingRetry(qKey, id, attempts, { profileName: resolvedName });
                    }
                }
                recordRecentSync({
                    profileId: id,
                    profileName: resolvedName,
                    direction: 'push',
                    status: isAuthErr ? 'auth_required' : 'error',
                    codec: null,
                    rawBytes: 0,
                    compressedBytes: 0,
                    wireBytes: 0,
                    savedPct: 0,
                    cacheHit: false,
                    durationMs: Date.now() - startedAt,
                    error: errMsg
                });
                throw err;
            } finally {
                inFlightOps.delete(id);
            }
        });
    }

    /**
     * Triggered automatically when a local Camoufox browser window closes, OR explicitly by "关闭并同步".
     * Write-ahead persists into pendingQueue BEFORE uploading so an abrupt App exit never drops the sync job.
     * Shares a single in-flight promise per profileId so concurrent red-X + button click both observe real outcome.
     */
    async function handleProfileSessionEnded(profileId, { skipAutoSync = false, forceSync = false } = {}) {
        const id = String(profileId || '').trim();
        if (!id) return { ok: true, ignored: true };

        if (inFlightClosePromises.has(id)) {
            return await inFlightClosePromises.get(id);
        }

        const tracked = trackedSessions.get(id);
        if (!tracked) {
            return { ok: true, ignored: true };
        }

        const run = (async () => {
            stopHeartbeat(id);
            trackedSessions.delete(id);
            delete persisted.activeSessionJournal[id];

            const shouldUpload = forceSync || (!skipAutoSync && persisted.autoSyncOnClose && tracked.autoSync);
            if (!shouldUpload) {
                markManualSyncable(id, true);
                savePersistedState();
                const rel = await releaseCloudLease(id, {
                    leaseToken: tracked.leaseToken,
                    serverUrl: tracked.serverUrl
                });
                return { ok: true, skippedAutoSync: true, leaseReleased: Boolean(rel.ok) };
            }

            // Write-ahead persist into pendingQueue BEFORE awaiting unlock/upload (zero data loss on kill!)
            const qKey = queueKeyFor(tracked.serverUrl, tracked.accountUser, id);
            upsertPendingQueue({
                key: qKey,
                profileId: id,
                profileName: tracked.profileName,
                serverUrl: tracked.serverUrl,
                accountUser: tracked.accountUser,
                leaseToken: tracked.leaseToken,
                baseArchiveSha256: tracked.baseArchiveSha256,
                queuedAt: new Date().toISOString(),
                attempts: 0,
                nextRetryAt: null,
                lastError: '浏览器已关闭，正在压缩同步到云端…',
                authRequired: false,
                permanentFailure: false
            });

            return await pushProfileToCloud(id, {
                auto: !forceSync,
                forcePush: false,
                profileName: tracked.profileName,
                serverUrl: tracked.serverUrl,
                accountUser: tracked.accountUser,
                leaseToken: tracked.leaseToken,
                baseArchiveSha256: tracked.baseArchiveSha256
            });
        })();

        inFlightClosePromises.set(id, run);
        try {
            return await run;
        } finally {
            if (inFlightClosePromises.get(id) === run) {
                inFlightClosePromises.delete(id);
            }
        }
    }

    async function retryPendingQueue({ forceOverwrite = false } = {}) {
        if (pendingFlushPromise) return await pendingFlushPromise;
        pendingFlushPromise = (async () => {
            const cfg = resolveCfg();
            const currentOrigin = normalizeServerOrigin(cfg.serverUrl);
            const currentUser = resolveCurrentAccountUser();
            const snapshot = persisted.pendingQueue.slice();
            const results = [];
            for (const item of snapshot) {
                if (!item?.profileId) continue;
                if (trackedSessions.has(item.profileId)) continue;
                if (item.serverUrl && normalizeServerOrigin(item.serverUrl) !== currentOrigin) {
                    continue;
                }
                if (item.accountUser && currentUser && normalizeAccountUser(item.accountUser) !== currentUser) {
                    continue;
                }
                try {
                    const res = await pushProfileToCloud(item.profileId, {
                        auto: false,
                        forcePush: true,
                        forceOverwrite: Boolean(forceOverwrite),
                        profileName: item.profileName,
                        serverUrl: item.serverUrl || cfg.serverUrl,
                        accountUser: item.accountUser || '',
                        leaseToken: item.leaseToken || '',
                        baseArchiveSha256: item.baseArchiveSha256 || ''
                    });
                    results.push({ profileId: item.profileId, profileName: item.profileName, ok: true, ...res });
                } catch (err) {
                    results.push({
                        profileId: item.profileId,
                        profileName: item.profileName,
                        ok: false,
                        error: err?.message || String(err)
                    });
                }
            }
            return { ok: true, results, remaining: persisted.pendingQueue.length };
        })();
        try {
            return await pendingFlushPromise;
        } finally {
            pendingFlushPromise = null;
        }
    }

    function notifyAuthCookieUpdated(serverUrl, cookiePair = '') {
        if (disposed) return;
        const targetOrigin = normalizeServerOrigin(serverUrl);
        const cleanCookie = String(cookiePair || '').trim();
        const prevCookie = lastCookieByOrigin.get(targetOrigin) || '';
        if (cleanCookie && cleanCookie === prevCookie) {
            return; // Ignore routine /cloud-proxy 200 responses with unchanged cookie (preserves retry backoff!)
        }
        lastCookieByOrigin.set(targetOrigin, cleanCookie);
        if (!cleanCookie) return;

        const currentUser = resolveCurrentAccountUser();
        const hasMatchingPending = persisted.pendingQueue.some((x) => {
            if (!x) return false;
            if (x.serverUrl && normalizeServerOrigin(x.serverUrl) !== targetOrigin) return false;
            if (x.accountUser && currentUser && normalizeAccountUser(x.accountUser) !== currentUser) return false;
            return !x.permanentFailure;
        });
        if (!hasMatchingPending) return;
        setTimeout(() => {
            if (disposed) return;
            void retryPendingQueue().catch(() => {});
        }, 500).unref?.();
    }

    /**
     * Persist active cloud-managed sessions into pendingQueue BEFORE browsers are torn down
     * so even an immediate Tauri SIGKILL never loses a pending upload!
     */
    function persistActiveSessionsForShutdown() {
        const cfg = resolveCfg();
        for (const [id, sess] of trackedSessions.entries()) {
            if (!persisted.autoSyncOnClose || !sess?.autoSync) continue;
            const qKey = queueKeyFor(sess.serverUrl || cfg.serverUrl, sess.accountUser, id);
            upsertPendingQueue({
                key: qKey,
                profileId: id,
                profileName: sess.profileName || id,
                serverUrl: sess.serverUrl || cfg.serverUrl,
                accountUser: sess.accountUser || '',
                leaseToken: sess.leaseToken || '',
                baseArchiveSha256: sess.baseArchiveSha256 || '',
                queuedAt: new Date().toISOString(),
                attempts: 0,
                nextRetryAt: null,
                lastError: '应用退出前等待压缩同步到云端',
                authRequired: false,
                permanentFailure: false
            });
        }
    }

    async function flushOnShutdown({ timeoutMs = 4500 } = {}) {
        persistActiveSessionsForShutdown();
        for (const id of [...trackedSessions.keys()]) {
            stopHeartbeat(id);
            trackedSessions.delete(id);
            delete persisted.activeSessionJournal[id];
        }
        savePersistedState();
        if (persisted.pendingQueue.length === 0) return;
        await Promise.race([
            retryPendingQueue().catch(() => {}),
            sleep(timeoutMs)
        ]);
    }

    function setPrefs({ autoSyncOnClose } = {}) {
        if (typeof autoSyncOnClose === 'boolean') {
            persisted.autoSyncOnClose = autoSyncOnClose;
            savePersistedState();
        }
        return { autoSyncOnClose: persisted.autoSyncOnClose };
    }

    function getStatus() {
        const cfg = resolveCfg();
        const curOrigin = normalizeServerOrigin(cfg.serverUrl);
        return {
            supported: true,
            autoSyncOnClose: persisted.autoSyncOnClose,
            machineName,
            activeSessions: [...trackedSessions.values()].map((s) => ({
                profileId: s.profileId,
                profileName: s.profileName,
                launchedAt: s.launchedAt,
                autoSync: s.autoSync,
                leaseLost: Boolean(s.leaseLost),
                leaseLostReason: s.leaseLostReason || null
            })),
            inFlight: [...inFlightOps.values()],
            pendingQueue: persisted.pendingQueue
                .filter((x) => !x.serverUrl || normalizeServerOrigin(x.serverUrl) === curOrigin)
                .slice(),
            manualSyncableIds: (persisted.manualSyncableIds || []).slice(),
            recentSyncs: persisted.recentSyncs.slice(0, 15)
        };
    }

    function isTrackedSession(profileId) {
        const id = String(profileId || '').trim();
        return Boolean(id && trackedSessions.has(id));
    }

    function dispose() {
        disposed = true;
        for (const id of [...trackedSessions.keys()]) {
            stopHeartbeat(id);
        }
        trackedSessions.clear();
        for (const timer of retryTimers.values()) {
            clearTimeout(timer);
        }
        retryTimers.clear();
    }

    return {
        pullAndPrepareProfile,
        markSessionLaunched,
        isTrackedSession,
        pushProfileToCloud,
        handleProfileSessionEnded,
        releaseCloudLease,
        retryPendingQueue,
        notifyAuthCookieUpdated,
        persistActiveSessionsForShutdown,
        flushOnShutdown,
        setPrefs,
        getStatus,
        dispose
    };
}
