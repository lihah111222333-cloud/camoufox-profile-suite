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
    SYNC_LDM_WINDOW_LOG,
    SYNC_STREAM_CONTENT_TYPE,
    createSyncDictCatalog,
    createSyncEnvelopeReadStream,
    encodeSyncStreamHeader,
    normalizeDictSha256,
    readSyncStreamHeader
} from '../shared/zstd-stream-sync.mjs';
import {
    decodeKnockToken,
    normalizeCloudConfig,
    requestCloudGatewayBinary,
    sendCloudKnockSequence,
    streamCloudGatewayRequest
} from './cloud-bridge.mjs';
import {
    SYNC_EXCLUDED_PATTERNS,
    computeProfileDirContentDigestAsync,
    exportProfileSyncBundle,
    exportProfileSyncStream,
    importProfileSyncBundle,
    importProfileSyncStream
} from './profile-sync.mjs';

export { computeProfileDirContentDigestAsync };

const execFileAsync = promisify(execFile);

const LEASE_HEARTBEAT_INTERVAL_MS = 30_000;
const LOCK_WAIT_POLL_MS = 150;
const LOCK_WAIT_MAX_MS = 5_000;
const SQLITE_SETTLE_DELAY_MS = 300;
const MAX_RECENT_SYNCS = 40;
const RETRY_BACKOFF_MS = [5_000, 15_000, 45_000, 120_000];
const DEFAULT_LOAD_PROBE_TIMEOUT_MS = 3_500;
const DEFAULT_BUSY_PROBE_RTT_MS = 1_500;
const DEFAULT_BUSY_BASE_DELAY_MS = 5_000;
const DEFAULT_BUSY_MAX_DELAY_MS = 30_000;
const DEFAULT_WATCHDOG_INTERVAL_MS = 30_000;

function isAbortError(err) {
    return Boolean(err && (err.name === 'AbortError' || err.code === 'ABORT_ERR'));
}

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
        if (files.length === 0) return '';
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
    streamGatewayRequest = streamCloudGatewayRequest,
    sendKnockSequence = sendCloudKnockSequence,
    exportBundleFn = exportProfileSyncBundle,
    exportStreamFn = exportProfileSyncStream,
    importBundleFn = importProfileSyncBundle,
    importStreamFn = importProfileSyncStream,
    machineName = os.hostname(),
    sleep = defaultSleep,
    heartbeatIntervalMs = LEASE_HEARTBEAT_INTERVAL_MS,
    lockWaitMaxMs = LOCK_WAIT_MAX_MS,
    sqliteSettleDelayMs = SQLITE_SETTLE_DELAY_MS,
    loadProbeTimeoutMs = DEFAULT_LOAD_PROBE_TIMEOUT_MS,
    busyProbeRttMs = DEFAULT_BUSY_PROBE_RTT_MS,
    busyBaseDelayMs = DEFAULT_BUSY_BASE_DELAY_MS,
    busyMaxDelayMs = DEFAULT_BUSY_MAX_DELAY_MS,
    retryBackoffMs = RETRY_BACKOFF_MS,
    watchdogIntervalMs = DEFAULT_WATCHDOG_INTERVAL_MS,
    serverLoadProber = null,
    onEvent = null
} = {}) {
    const effectiveRetryBackoffMs = Array.isArray(retryBackoffMs) && retryBackoffMs.length > 0
        ? retryBackoffMs
        : RETRY_BACKOFF_MS;
    const persistFile = stateDir ? path.join(stateDir, 'local-cloud-sync-state.json') : null;
    const syncDictCatalog = createSyncDictCatalog({
        dir: stateDir ? path.join(stateDir, 'sync-dicts') : path.join(os.tmpdir(), 'camoufox-client-sync-dicts'),
        maxPrevious: 2
    });
    const serverStreamCaps = new Map(); // origin -> { streamSupported: boolean, dictSha256: string|null, checkedAt: number }
    const inFlightDictFetches = new Map(); // `${origin}:${sha256}` -> Promise<entry|null>
    const usesCustomBinaryTransport = requestGatewayBinary !== requestCloudGatewayBinary && streamGatewayRequest === streamCloudGatewayRequest;
    const usesCustomBundleCodecs = (exportBundleFn !== exportProfileSyncBundle && exportStreamFn === exportProfileSyncStream)
        || (importBundleFn !== importProfileSyncBundle && importStreamFn === importProfileSyncStream);

    let persisted = {
        autoSyncOnClose: true,
        profileHashes: {},     // `${origin}::${profileId}` -> { sha256, localDigest, profileName, accountUser, updatedAt }
        activeSessionJournal: {}, // profileId -> { profileId, profileName, serverUrl, accountUser, leaseToken, baseArchiveSha256, autoSync, launchedAt }
        pendingQueue: [],      // [{ key, profileId, profileName, serverUrl, accountUser, leaseToken, baseArchiveSha256, queuedAt, attempts, nextRetryAt, lastError, authRequired }]
        recentSyncs: [],       // [...]
        manualSyncableIds: []  // profiles closed while autoSyncOnClose=false so UI can offer manual upload
    };

    const trackedSessions = new Map();     // profileId -> { profileId, profileName, serverUrl, accountUser, leaseToken, baseArchiveSha256, launchedAt, heartbeatTimer, autoSync, hadPendingLocalChanges }
    const inFlightOps = new Map();         // profileId -> { phase: 'pulling' | 'pushing', profileId, profileName, startedAt }
    const activeUploadControllers = new Map(); // profileId -> AbortController (preempted when user reopens locally)
    const inFlightClosePromises = new Map(); // profileId -> Promise
    const profileMutexChains = new Map();  // profileId -> Promise tail
    const retryTimers = new Map();         // queueKey -> Timeout
    const lastCookieByOrigin = new Map();  // origin -> cookie string (dedup cookie-change trigger)
    let pendingFlushPromise = null;
    let backgroundDrainTimer = null;
    let backgroundDrainPromise = null;
    let watchdogTimer = null;
    let lastServerLoad = null;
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

    function runPendingWatchdogTick() {
        if (disposed || backgroundDrainPromise || pendingFlushPromise) return;
        const cfg = resolveCfg();
        const currentOrigin = normalizeServerOrigin(cfg.serverUrl);
        if (!currentOrigin) return;
        const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(cfg.serverUrl) : '';
        if (!cookie) return;
        const currentUser = resolveCurrentAccountUser();
        const now = Date.now();
        let mutated = false;
        let hasReady = false;
        for (const item of persisted.pendingQueue) {
            if (!item?.profileId || item.permanentFailure) continue;
            if (item.serverUrl && normalizeServerOrigin(item.serverUrl) !== currentOrigin) continue;
            if (item.accountUser && currentUser && normalizeAccountUser(item.accountUser) !== currentUser) continue;
            if (item.authRequired) {
                item.authRequired = false;
                item.nextRetryAt = null;
                mutated = true;
            }
            if (trackedSessions.has(item.profileId) || inFlightOps.has(item.profileId)) continue;
            const retryAt = item.nextRetryAt ? Date.parse(item.nextRetryAt) : 0;
            if (!item.nextRetryAt || !Number.isFinite(retryAt) || retryAt <= now) {
                hasReady = true;
            }
        }
        if (mutated) savePersistedState();
        if (hasReady) {
            scheduleBackgroundDrain(0);
        }
    }

    if (Number(watchdogIntervalMs) > 0) {
        watchdogTimer = setInterval(runPendingWatchdogTick, Math.max(50, Number(watchdogIntervalMs)));
        watchdogTimer.unref?.();
    }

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

    async function streamWithReknock(cfg, opts) {
        const invokeOnce = () => streamGatewayRequest(cfg.serverUrl, {
            tlsFingerprintSha256: cfg.tlsFingerprintSha256,
            ...opts
        });
        if (opts?.bodyStream) {
            return await invokeOnce();
        }
        try {
            return await invokeOnce();
        } catch (err) {
            if (isAbortError(err)) throw err;
            if (isTransientNetworkError(err) && await maybeAutoReknock(cfg)) {
                return await invokeOnce();
            }
            throw err;
        }
    }

    function noteServerStreamHeaders(serverUrl, cookie, headers = {}) {
        const origin = normalizeServerOrigin(serverUrl);
        if (!origin || !headers || typeof headers !== 'object') return;
        const streamSup = String(headers['x-sync-stream-supported'] || '').trim() === '1';
        const rawSha = headers['x-sync-dict-sha256'];
        const advSha = normalizeDictSha256(Array.isArray(rawSha) ? rawSha[0] : rawSha);
        if (streamSup || advSha) {
            const prev = serverStreamCaps.get(origin);
            serverStreamCaps.set(origin, {
                streamSupported: true,
                dictSha256: advSha || prev?.dictSha256 || null,
                checkedAt: Date.now()
            });
            if (advSha && cookie && !syncDictCatalog.getDict(advSha)) {
                void fetchServerSyncDict({ ...resolveCfg(), serverUrl }, cookie, advSha).catch(() => {});
            }
        }
    }

    async function fetchServerSyncDict(cfg, cookie, targetSha256) {
        const cleanSha = normalizeDictSha256(targetSha256);
        const origin = normalizeServerOrigin(cfg?.serverUrl);
        if (!cleanSha || !origin || !cookie) return null;
        const cached = syncDictCatalog.getDict(cleanSha);
        if (cached) return cached;

        const lockKey = `${origin}:${cleanSha}`;
        if (inFlightDictFetches.has(lockKey)) {
            return await inFlightDictFetches.get(lockKey);
        }
        const task = (async () => {
            try {
                const res = await streamWithReknock(cfg, {
                    path: `/api/sync/dict/objects/${cleanSha}`,
                    method: 'GET',
                    cookie,
                    accept: 'application/zstd, application/octet-stream',
                    streamResponse: true,
                    timeoutMs: 120_000
                });
                if (res.status !== 200 || !res.stream) return null;
                return await syncDictCatalog.storeClientFetchedDictStream(cleanSha, res.stream);
            } catch {
                return null;
            } finally {
                inFlightDictFetches.delete(lockKey);
            }
        })();
        inFlightDictFetches.set(lockKey, task);
        return await task;
    }

    async function resolveServerStreamCapabilities(cfg, cookie, { forceManifest = false, signal = null } = {}) {
        if (usesCustomBinaryTransport || usesCustomBundleCodecs) {
            return { streamSupported: false, dictEntry: null };
        }
        const origin = normalizeServerOrigin(cfg?.serverUrl);
        if (!origin || !cookie) {
            return { streamSupported: false, dictEntry: null };
        }
        const now = Date.now();
        const cachedCap = serverStreamCaps.get(origin);
        if (!forceManifest && cachedCap && (now - cachedCap.checkedAt) < 60_000) {
            if (!cachedCap.streamSupported) {
                return { streamSupported: false, dictEntry: null };
            }
            const dictEntry = cachedCap.dictSha256
                ? (syncDictCatalog.getDict(cachedCap.dictSha256) || await fetchServerSyncDict(cfg, cookie, cachedCap.dictSha256))
                : null;
            return { streamSupported: true, dictEntry };
        }

        try {
            const manRes = await requestWithReknock(cfg, {
                path: '/api/sync/dict/manifest',
                method: 'GET',
                cookie,
                accept: 'application/json',
                signal,
                timeoutMs: 15_000
            });
            if (manRes.status === 200 && manRes.json?.ok) {
                const curSha = normalizeDictSha256(manRes.json?.current?.sha256);
                serverStreamCaps.set(origin, {
                    streamSupported: true,
                    dictSha256: curSha || null,
                    checkedAt: Date.now()
                });
                const dictEntry = curSha
                    ? (syncDictCatalog.getDict(curSha) || await fetchServerSyncDict(cfg, cookie, curSha))
                    : null;
                return { streamSupported: true, dictEntry };
            }
            if (manRes.status === 404) {
                serverStreamCaps.set(origin, {
                    streamSupported: false,
                    dictSha256: null,
                    checkedAt: Date.now()
                });
                return { streamSupported: false, dictEntry: null };
            }
        } catch (err) {
            if (isAbortError(err)) throw err;
            // If we previously confirmed stream support on this origin, keep it; otherwise probe failed
            if (cachedCap?.streamSupported) {
                const dictEntry = cachedCap.dictSha256 ? syncDictCatalog.getDict(cachedCap.dictSha256) : null;
                return { streamSupported: true, dictEntry };
            }
        }
        return { streamSupported: Boolean(cachedCap?.streamSupported), dictEntry: null };
    }

    async function requestWithReknock(cfg, opts) {
        try {
            return await requestGatewayBinary(cfg.serverUrl, {
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                ...opts
            });
        } catch (err) {
            if (isAbortError(err)) throw err;
            if (isTransientNetworkError(err) && await maybeAutoReknock(cfg)) {
                return await requestGatewayBinary(cfg.serverUrl, {
                    tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                    ...opts
                });
            }
            throw err;
        }
    }

    function abortBackgroundUploadForProfile(profileId, reason = 'reopened_locally') {
        const id = String(profileId || '').trim();
        if (!id) return false;
        // Cancel any scheduled retry timer for this profile so background retries don't race reopen
        for (const [k, timer] of retryTimers.entries()) {
            if (k === id || k.endsWith(`::${id}`)) {
                clearTimeout(timer);
                retryTimers.delete(k);
            }
        }
        const ctrl = activeUploadControllers.get(id);
        let aborted = false;
        if (ctrl) {
            try { ctrl.abort(reason); } catch {}
            aborted = true;
        }
        // Keep other queued profiles draining even if this profile's retry timer was cancelled
        const cfg = resolveCfg();
        const currentOrigin = normalizeServerOrigin(cfg.serverUrl);
        const currentUser = resolveCurrentAccountUser();
        const hasOtherPending = persisted.pendingQueue.some((x) => {
            if (!x?.profileId || x.profileId === id) return false;
            if (x.authRequired || x.permanentFailure) return false;
            if (trackedSessions.has(x.profileId) || inFlightOps.has(x.profileId)) return false;
            if (x.serverUrl && currentOrigin && normalizeServerOrigin(x.serverUrl) !== currentOrigin) return false;
            if (x.accountUser && currentUser && normalizeAccountUser(x.accountUser) !== currentUser) return false;
            return true;
        });
        if (hasOtherPending && !backgroundDrainTimer && !backgroundDrainPromise) {
            scheduleBackgroundDrain(500);
        }
        return aborted;
    }

    function applyRttUploadCap(serverRecommendedBps, rttMs) {
        const base = Number(serverRecommendedBps) > 0 ? Number(serverRecommendedBps) : (960 * 1024);
        const rtt = Number(rttMs) || 0;
        if (rtt >= busyProbeRttMs) return Math.min(base, 192 * 1024);
        if (rtt >= 1000) return Math.min(base, 256 * 1024);
        if (rtt >= 600) return Math.min(base, 512 * 1024);
        return base;
    }

    async function probeServerSyncLoad(cfg, cookie) {
        const startedAt = Date.now();
        if (typeof serverLoadProber === 'function') {
            try {
                const custom = await Promise.resolve(serverLoadProber({ cfg, cookie }));
                if (custom && typeof custom === 'object') {
                    const busy = Boolean(custom.busy || custom.level === 'busy' || custom.level === 'high' || custom.level === 'critical');
                    const level = custom.level || (busy ? 'high' : 'idle');
                    const rttMs = Number(custom.rttMs) || (Date.now() - startedAt);
                    const recUp = applyRttUploadCap(custom.recommendedUploadBps, rttMs);
                    lastServerLoad = {
                        level,
                        busy,
                        rttMs,
                        recommendedDelayMs: Number(custom.recommendedDelayMs) || (busy ? busyBaseDelayMs : 0),
                        recommendedUploadBps: recUp,
                        recommendedDownloadBps: Number(custom.recommendedDownloadBps) || 0,
                        watermarkPct: Number(custom.watermarkPct ?? custom.bandwidth?.watermarkPct) || 0,
                        bandwidth: custom.bandwidth || null,
                        activeUploads: Number(custom.activeUploads) || 0,
                        activeStreams: Number(custom.activeStreams) || 0,
                        checkedAt: new Date().toISOString()
                    };
                    return lastServerLoad;
                }
            } catch (err) {
                lastServerLoad = {
                    level: 'busy',
                    busy: true,
                    rttMs: Date.now() - startedAt,
                    recommendedDelayMs: busyBaseDelayMs,
                    recommendedUploadBps: 192 * 1024,
                    recommendedDownloadBps: 0,
                    watermarkPct: 100,
                    bandwidth: null,
                    activeUploads: 0,
                    activeStreams: 0,
                    checkedAt: new Date().toISOString(),
                    error: err?.message || String(err)
                };
                return lastServerLoad;
            }
        }
        try {
            const res = await requestWithReknock(cfg, {
                path: '/api/sync/load',
                method: 'GET',
                cookie,
                accept: 'application/json',
                timeoutMs: Math.max(500, Number(loadProbeTimeoutMs) || DEFAULT_LOAD_PROBE_TIMEOUT_MS)
            });
            noteServerStreamHeaders(cfg.serverUrl, cookie, res.headers);
            const rttMs = Date.now() - startedAt;
            if (res.status === 200 && res.json?.ok) {
                const srvLevel = String(res.json.level || 'idle');
                const busy = Boolean(res.json.busy) || srvLevel === 'high' || srvLevel === 'critical' || rttMs >= busyProbeRttMs;
                const level = busy
                    ? (srvLevel === 'critical' ? 'critical' : 'high')
                    : ((srvLevel === 'moderate' || rttMs >= Math.max(600, Math.floor(busyProbeRttMs * 0.5))) ? 'moderate' : 'idle');
                const recommendedDelayMs = busy
                    ? Math.max(Number(res.json.recommendedDelayMs) || 0, busyBaseDelayMs)
                    : (level === 'moderate' ? Math.max(Number(res.json.recommendedDelayMs) || 0, 1500) : 0);
                const recommendedUploadBps = applyRttUploadCap(res.json.recommendedUploadBps, rttMs);
                const watermarkPct = Number(res.json.bandwidth?.watermarkPct) || 0;
                lastServerLoad = {
                    level,
                    busy,
                    rttMs,
                    recommendedDelayMs,
                    recommendedUploadBps,
                    recommendedDownloadBps: Number(res.json.recommendedDownloadBps) || 0,
                    watermarkPct,
                    bandwidth: res.json.bandwidth || null,
                    activeUploads: Number(res.json.activeUploads) || 0,
                    activeDownloads: Number(res.json.activeDownloads) || 0,
                    activeStreams: Number(res.json.activeStreams) || 0,
                    checkedAt: new Date().toISOString()
                };
                return lastServerLoad;
            }
            if (res.status === 404) {
                // Backward compatibility with older gateways without /api/sync/load: fall back to RTT probe
                const busy = rttMs >= busyProbeRttMs;
                lastServerLoad = {
                    level: busy ? 'high' : 'idle',
                    busy,
                    rttMs,
                    recommendedDelayMs: busy ? busyBaseDelayMs : 0,
                    recommendedUploadBps: applyRttUploadCap(960 * 1024, rttMs),
                    recommendedDownloadBps: 0,
                    watermarkPct: 0,
                    bandwidth: null,
                    activeUploads: 0,
                    activeStreams: 0,
                    checkedAt: new Date().toISOString()
                };
                return lastServerLoad;
            }
            const busy = res.status === 503 || res.status === 429 || rttMs >= busyProbeRttMs;
            lastServerLoad = {
                level: busy ? 'high' : 'idle',
                busy,
                rttMs,
                recommendedDelayMs: busy ? busyBaseDelayMs : 0,
                recommendedUploadBps: applyRttUploadCap(busy ? 256 * 1024 : 960 * 1024, rttMs),
                recommendedDownloadBps: 0,
                watermarkPct: 0,
                bandwidth: null,
                activeUploads: 0,
                activeStreams: 0,
                checkedAt: new Date().toISOString()
            };
            return lastServerLoad;
        } catch (err) {
            lastServerLoad = {
                level: 'high',
                busy: true,
                rttMs: Date.now() - startedAt,
                recommendedDelayMs: busyBaseDelayMs,
                recommendedUploadBps: 192 * 1024,
                recommendedDownloadBps: 0,
                watermarkPct: 100,
                bandwidth: null,
                activeUploads: 0,
                activeStreams: 0,
                checkedAt: new Date().toISOString(),
                error: err?.message || String(err)
            };
            return lastServerLoad;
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
        acquireLease = true,
        forceStopCloud = false,
        forceTakeover = false,
        forceDiscardLocal = false
    } = {}) {
        const id = String(profileId || '').trim();
        if (!id) {
            throw Object.assign(new Error('请提供有效的 profileId'), { status: 400, code: 'missing_profile_id' });
        }
        // Preempt any in-flight background upload for this profile so reopening NEVER waits for a slow upload!
        if (inFlightOps.get(id)?.phase === 'pushing') {
            abortBackgroundUploadForProfile(id, 'reopened_locally');
        }
        return withProfileLock(id, async () => {
            const existingOp = inFlightOps.get(id);
            if (existingOp && existingOp.phase === 'pulling') {
                throw Object.assign(
                    new Error('该环境正在拉取中，请稍候…'),
                    { status: 409, code: 'sync_in_progress' }
                );
            }

            const cfg = resolveCfg();
            const pending = findPendingForProfile(cfg.serverUrl, id);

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
            let hasLocalProfileDir = false;
            try {
                const currentState = loadStudioState();
                const existingLocal = (currentState?.profiles || []).find((p) => p && p.id === id);
                if (existingLocal && typeof resolveProfileDir === 'function') {
                    const localDir = await Promise.resolve(resolveProfileDir(existingLocal, { forExport: true }));
                    if (localDir && fs.existsSync(localDir)) {
                        hasLocalProfileDir = true;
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

            // If this machine already has local un-uploaded changes and local data exists on disk,
            // allow immediate reopen via lightweight metadataOnly check (0 archive bytes!) instead of blocking.
            // Local browser-data is preserved untouched unless another device diverged the cloud revision!
            const reuseLocalPending = Boolean(pending && !forceDiscardLocal && hasLocalProfileDir);

            const startedAt = Date.now();
            inFlightOps.set(id, { phase: 'pulling', profileId: id, profileName: profileName || id, startedAt });
            const syncDuplex = typeof getSyncDuplex === 'function' ? getSyncDuplex() : null;

            try {
                const pullReqPayload = Buffer.from(JSON.stringify({
                    profileId: id,
                    metadataOnly: reuseLocalPending ? true : undefined,
                    leaseToken: reuseLocalPending && pending?.leaseToken ? pending.leaseToken : undefined,
                    clientContentDigest: (!reuseLocalPending && verifiedLocalDigest) ? verifiedLocalDigest : undefined,
                    clientArchiveSha256: (!reuseLocalPending && clientArchiveSha256) ? clientArchiveSha256 : undefined,
                    machineName,
                    acquireLease: acquireLease !== false,
                    forceStopCloud: Boolean(forceStopCloud),
                    forceTakeover: Boolean(forceTakeover)
                }), 'utf8');

                let activeDict = null;
                if (!usesCustomBinaryTransport && !usesCustomBundleCodecs && !reuseLocalPending) {
                    const cap = await resolveServerStreamCapabilities(cfg, cookie).catch(() => ({ streamSupported: false, dictEntry: null }));
                    activeDict = cap.dictEntry || null;
                }

                const pullRes = (usesCustomBinaryTransport || usesCustomBundleCodecs)
                    ? await requestWithReknock(cfg, {
                        path: '/api/sync/pull-profile',
                        method: 'POST',
                        cookie,
                        contentType: 'application/json; charset=utf-8',
                        accept: `${SYNC_FRAME_CONTENT_TYPE}, application/json`,
                        headers: { 'Accept-Encoding': 'zstd, gzip' },
                        body: pullReqPayload,
                        duplex: syncDuplex,
                        timeoutMs: 180_000
                    })
                    : await streamWithReknock(cfg, {
                        path: '/api/sync/pull-profile',
                        method: 'POST',
                        cookie,
                        contentType: 'application/json; charset=utf-8',
                        accept: `${SYNC_STREAM_CONTENT_TYPE}, ${SYNC_FRAME_CONTENT_TYPE}, application/json`,
                        headers: {
                            'Accept-Encoding': 'zstd, gzip',
                            ...(activeDict ? { 'X-Sync-Accept-Dict-Sha256': activeDict.sha256 } : {})
                        },
                        body: pullReqPayload,
                        streamResponse: true,
                        duplex: syncDuplex,
                        timeoutMs: 600_000
                    });

                noteServerStreamHeaders(cfg.serverUrl, cookie, pullRes.headers);

                if (pullRes.status === 401) {
                    lastCookieByOrigin.delete(normalizeServerOrigin(cfg.serverUrl));
                    if (typeof setSessionCookie === 'function') setSessionCookie(cfg.serverUrl, '');
                    throw Object.assign(
                        new Error(pullRes.json?.error || '云端登录已过期，请重新登录后再试。'),
                        { status: 401, code: 'cloud_unauthenticated' }
                    );
                }

                let bundle = null;
                let archiveBuffer = null;
                let compressedStream = null;
                let streamDictEntry = null;
                let isLiveSyncStream = false;
                let leaseInfo = null;
                let wireBytes = pullRes.wireBytes || 0;
                let archiveUnchanged = false;

                if (pullRes.status === 200 && pullRes.stream && String(pullRes.contentType || '').includes(SYNC_STREAM_CONTENT_TYPE)) {
                    isLiveSyncStream = true;
                    let rxWire = 0;
                    const parsedHdr = await readSyncStreamHeader(pullRes.stream, {
                        onBytes: (n) => { rxWire += n; }
                    });
                    bundle = parsedHdr.meta?.bundle || null;
                    leaseInfo = parsedHdr.meta?.lease || null;
                    archiveUnchanged = Boolean(parsedHdr.meta?.archiveUnchanged || bundle?.archiveUnchanged);
                    compressedStream = (!archiveUnchanged && parsedHdr.hasPayloadStream) ? parsedHdr.payloadStream : null;
                    if (!compressedStream && parsedHdr.payloadStream && !parsedHdr.payloadStream.destroyed) {
                        try { parsedHdr.payloadStream.destroy(); } catch {}
                    }
                    if (compressedStream && parsedHdr.dictSha256) {
                        streamDictEntry = syncDictCatalog.getDict(parsedHdr.dictSha256)
                            || await fetchServerSyncDict(cfg, cookie, parsedHdr.dictSha256);
                        if (!streamDictEntry) {
                            try { compressedStream.destroy(); } catch {}
                            throw Object.assign(
                                new Error(`缺少服务端 16M 同步字典 (${parsedHdr.dictSha256.slice(0, 12)})`),
                                { status: 428, code: 'dict_missing' }
                            );
                        }
                    }
                    // rxWire is already tracked passively for both header and all payload chunks via readSyncStreamHeader({ onBytes });
                    // never attach a premature .on('data') here before importStreamFn pipes compressedStream!
                    wireBytes = rxWire;
                    // Attach getter so post-import wireBytes reflects total streamed bytes
                    pullRes._getStreamWireBytes = () => rxWire;
                } else if (pullRes.status === 200 && String(pullRes.contentType || '').includes(SYNC_FRAME_CONTENT_TYPE)) {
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
                    if (compressedStream && !compressedStream.destroyed) {
                        try { compressedStream.destroy(); } catch {}
                    }
                    throw Object.assign(new Error('云端返回的环境同步包无效'), { status: 502, code: 'invalid_bundle' });
                }

                const serverRevision = String(
                    bundle.dataContentDigest || bundle.dataArchiveSha256 || leaseInfo?.baseArchiveSha256 || ''
                ).trim().toLowerCase();

                if (reuseLocalPending) {
                    const pendingBase = String(pending?.baseArchiveSha256 || '').trim().toLowerCase();
                    const serverContent = String(bundle.dataContentDigest || '').trim().toLowerCase();
                    const serverSha = String(bundle.dataArchiveSha256 || '').trim().toLowerCase();
                    const baseMatchesServer = !pendingBase
                        || !/^[0-9a-f]{64}$/.test(pendingBase)
                        || (!serverContent && !serverSha)
                        || (serverContent && serverContent === pendingBase)
                        || (serverSha && serverSha === pendingBase);
                    if (!baseMatchesServer) {
                        if (compressedStream && !compressedStream.destroyed) {
                            try { compressedStream.destroy(); } catch {}
                        }
                        if (leaseInfo?.leaseToken && leaseInfo.leaseToken !== pending?.leaseToken) {
                            await releaseCloudLease(id, { leaseToken: leaseInfo.leaseToken, serverUrl: cfg.serverUrl }).catch(() => {});
                        }
                        throw Object.assign(
                            new Error('另一台设备已更新该云端环境，而本机仍有未上传改动。为防止数据覆盖，请先同步处理冲突或确认后再打开。'),
                            { status: 409, code: 'sync_version_conflict', latestArchiveSha256: serverRevision }
                        );
                    }
                    // Preserve local browser-data untouched; only refresh authoritative cloud metadata (proxy/name/project)
                    archiveUnchanged = true;
                    archiveBuffer = null;
                    if (compressedStream && !compressedStream.destroyed) {
                        try { compressedStream.destroy(); } catch {}
                    }
                    compressedStream = null;
                    bundle = { ...bundle, archiveUnchanged: true, dataArchiveBase64: null };
                }

                const resolvedName = bundle.profile?.name || profileName || id;
                const imported = isLiveSyncStream
                    ? await importStreamFn({
                        state: loadStudioState(),
                        saveState: (nextState) => saveStudioState(nextState, { immediate: true }),
                        bundle,
                        compressedStream,
                        dict: streamDictEntry?.dict || null,
                        dictSha256: streamDictEntry?.sha256 || null,
                        windowLogMax: SYNC_LDM_WINDOW_LOG,
                        resolveProfileDir: (profile) => resolveProfileDir(profile, { forExport: false }),
                        isProfileRunning,
                        mode: 'upsert',
                        targetProjectId: bundle.project?.id ?? bundle.profile?.project_id ?? null
                    })
                    : await importBundleFn({
                        state: loadStudioState(),
                        saveState: (nextState) => saveStudioState(nextState, { immediate: true }),
                        bundle,
                        archiveBuffer,
                        resolveProfileDir: (profile) => resolveProfileDir(profile, { forExport: false }),
                        isProfileRunning,
                        mode: 'upsert',
                        targetProjectId: bundle.project?.id ?? bundle.profile?.project_id ?? null
                    });
                if (typeof pullRes._getStreamWireBytes === 'function') {
                    wireBytes = pullRes._getStreamWireBytes();
                }

                // Only recompute & overwrite cached sync digest when NOT reusing dirty local pending changes
                let localDigestAfterPull = verifiedLocalDigest;
                if (!reuseLocalPending && !archiveUnchanged) {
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
                const effectivePulledSha = imported.archiveSha256 || bundle.dataArchiveSha256 || '';
                if (!reuseLocalPending && (effectivePulledSha || localDigestAfterPull)) {
                    setCachedSyncState(cfg.serverUrl, id, {
                        sha256: effectivePulledSha,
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
                const codec = reuseLocalPending
                    ? 'local-pending-reused'
                    : (archiveUnchanged
                        ? 'unchanged'
                        : (imported.codec || bundle.dataArchiveCodec || String(pullRes.headers['x-sync-codec'] || '') || (compressedBytes > 0 ? 'tar.zst' : 'none')));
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
                    reusedLocalPending: reuseLocalPending,
                    durationMs,
                    error: null
                });

                return {
                    ok: true,
                    profileId: imported.profileId || id,
                    profileName: imported.profileName || resolvedName,
                    action: imported.action,
                    cacheHit: archiveUnchanged,
                    reusedLocalPending: reuseLocalPending,
                    codec,
                    rawBytes,
                    compressedBytes,
                    wireBytes,
                    savedPct,
                    durationMs,
                    serverUrl: cfg.serverUrl,
                    leaseToken: leaseInfo?.leaseToken || pending?.leaseToken || '',
                    baseArchiveSha256: reuseLocalPending
                        ? (String(pending?.baseArchiveSha256 || '').trim().toLowerCase() || serverRevision)
                        : serverRevision,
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
        serverUrl = '',
        leaseToken = '',
        baseArchiveSha256 = '',
        accountUser = '',
        reusedLocalPending = false
    } = {}) {
        const id = String(profileId || '').trim();
        if (!id) return;
        const cfg = resolveCfg();
        const effectiveServerUrl = serverUrl || cfg.serverUrl;
        const resolvedUser = normalizeAccountUser(accountUser || resolveCurrentAccountUser());
        const existingPending = findPendingForProfile(effectiveServerUrl, id);
        const hadPendingLocalChanges = Boolean(reusedLocalPending || existingPending);
        const effectiveBase = String(baseArchiveSha256 || existingPending?.baseArchiveSha256 || '').trim().toLowerCase();
        stopHeartbeat(id);
        abortBackgroundUploadForProfile(id, 'reopened_locally');
        // Transfer crash-safety ownership from pendingQueue to activeSessionJournal while running
        if (existingPending) {
            removeFromPendingQueue(id, effectiveServerUrl);
        }
        const sess = {
            profileId: id,
            profileName: String(profileName || id),
            serverUrl: effectiveServerUrl,
            accountUser: resolvedUser,
            leaseToken: String(leaseToken || existingPending?.leaseToken || '').trim(),
            baseArchiveSha256: effectiveBase,
            launchedAt: new Date().toISOString(),
            autoSync: Boolean(autoSync),
            hadPendingLocalChanges,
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
            autoSync: sess.autoSync || hadPendingLocalChanges,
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

    function scheduleBackgroundDrain(delayMs = 0) {
        if (disposed) return;
        if (backgroundDrainTimer) {
            clearTimeout(backgroundDrainTimer);
            backgroundDrainTimer = null;
        }
        const wait = Math.max(0, Number(delayMs) || 0);
        backgroundDrainTimer = setTimeout(() => {
            backgroundDrainTimer = null;
            if (disposed) return;
            void drainBackgroundUploads().catch(() => {});
        }, wait);
        backgroundDrainTimer.unref?.();
    }

    async function drainBackgroundUploads() {
        if (disposed) return { ok: true, processed: 0 };
        if (backgroundDrainPromise) return await backgroundDrainPromise;
        backgroundDrainPromise = (async () => {
            let processed = 0;
            const attemptedThisDrain = new Set();
            while (!disposed) {
                const cfg = resolveCfg();
                const currentOrigin = normalizeServerOrigin(cfg.serverUrl);
                const currentUser = resolveCurrentAccountUser();
                const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(cfg.serverUrl) : '';
                if (!cookie || !currentOrigin) break;

                const now = Date.now();
                let nextReady = null;
                let earliestFutureMs = Infinity;

                for (const item of persisted.pendingQueue) {
                    if (!item?.profileId) continue;
                    if (item.authRequired || item.permanentFailure) continue;
                    if (attemptedThisDrain.has(item.profileId)) continue;
                    if (trackedSessions.has(item.profileId)) continue;
                    if (inFlightOps.has(item.profileId)) continue;
                    if (item.serverUrl && normalizeServerOrigin(item.serverUrl) !== currentOrigin) continue;
                    if (item.accountUser && currentUser && normalizeAccountUser(item.accountUser) !== currentUser) continue;
                    const retryAt = item.nextRetryAt ? Date.parse(item.nextRetryAt) : 0;
                    if (Number.isFinite(retryAt) && retryAt > now) {
                        earliestFutureMs = Math.min(earliestFutureMs, retryAt - now);
                        continue;
                    }
                    nextReady = item;
                    break;
                }

                if (!nextReady) {
                    if (Number.isFinite(earliestFutureMs) && earliestFutureMs < Infinity) {
                        scheduleBackgroundDrain(Math.max(250, Math.min(busyMaxDelayMs, earliestFutureMs)));
                    }
                    break;
                }

                // Check server load / RTT before starting heavy archive upload
                const load = await probeServerSyncLoad(cfg, cookie);
                if (disposed || trackedSessions.has(nextReady.profileId)) continue;

                if (load.busy) {
                    const deferCount = (Number(nextReady.busyDeferCount) || 0) + 1;
                    const baseDelay = Math.max(Number(load.recommendedDelayMs) || 0, busyBaseDelayMs);
                    const scaled = Math.min(busyMaxDelayMs, Math.round(baseDelay * Math.pow(1.35, Math.min(4, deferCount - 1))));
                    const jitter = Math.round(scaled * (0.1 + Math.random() * 0.2));
                    const totalDelay = Math.min(busyMaxDelayMs, scaled + jitter);
                    const wmText = load.watermarkPct > 0 ? `（水位 ${load.watermarkPct}%）` : '';
                    upsertPendingQueue({
                        ...nextReady,
                        deferred: true,
                        serverBusy: true,
                        serverLoadLevel: load.level,
                        busyDeferCount: deferCount,
                        nextRetryAt: new Date(Date.now() + totalDelay).toISOString(),
                        lastError: `服务器带宽繁忙${wmText}，空闲后自动限速上传（可直接二次打开）`
                    });
                    scheduleBackgroundDrain(totalDelay);
                    break;
                }

                if (load.level === 'moderate' && load.recommendedDelayMs > 0) {
                    const staggerMs = Math.min(Number(load.recommendedDelayMs) || 1500, 2500);
                    await sleep(staggerMs);
                    if (disposed || trackedSessions.has(nextReady.profileId)) continue;
                }

                attemptedThisDrain.add(nextReady.profileId);
                try {
                    await pushProfileToCloud(nextReady.profileId, {
                        auto: true,
                        forcePush: false,
                        priority: 'background',
                        maxUploadBps: Number(load.recommendedUploadBps) || 0,
                        profileName: nextReady.profileName || '',
                        serverUrl: nextReady.serverUrl || cfg.serverUrl,
                        accountUser: nextReady.accountUser || '',
                        leaseToken: nextReady.leaseToken || '',
                        baseArchiveSha256: nextReady.baseArchiveSha256 || ''
                    });
                    processed += 1;
                } catch (err) {
                    if (err?.code === 'server_busy' || err?.status === 503) {
                        const delay = Math.min(busyMaxDelayMs, Math.max(Number(err?.retryAfterMs) || busyBaseDelayMs, busyBaseDelayMs));
                        scheduleBackgroundDrain(delay);
                        break;
                    }
                    if (err?.status === 401 || err?.code === 'cloud_unauthenticated') {
                        break;
                    }
                    // Only break the whole drain on hard link-down errors; per-profile errors (404/409/403/413,
                    // profile_locked, HTTP 500, etc.) must NOT head-of-line block other queued profiles.
                    const errCode = String(err?.code || '');
                    const errMsg = String(err?.message || '');
                    const isHardOffline = ['ENETUNREACH', 'EHOSTUNREACH', 'ECONNREFUSED', 'ETIMEDOUT'].includes(errCode)
                        || /ENETUNREACH|EHOSTUNREACH|ECONNREFUSED|ETIMEDOUT/i.test(errMsg);
                    if (isHardOffline) {
                        break;
                    }
                    continue;
                }
            }
            return { ok: true, processed };
        })();
        try {
            return await backgroundDrainPromise;
        } finally {
            backgroundDrainPromise = null;
        }
    }

    function resumePendingSync(profileId = '') {
        if (disposed) return;
        const id = String(profileId || '').trim();
        if (id) {
            const item = persisted.pendingQueue.find((x) => x && x.profileId === id);
            if (item) {
                item.nextRetryAt = null;
                savePersistedState();
            }
        }
        scheduleBackgroundDrain(300);
    }

    function schedulePendingRetry(qKey, profileId, attempts, meta = {}) {
        if (disposed) return;
        const prev = retryTimers.get(qKey);
        if (prev) clearTimeout(prev);
        const delayMs = effectiveRetryBackoffMs[Math.min(Math.max(0, attempts - 1), effectiveRetryBackoffMs.length - 1)];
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
            if (!queued || queued.authRequired || trackedSessions.has(profileId)) return;
            scheduleBackgroundDrain(0);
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
        priority = 'user',
        maxUploadBps = 0,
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
                lastCookieByOrigin.delete(targetOrigin);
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

            inFlightOps.set(id, { phase: 'pushing', profileId: id, profileName: resolvedName, startedAt, priority });
            const uploadCtrl = new AbortController();
            activeUploadControllers.set(id, uploadCtrl);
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

                const effectiveTargetCfg = { ...cfg, serverUrl: targetServerUrl };
                const syncPriorityHeader = priority === 'background' ? 'background' : 'user';
                let effectiveUploadBps = Number(maxUploadBps) || Number(lastServerLoad?.recommendedUploadBps) || 0;
                if (effectiveUploadBps <= 0) {
                    const freshLoad = await probeServerSyncLoad(effectiveTargetCfg, cookie);
                    effectiveUploadBps = Number(freshLoad?.recommendedUploadBps) || (960 * 1024);
                }
                const inFlightEntry = inFlightOps.get(id);
                if (inFlightEntry) {
                    inFlightEntry.maxUploadBps = effectiveUploadBps;
                }

                const streamCap = await resolveServerStreamCapabilities(effectiveTargetCfg, cookie, {
                    signal: uploadCtrl.signal
                });

                let bundle = null;
                let currentSha = '';
                let usedWireBytes = 0;
                let pushRes = null;

                if (streamCap.streamSupported) {
                    const runStreamPushOnce = async (dictEntry) => {
                        const exported = await exportStreamFn({
                            state: currentState,
                            profileId: id,
                            resolveProfileDir: (profile) => resolveProfileDir(profile, { forExport: true }),
                            isProfileRunning,
                            dict: dictEntry?.dict || null,
                            dictSha256: dictEntry?.sha256 || null,
                            windowLog: SYNC_LDM_WINDOW_LOG,
                            ldm: true
                        });
                        const streamMeta = {
                            bundle: exported.bundle,
                            mode: 'upsert',
                            dataOnly: true,
                            targetProjectId: exported.bundle.project?.id ?? exported.bundle.profile?.project_id ?? null,
                            releaseLease: true,
                            leaseToken: leaseToken || undefined,
                            baseArchiveSha256: baseArchiveSha256 || undefined,
                            forceOverwrite: Boolean(forceOverwrite)
                        };
                        const { headerBuf } = encodeSyncStreamHeader({
                            meta: streamMeta,
                            hasPayloadStream: Boolean(exported.stream),
                            dictSha256: exported.stream ? exported.dictSha256 : null,
                            ldm: exported.ldm
                        });
                        const envelopeStream = createSyncEnvelopeReadStream({
                            headerBuf,
                            payloadStream: exported.stream
                        });
                        try {
                            const res = await streamWithReknock(effectiveTargetCfg, {
                                path: '/api/sync/push-profile',
                                method: 'POST',
                                cookie,
                                contentType: SYNC_STREAM_CONTENT_TYPE,
                                accept: 'application/json',
                                headers: {
                                    'Accept-Encoding': 'zstd, gzip',
                                    'X-Camoufox-Sync-Priority': syncPriorityHeader
                                },
                                bodyStream: envelopeStream,
                                duplex: syncDuplex,
                                signal: uploadCtrl.signal,
                                maxBytesPerSec: effectiveUploadBps,
                                timeoutMs: 600_000
                            });
                            if (res.status >= 400) {
                                try { exported.abortArchive(); } catch {}
                            }
                            return { exported, res };
                        } catch (err) {
                            try { exported.abortArchive(err); } catch {}
                            throw err;
                        }
                    };

                    const runStreamPushAttempt = async (dictEntry) => {
                        try {
                            return await runStreamPushOnce(dictEntry);
                        } catch (err) {
                            if (!isAbortError(err) && isTransientNetworkError(err) && await maybeAutoReknock(effectiveTargetCfg)) {
                                return await runStreamPushOnce(dictEntry);
                            }
                            throw err;
                        }
                    };

                    let { exported: streamExport, res } = await runStreamPushAttempt(streamCap.dictEntry);
                    noteServerStreamHeaders(targetServerUrl, cookie, res.headers);

                    if (res.status === 428) {
                        const refreshed = await resolveServerStreamCapabilities(effectiveTargetCfg, cookie, {
                            forceManifest: true,
                            signal: uploadCtrl.signal
                        });
                        ({ exported: streamExport, res } = await runStreamPushAttempt(refreshed.dictEntry));
                        noteServerStreamHeaders(targetServerUrl, cookie, res.headers);
                    }

                    bundle = streamExport.bundle;
                    pushRes = res;
                    usedWireBytes = Number(res.txWireBytes || res.getTxWireBytes?.() || 0);
                }

                // Legacy fallback path (only triggered when talking to an older pre-CFX2 gateway or legacy test mock)
                if (!streamCap.streamSupported || pushRes?.status === 415) {
                    bundle = await exportBundleFn({
                        state: currentState,
                        profileId: id,
                        resolveProfileDir: (profile) => resolveProfileDir(profile, { forExport: true }),
                        isProfileRunning,
                        archiveCodec: 'tar.zst',
                        returnBinaryBuffer: true
                    });

                    const cachedSha = getCachedCloudSha256(targetServerUrl, id);
                    currentSha = String(bundle?.dataArchiveSha256 || '').trim().toLowerCase();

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
                    const encoded = encodeSyncBinaryFrame({
                        meta: frameMeta,
                        archiveBuffer,
                        duplex: null,
                        allowDict: false,
                        feedToTrainer: false
                    });
                    usedWireBytes = encoded.wireBytes;
                    pushRes = await requestWithReknock(effectiveTargetCfg, {
                        path: '/api/sync/push-profile',
                        method: 'POST',
                        cookie,
                        contentType: SYNC_FRAME_CONTENT_TYPE,
                        accept: 'application/json',
                        headers: {
                            'Accept-Encoding': 'zstd, gzip',
                            'X-Camoufox-Sync-Priority': syncPriorityHeader
                        },
                        body: encoded.frame,
                        duplex: syncDuplex,
                        signal: uploadCtrl.signal,
                        maxBytesPerSec: effectiveUploadBps,
                        timeoutMs: 180_000
                    });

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
                        pushRes = await requestWithReknock(effectiveTargetCfg, {
                            path: '/api/sync/push-profile',
                            method: 'POST',
                            cookie,
                            contentType: 'application/json; charset=utf-8',
                            accept: 'application/json',
                            headers: {
                                'X-Camoufox-Sync-Priority': syncPriorityHeader
                            },
                            body: legacyBody,
                            duplex: syncDuplex,
                            signal: uploadCtrl.signal,
                            maxBytesPerSec: effectiveUploadBps,
                            timeoutMs: 180_000
                        });
                    }
                }

                if (pushRes.json?.load && typeof pushRes.json.load === 'object') {
                    lastServerLoad = {
                        ...pushRes.json.load,
                        watermarkPct: Number(pushRes.json.load.bandwidth?.watermarkPct) || 0,
                        checkedAt: new Date().toISOString()
                    };
                } else if (pushRes.headers?.['x-sync-recommended-upload-bps']) {
                    const nextRec = Number(pushRes.headers['x-sync-recommended-upload-bps']) || 0;
                    const nextWm = Number(pushRes.headers['x-sync-watermark-pct']) || 0;
                    if (nextRec > 0) {
                        lastServerLoad = {
                            ...(lastServerLoad || {}),
                            level: String(pushRes.headers['x-sync-load-level'] || lastServerLoad?.level || 'idle'),
                            recommendedUploadBps: nextRec,
                            watermarkPct: nextWm,
                            checkedAt: new Date().toISOString()
                        };
                    }
                }

                if (pushRes.status === 503 && (pushRes.json?.code === 'server_busy' || pushRes.json?.busy)) {
                    const retryAfterMs = Number(pushRes.json?.retryAfterMs)
                        || (Number(pushRes.headers?.['x-sync-retry-after-ms']) || busyBaseDelayMs);
                    if (pushRes.json?.load) {
                        lastServerLoad = { ...pushRes.json.load, checkedAt: new Date().toISOString() };
                    }
                    throw Object.assign(
                        new Error(pushRes.json?.error || '服务器网络繁忙，空闲后将自动异步上传（可直接二次打开）'),
                        { status: 503, code: 'server_busy', busy: true, retryAfterMs, retryable: true }
                    );
                }

                if (pushRes.status === 401) {
                    lastCookieByOrigin.delete(targetOrigin);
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

                const resolvedArchiveSha = String(pushRes.json?.dataArchiveSha256 || currentSha || '').trim().toLowerCase();
                if (resolvedArchiveSha || currentLocalDigest) {
                    setCachedSyncState(targetServerUrl, id, {
                        sha256: resolvedArchiveSha,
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
                if (isAbortError(err)) {
                    // Preempted because user reopened the profile locally — exit silently without error spam
                    return { ok: false, aborted: true, profileId: id, reason: err?.message || 'reopened_locally' };
                }
                const isBusyErr = err?.code === 'server_busy' || err?.status === 503;
                const isAuthErr = err?.status === 401 || err?.code === 'cloud_unauthenticated';
                const isDeletedProfile = err?.status === 404 && err?.code === 'profile_not_found';
                const isPermanentReject =
                    !isDeletedProfile && (
                        (err?.status === 403 || err?.status === 404 || err?.status === 413) ||
                        (err?.status === 409 && !err?.retryable && err?.code !== 'cloud_session_active')
                    );
                const prev = persisted.pendingQueue.find((x) => x && x.key === qKey);
                const attempts = isBusyErr ? (prev?.attempts || 0) : ((prev?.attempts || 0) + 1);
                const errMsg = err?.message || String(err);

                if (isBusyErr) {
                    const deferCount = (Number(prev?.busyDeferCount) || 0) + 1;
                    const delayMs = Math.min(
                        busyMaxDelayMs,
                        Math.max(Number(err?.retryAfterMs) || busyBaseDelayMs, busyBaseDelayMs)
                    );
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
                        busyDeferCount: deferCount,
                        deferred: true,
                        serverBusy: true,
                        nextRetryAt: new Date(Date.now() + delayMs).toISOString(),
                        lastError: '服务器网络繁忙，空闲后将自动异步上传（可直接二次打开）',
                        authRequired: false,
                        permanentFailure: false
                    });
                    scheduleBackgroundDrain(delayMs);
                    throw err;
                }

                if (isDeletedProfile) {
                    // Profile was deleted locally or on the cloud: drop from pendingQueue so it never becomes a permanent zombie entry
                    removeFromPendingQueue(id, targetServerUrl);
                    markManualSyncable(id, false);
                } else if (isPermanentReject) {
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
                        deferred: false,
                        serverBusy: false,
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
                        deferred: false,
                        serverBusy: false,
                        nextRetryAt: null,
                        lastError: errMsg,
                        authRequired: isAuthErr,
                        permanentFailure: false
                    });
                    // Always schedule automatic backoff retry for non-auth transient errors (even when invoked
                    // via retryPendingQueue/manual retry) so a single network drop never freezes the queue forever.
                    if (!isAuthErr) {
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
                if (activeUploadControllers.get(id) === uploadCtrl) {
                    activeUploadControllers.delete(id);
                }
                inFlightOps.delete(id);
            }
        });
    }

    /**
     * Triggered automatically when a local Camoufox browser window closes, OR explicitly by "关闭并同步".
     * Write-ahead persists into pendingQueue BEFORE uploading so an abrupt App exit never drops the sync job.
     * When `asyncUpload: true`, returns immediately and hands upload off to the adaptive background worker
     * (which checks server load/RTT and staggers when busy, while NEVER blocking immediate reopen!).
     */
    async function handleProfileSessionEnded(profileId, { skipAutoSync = false, forceSync = false, asyncUpload = false } = {}) {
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

            const shouldUpload = forceSync
                || Boolean(tracked.hadPendingLocalChanges)
                || (!skipAutoSync && persisted.autoSyncOnClose && tracked.autoSync);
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
                busyDeferCount: 0,
                deferred: Boolean(asyncUpload),
                serverBusy: false,
                nextRetryAt: null,
                lastError: asyncUpload
                    ? '已加入后台异步上传队列，服务器空闲时自动同步（可直接二次打开）'
                    : '浏览器已关闭，正在压缩同步到云端…',
                authRequired: false,
                permanentFailure: false
            });

            if (asyncUpload) {
                scheduleBackgroundDrain(0);
                return {
                    ok: true,
                    queuedAsync: true,
                    profileId: id,
                    profileName: tracked.profileName
                };
            }

            return await pushProfileToCloud(id, {
                auto: !forceSync,
                forcePush: false,
                priority: forceSync ? 'user' : 'background',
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
        let hasMatchingPending = false;
        let mutated = false;
        for (const x of persisted.pendingQueue) {
            if (!x || x.permanentFailure) continue;
            if (x.serverUrl && normalizeServerOrigin(x.serverUrl) !== targetOrigin) continue;
            if (x.accountUser && currentUser && normalizeAccountUser(x.accountUser) !== currentUser) continue;
            hasMatchingPending = true;
            if (x.authRequired || x.nextRetryAt) {
                x.authRequired = false;
                x.nextRetryAt = null;
                mutated = true;
            }
        }
        if (mutated) savePersistedState();
        if (!hasMatchingPending) return;
        scheduleBackgroundDrain(500);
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
            serverLoad: lastServerLoad,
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
        if (watchdogTimer) {
            clearInterval(watchdogTimer);
            watchdogTimer = null;
        }
        if (backgroundDrainTimer) {
            clearTimeout(backgroundDrainTimer);
            backgroundDrainTimer = null;
        }
        for (const ctrl of activeUploadControllers.values()) {
            try { ctrl.abort('disposed'); } catch {}
        }
        activeUploadControllers.clear();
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
        drainBackgroundUploads,
        resumePendingSync,
        probeServerSyncLoad,
        notifyAuthCookieUpdated,
        persistActiveSessionsForShutdown,
        flushOnShutdown,
        setPrefs,
        getStatus,
        dispose
    };
}
