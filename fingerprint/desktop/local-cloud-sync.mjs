// SPDX-License-Identifier: AGPL-3.0-or-later
// Local Runner + Automatic Compressed Cloud Sync Manager
// Enables zero-latency local Camoufox execution for cloud profiles (both Client & Admin editions)
// with automatic Zstd-LDM (tar.zst) + bidirectional Zstd-dictionary binary frame sync on browser close,
// incremental SHA-256 skip, lease heartbeats, auto-reknock, and disk-persisted retry queue.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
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
    exportProfileSyncBundle,
    importProfileSyncBundle
} from './profile-sync.mjs';

const LEASE_HEARTBEAT_INTERVAL_MS = 30_000;
const LOCK_WAIT_POLL_MS = 150;
const LOCK_WAIT_MAX_MS = 4_500;
const SQLITE_SETTLE_DELAY_MS = 300;
const MAX_RECENT_SYNCS = 40;
const RETRY_BACKOFF_MS = [5_000, 15_000, 45_000, 120_000];
const FIREFOX_LOCK_NAMES = ['parent.lock', '.parentlock', 'lock'];

function normalizeServerOrigin(serverUrl) {
    try {
        return new URL(String(serverUrl || '').trim()).origin;
    } catch {
        return String(serverUrl || '').trim().replace(/\/+$/, '');
    }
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

function hasFirefoxProfileLock(profileDir) {
    if (!profileDir) return false;
    for (const name of FIREFOX_LOCK_NAMES) {
        try {
            const st = fs.lstatSync(path.join(profileDir, name), { throwIfNoEntry: false });
            if (st) return true;
        } catch {
            // ignore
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

/**
 * Compute a deterministic SHA-256 content digest of all non-excluded files in a profile directory
 * (ignoring OS/tar mtime, uid/gid, and inode differences between BSD tar and GNU tar).
 */
export function computeProfileDirContentDigest(profileDir) {
    if (!profileDir || !fs.existsSync(profileDir)) return '';
    const files = [];
    const walk = (absDir, relPrefix) => {
        let entries;
        try {
            entries = fs.readdirSync(absDir, { withFileTypes: true });
        } catch {
            return;
        }
        entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const ent of entries) {
            const relPosix = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
            if (isExcludedSyncEntry(relPosix, ent.name)) continue;
            const full = path.join(absDir, ent.name);
            let st;
            try {
                st = fs.lstatSync(full);
            } catch {
                continue;
            }
            if (st.isSymbolicLink()) continue;
            if (st.isDirectory()) {
                walk(full, relPosix);
            } else if (st.isFile()) {
                files.push({ relPosix, full, size: st.size });
            }
        }
    };
    walk(profileDir, '');
    const h = crypto.createHash('sha256');
    for (const f of files) {
        h.update(f.relPosix);
        h.update('\0');
        h.update(String(f.size));
        h.update('\0');
        try {
            h.update(fs.readFileSync(f.full));
        } catch {
            // unreadable transient file
        }
        h.update('\0');
    }
    return h.digest('hex');
}

function defaultSleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

export function createLocalCloudSyncManager({
    stateDir,
    getCloudConfig,
    getSessionCookie,
    setSessionCookie,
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
        profileHashes: {}, // `${origin}::${profileId}` -> { sha256, updatedAt, profileName }
        pendingQueue: [],  // [{ profileId, profileName, serverUrl, queuedAt, attempts, lastError, authRequired }]
        recentSyncs: []    // [{ profileId, profileName, direction, status, codec, rawBytes, compressedBytes, wireBytes, savedPct, cacheHit, at, error, durationMs }]
    };

    const trackedSessions = new Map(); // profileId -> { profileId, profileName, serverUrl, pulledAt, launchedAt, heartbeatTimer, autoSync }
    const inFlightOps = new Map();     // profileId -> { phase: 'pulling' | 'pushing', profileId, profileName, startedAt }
    const retryTimers = new Map();     // profileId -> Timeout
    let disposed = false;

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
                persisted.pendingQueue = Array.isArray(raw.pendingQueue) ? raw.pendingQueue : [];
                persisted.recentSyncs = Array.isArray(raw.recentSyncs) ? raw.recentSyncs.slice(0, MAX_RECENT_SYNCS) : [];
            }
        } catch {
            // ignore corrupted persisted sync state
        }
    }

    function savePersistedState() {
        if (!persistFile) return;
        try {
            fs.mkdirSync(path.dirname(persistFile), { recursive: true, mode: 0o700 });
            const tmp = `${persistFile}.${process.pid}.${Date.now()}.tmp`;
            fs.writeFileSync(tmp, JSON.stringify(persisted, null, 2) + '\n', { mode: 0o600 });
            fs.renameSync(tmp, persistFile);
        } catch {
            // best effort
        }
    }

    loadPersistedState();

    function hashKey(serverUrl, profileId) {
        return `${normalizeServerOrigin(serverUrl)}::${String(profileId || '').trim()}`;
    }

    function getCachedCloudSha256(serverUrl, profileId) {
        const entry = persisted.profileHashes[hashKey(serverUrl, profileId)];
        return entry?.sha256 ? String(entry.sha256).trim().toLowerCase() : '';
    }

    function getCachedLocalDigest(serverUrl, profileId) {
        const entry = persisted.profileHashes[hashKey(serverUrl, profileId)];
        return entry?.localDigest ? String(entry.localDigest).trim().toLowerCase() : '';
    }

    function setCachedSyncState(serverUrl, profileId, { sha256 = '', localDigest = '', profileName = '' } = {}) {
        const key = hashKey(serverUrl, profileId);
        const prev = persisted.profileHashes[key] || {};
        const cleanSha = String(sha256 || '').trim().toLowerCase();
        const cleanDigest = String(localDigest || '').trim().toLowerCase();
        persisted.profileHashes[key] = {
            sha256: /^[0-9a-f]{64}$/.test(cleanSha) ? cleanSha : (prev.sha256 || ''),
            localDigest: /^[0-9a-f]{64}$/.test(cleanDigest) ? cleanDigest : (prev.localDigest || ''),
            profileName: String(profileName || prev.profileName || '').trim(),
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

    function upsertPendingQueue(item) {
        const idx = persisted.pendingQueue.findIndex((x) => x && x.profileId === item.profileId);
        if (idx >= 0) {
            persisted.pendingQueue[idx] = { ...persisted.pendingQueue[idx], ...item };
        } else {
            persisted.pendingQueue.push(item);
        }
        savePersistedState();
    }

    function removeFromPendingQueue(profileId) {
        const before = persisted.pendingQueue.length;
        persisted.pendingQueue = persisted.pendingQueue.filter((x) => x && x.profileId !== profileId);
        if (persisted.pendingQueue.length !== before) {
            savePersistedState();
        }
        const timer = retryTimers.get(profileId);
        if (timer) {
            clearTimeout(timer);
            retryTimers.delete(profileId);
        }
    }

    function resolveCfg() {
        const raw = typeof getCloudConfig === 'function' ? getCloudConfig() : {};
        return normalizeCloudConfig(raw || {});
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
            const cfg = resolveCfg();
            const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(cfg.serverUrl) : '';
            if (!cookie) return;
            void requestGatewayBinary(cfg.serverUrl, {
                path: `/api/sync/lease/${encodeURIComponent(profileId)}/heartbeat`,
                method: 'POST',
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                cookie,
                contentType: 'application/json; charset=utf-8',
                accept: 'application/json',
                body: Buffer.from(JSON.stringify({ machineName }), 'utf8'),
                timeoutMs: 12_000
            }).catch(() => {});
        }, Math.max(1_000, Number(heartbeatIntervalMs) || LEASE_HEARTBEAT_INTERVAL_MS));
        timer.unref?.();
        sess.heartbeatTimer = timer;
    }

    async function releaseCloudLease(profileId) {
        const cfg = resolveCfg();
        const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(cfg.serverUrl) : '';
        if (!cookie) return { ok: false, reason: 'no_cookie' };
        try {
            const res = await requestWithReknock(cfg, {
                path: `/api/sync/lease/${encodeURIComponent(profileId)}/release`,
                method: 'POST',
                cookie,
                contentType: 'application/json; charset=utf-8',
                accept: 'application/json',
                body: Buffer.from('{}', 'utf8'),
                timeoutMs: 15_000
            });
            return { ok: res.status === 200, status: res.status };
        } catch (err) {
            return { ok: false, error: err?.message || String(err) };
        }
    }

    /**
     * Pull a cloud profile (Zstd-LDM tar.zst + Zstd duplex dict binary frame, with SHA-256 skip)
     * and import it into local Studio state ready for local Camoufox launch.
     */
    async function pullAndPrepareProfile({ profileId, profileName = '', forceStopCloud = false, forceTakeover = false } = {}) {
        const id = String(profileId || '').trim();
        if (!id) {
            throw Object.assign(new Error('请提供有效的 profileId'), { status: 400, code: 'missing_profile_id' });
        }
        const existingOp = inFlightOps.get(id);
        if (existingOp) {
            throw Object.assign(
                new Error(existingOp.phase === 'pulling' ? '该环境正在拉取中，请稍候…' : '该环境正在上传同步到云端，请稍候完成后再打开。'),
                { status: 409, code: 'sync_in_progress' }
            );
        }

        const cfg = resolveCfg();
        const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(cfg.serverUrl) : '';
        if (!cookie) {
            throw Object.assign(
                new Error('请先在云端控制台登录账号后再本地打开环境。'),
                { status: 401, code: 'cloud_unauthenticated' }
            );
        }

        // Only send clientArchiveSha256 cache hint if local profile dir actually exists on disk!
        let clientArchiveSha256 = '';
        try {
            const currentState = loadStudioState();
            const existingLocal = (currentState?.profiles || []).find((p) => p && p.id === id);
            if (existingLocal && typeof resolveProfileDir === 'function') {
                const localDir = await Promise.resolve(resolveProfileDir(existingLocal, { forExport: true }));
                if (localDir && fs.existsSync(localDir)) {
                    clientArchiveSha256 = getCachedCloudSha256(cfg.serverUrl, id);
                }
            }
        } catch {
            clientArchiveSha256 = '';
        }

        const startedAt = Date.now();
        inFlightOps.set(id, { phase: 'pulling', profileId: id, profileName: profileName || id, startedAt });
        const syncDuplex = typeof getSyncDuplex === 'function' ? getSyncDuplex() : null;

        try {
            const reqHeaders = typeof buildZstdAcceptHeaders === 'function'
                ? buildZstdAcceptHeaders(syncDuplex)
                : {};
            const pullRes = await requestWithReknock(cfg, {
                path: '/api/sync/pull-profile',
                method: 'POST',
                cookie,
                contentType: 'application/json; charset=utf-8',
                accept: `${SYNC_FRAME_CONTENT_TYPE}, application/json`,
                headers: reqHeaders,
                body: Buffer.from(JSON.stringify({
                    profileId: id,
                    clientArchiveSha256: clientArchiveSha256 || undefined,
                    machineName,
                    acquireLease: true,
                    forceStopCloud: Boolean(forceStopCloud),
                    forceTakeover: Boolean(forceTakeover)
                }), 'utf8'),
                duplex: syncDuplex,
                timeoutMs: 180_000
            });

            if (typeof syncServerDictFromHeaders === 'function') {
                syncServerDictFromHeaders(pullRes.headers, syncDuplex);
            }
            if (pullRes.status === 401) {
                if (typeof setSessionCookie === 'function') setSessionCookie(cfg.serverUrl, '');
                throw Object.assign(
                    new Error(pullRes.json?.error || '云端登录已过期，请重新登录后再试。'),
                    { status: 401, code: 'cloud_unauthenticated' }
                );
            }

            let bundle = null;
            let archiveBuffer = null;
            let wireBytes = pullRes.wireBytes || 0;
            let archiveUnchanged = false;

            if (pullRes.status === 200 && pullRes.contentType.includes(SYNC_FRAME_CONTENT_TYPE)) {
                const decoded = decodeSyncBinaryFrame(pullRes.rawBody, { duplex: syncDuplex });
                bundle = decoded.meta?.bundle || null;
                archiveBuffer = decoded.archiveBuffer;
                wireBytes = decoded.wireBytes;
                archiveUnchanged = Boolean(decoded.meta?.archiveUnchanged || bundle?.archiveUnchanged);
                try {
                    if (decoded.metaRawBuf && decoded.metaRawBuf.length > 0) {
                        syncDuplex?.feedSample?.(decoded.metaRawBuf);
                    }
                } catch {}
            } else if (pullRes.status === 200 && pullRes.json?.ok && pullRes.json?.bundle) {
                bundle = pullRes.json.bundle;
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

            let localDigestAfterPull = '';
            try {
                const postState = loadStudioState();
                const importedProf = (postState?.profiles || []).find((p) => p && p.id === (imported.profileId || id));
                if (importedProf && typeof resolveProfileDir === 'function') {
                    const localDir = await Promise.resolve(resolveProfileDir(importedProf, { forExport: true }));
                    localDigestAfterPull = computeProfileDirContentDigest(localDir);
                }
            } catch {
                localDigestAfterPull = '';
            }
            if (bundle.dataArchiveSha256 || localDigestAfterPull) {
                setCachedSyncState(cfg.serverUrl, id, {
                    sha256: bundle.dataArchiveSha256 || '',
                    localDigest: localDigestAfterPull,
                    profileName: resolvedName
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
                durationMs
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
    }

    function markSessionLaunched(profileId, { profileName = '', autoSync = true } = {}) {
        const id = String(profileId || '').trim();
        if (!id) return;
        const cfg = resolveCfg();
        stopHeartbeat(id);
        trackedSessions.set(id, {
            profileId: id,
            profileName: String(profileName || id),
            serverUrl: cfg.serverUrl,
            launchedAt: new Date().toISOString(),
            autoSync: Boolean(autoSync),
            heartbeatTimer: null
        });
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

        while (Date.now() < deadline) {
            const running = typeof isProfileRunning === 'function'
                ? await Promise.resolve(isProfileRunning(profileId))
                : false;
            const locked = hasFirefoxProfileLock(profileDir);
            if (!running && !locked) break;
            await sleep(LOCK_WAIT_POLL_MS);
        }
        if (sqliteSettleDelayMs > 0) {
            await sleep(sqliteSettleDelayMs);
        }
    }

    function schedulePendingRetry(profileId, attempts) {
        if (disposed) return;
        const prev = retryTimers.get(profileId);
        if (prev) clearTimeout(prev);
        const delayMs = RETRY_BACKOFF_MS[Math.min(Math.max(0, attempts - 1), RETRY_BACKOFF_MS.length - 1)];
        const timer = setTimeout(() => {
            retryTimers.delete(profileId);
            if (disposed) return;
            const queued = persisted.pendingQueue.find((x) => x && x.profileId === profileId);
            if (!queued || queued.authRequired) return;
            void pushProfileToCloud(profileId, {
                auto: true,
                forcePush: true,
                profileName: queued.profileName
            }).catch(() => {});
        }, delayMs);
        timer.unref?.();
        retryTimers.set(profileId, timer);
    }

    /**
     * Compress local profile directory with Zstd-LDM (tar.zst) + Zstd duplex dict binary frame
     * and upload to cloud POST /api/sync/push-profile.
     */
    async function pushProfileToCloud(profileId, { auto = false, forcePush = false, profileName = '' } = {}) {
        const id = String(profileId || '').trim();
        if (!id) {
            throw Object.assign(new Error('请提供有效的 profileId'), { status: 400, code: 'missing_profile_id' });
        }
        if (inFlightOps.has(id)) {
            return { ok: false, skipped: true, reason: 'sync_in_progress' };
        }

        const cfg = resolveCfg();
        const currentState = loadStudioState();
        const localMeta = (currentState?.profiles || []).find((p) => p && p.id === id);
        const resolvedName = localMeta?.name || profileName || id;
        const startedAt = Date.now();

        const cookie = typeof getSessionCookie === 'function' ? getSessionCookie(cfg.serverUrl) : '';
        if (!cookie) {
            const errMsg = '云端登录已过期，本地改动已保留在待同步队列，重新登录后将自动压缩上传。';
            const prev = persisted.pendingQueue.find((x) => x && x.profileId === id);
            upsertPendingQueue({
                profileId: id,
                profileName: resolvedName,
                serverUrl: cfg.serverUrl,
                queuedAt: prev?.queuedAt || new Date().toISOString(),
                attempts: (prev?.attempts || 0) + 1,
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
            let currentLocalDigest = '';
            try {
                if (localMeta && typeof resolveProfileDir === 'function') {
                    const localDir = await Promise.resolve(resolveProfileDir(localMeta, { forExport: true }));
                    currentLocalDigest = computeProfileDirContentDigest(localDir);
                }
            } catch {
                currentLocalDigest = '';
            }
            const cachedLocalDigest = getCachedLocalDigest(cfg.serverUrl, id);
            if (!forcePush && cachedLocalDigest && currentLocalDigest && cachedLocalDigest === currentLocalDigest) {
                await releaseCloudLease(id);
                removeFromPendingQueue(id);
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
                    durationMs,
                    error: null
                });
                return {
                    ok: true,
                    profileId: id,
                    profileName: resolvedName,
                    unchanged: true,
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

            const cachedSha = getCachedCloudSha256(cfg.serverUrl, id);
            const currentSha = String(bundle?.dataArchiveSha256 || '').trim().toLowerCase();

            // Secondary guard: if archive SHA-256 also matches, skip upload and release lease
            if (!forcePush && cachedSha && currentSha && cachedSha === currentSha) {
                await releaseCloudLease(id);
                removeFromPendingQueue(id);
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
                    durationMs,
                    error: null
                });
                return {
                    ok: true,
                    profileId: id,
                    profileName: bundle.profile?.name || resolvedName,
                    unchanged: true,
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
                targetProjectId: bundle.project?.id ?? bundle.profile?.project_id ?? null,
                releaseLease: true
            };
            let encoded = encodeSyncBinaryFrame({
                meta: frameMeta,
                archiveBuffer,
                duplex: syncDuplex
            });
            let usedWireBytes = encoded.wireBytes;
            const acceptHeaders = typeof buildZstdAcceptHeaders === 'function'
                ? buildZstdAcceptHeaders(syncDuplex)
                : {};

            let pushRes = await requestWithReknock(cfg, {
                path: '/api/sync/push-profile',
                method: 'POST',
                cookie,
                contentType: SYNC_FRAME_CONTENT_TYPE,
                accept: 'application/json',
                headers: acceptHeaders,
                body: encoded.frame,
                duplex: syncDuplex,
                timeoutMs: 180_000
            });

            // Handle 428 Precondition Required when server does not yet hold our client TX dictionary
            if (pushRes.status === 428 && encoded.metaEncoding === 'zstd-dict') {
                const missingSha = String(pushRes.json?.dictSha256 || encoded.metaDictSha256 || '').trim().toLowerCase();
                const dictEntry = syncDuplex?.getDict?.(missingSha) || syncDuplex?.getTxDict?.() || null;
                const pushedDict = dictEntry && typeof pushClientTxDict === 'function'
                    ? await pushClientTxDict(cfg, dictEntry, syncDuplex)
                    : false;
                if (pushedDict && dictEntry.sha256 !== encoded.metaDictSha256) {
                    encoded = encodeSyncBinaryFrame({
                        meta: frameMeta,
                        archiveBuffer,
                        duplex: syncDuplex,
                        preferredDictSha256: dictEntry.sha256,
                        allowDict: true,
                        feedToTrainer: false
                    });
                    usedWireBytes = encoded.wireBytes;
                } else if (!pushedDict) {
                    encoded = encodeSyncBinaryFrame({
                        meta: frameMeta,
                        archiveBuffer,
                        duplex: syncDuplex,
                        allowDict: false,
                        feedToTrainer: false
                    });
                    usedWireBytes = encoded.wireBytes;
                }
                pushRes = await requestWithReknock(cfg, {
                    path: '/api/sync/push-profile',
                    method: 'POST',
                    cookie,
                    contentType: SYNC_FRAME_CONTENT_TYPE,
                    accept: 'application/json',
                    headers: acceptHeaders,
                    body: encoded.frame,
                    duplex: syncDuplex,
                    timeoutMs: 180_000
                });
            }

            // Fallback to JSON if an older gateway rejects binary frame with 415
            if (pushRes.status === 415) {
                const legacyBundle = {
                    ...bundle,
                    dataArchiveBase64: archiveBuffer ? archiveBuffer.toString('base64') : null
                };
                const legacyBody = Buffer.from(JSON.stringify({
                    bundle: legacyBundle,
                    mode: 'upsert',
                    targetProjectId: frameMeta.targetProjectId,
                    releaseLease: true
                }), 'utf8');
                usedWireBytes = legacyBody.length;
                pushRes = await requestWithReknock(cfg, {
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

            if (typeof syncServerDictFromHeaders === 'function') {
                syncServerDictFromHeaders(pushRes.headers, syncDuplex);
            }

            if (pushRes.status === 401) {
                if (typeof setSessionCookie === 'function') setSessionCookie(cfg.serverUrl, '');
                const errMsg = pushRes.json?.error || '云端登录已过期，重新登录后将自动继续上传同步。';
                const prev = persisted.pendingQueue.find((x) => x && x.profileId === id);
                upsertPendingQueue({
                    profileId: id,
                    profileName: bundle.profile?.name || resolvedName,
                    serverUrl: cfg.serverUrl,
                    queuedAt: prev?.queuedAt || new Date().toISOString(),
                    attempts: (prev?.attempts || 0) + 1,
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
                setCachedSyncState(cfg.serverUrl, id, {
                    sha256: currentSha,
                    localDigest: currentLocalDigest,
                    profileName: bundle.profile?.name || resolvedName
                });
            }
            removeFromPendingQueue(id);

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
            const isNonRetryable = err?.status === 403 || err?.status === 404 || err?.status === 413;
            const prev = persisted.pendingQueue.find((x) => x && x.profileId === id);
            const attempts = (prev?.attempts || 0) + 1;
            const errMsg = err?.message || String(err);

            if (!isNonRetryable) {
                upsertPendingQueue({
                    profileId: id,
                    profileName: resolvedName,
                    serverUrl: cfg.serverUrl,
                    queuedAt: prev?.queuedAt || new Date().toISOString(),
                    attempts,
                    lastError: errMsg,
                    authRequired: isAuthErr
                });
                if (!isAuthErr && auto) {
                    schedulePendingRetry(id, attempts);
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
    }

    /**
     * Triggered automatically when a local Camoufox browser window closes.
     */
    async function handleProfileSessionEnded(profileId, { skipAutoSync = false } = {}) {
        const id = String(profileId || '').trim();
        if (!id) return { ok: true, ignored: true };
        const tracked = trackedSessions.get(id);
        if (!tracked) return { ok: true, ignored: true };

        stopHeartbeat(id);
        trackedSessions.delete(id);

        if (skipAutoSync || !persisted.autoSyncOnClose || !tracked.autoSync) {
            await releaseCloudLease(id);
            return { ok: true, skippedAutoSync: true };
        }

        await waitForProfileUnlock(id);
        return await pushProfileToCloud(id, {
            auto: true,
            forcePush: false,
            profileName: tracked.profileName
        });
    }

    async function retryPendingQueue() {
        const snapshot = persisted.pendingQueue.slice();
        const results = [];
        for (const item of snapshot) {
            if (!item?.profileId) continue;
            if (trackedSessions.has(item.profileId)) continue;
            try {
                const res = await pushProfileToCloud(item.profileId, {
                    auto: false,
                    forcePush: true,
                    profileName: item.profileName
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
    }

    function notifyAuthCookieUpdated(serverUrl) {
        if (disposed) return;
        const targetOrigin = normalizeServerOrigin(serverUrl);
        const hasPending = persisted.pendingQueue.some(
            (x) => x && (!x.serverUrl || normalizeServerOrigin(x.serverUrl) === targetOrigin)
        );
        if (!hasPending) return;
        setTimeout(() => {
            if (disposed) return;
            void retryPendingQueue().catch(() => {});
        }, 500).unref?.();
    }

    async function flushOnShutdown({ timeoutMs = 4500 } = {}) {
        const activeIds = [...trackedSessions.keys()];
        const cfg = resolveCfg();
        for (const id of activeIds) {
            const sess = trackedSessions.get(id);
            stopHeartbeat(id);
            trackedSessions.delete(id);
            if (persisted.autoSyncOnClose && sess?.autoSync) {
                upsertPendingQueue({
                    profileId: id,
                    profileName: sess.profileName || id,
                    serverUrl: sess.serverUrl || cfg.serverUrl,
                    queuedAt: new Date().toISOString(),
                    attempts: 0,
                    lastError: '应用退出前正在等待同步到云端',
                    authRequired: false
                });
            }
        }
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
        return {
            supported: true,
            autoSyncOnClose: persisted.autoSyncOnClose,
            machineName,
            activeSessions: [...trackedSessions.values()].map((s) => ({
                profileId: s.profileId,
                profileName: s.profileName,
                launchedAt: s.launchedAt,
                autoSync: s.autoSync
            })),
            inFlight: [...inFlightOps.values()],
            pendingQueue: persisted.pendingQueue.slice(),
            recentSyncs: persisted.recentSyncs.slice(0, 15)
        };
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
        pushProfileToCloud,
        handleProfileSessionEnded,
        releaseCloudLease,
        retryPendingQueue,
        notifyAuthCookieUpdated,
        flushOnShutdown,
        setPrefs,
        getStatus,
        dispose
    };
}
