// SPDX-License-Identifier: AGPL-3.0-or-later
// L1 Cloud BaaS Persistent Environment Storage & SQLite Session/Environment Ledger.
//
// Features:
//   - Zero third-party dependencies (Node built-in node:sqlite DatabaseSync + fs/crypto/path)
//   - Tenant-isolated on-disk profile directories (0o700) with strict path-traversal & symlink-escape guards
//   - Atomic ephemeral-to-persistent profile promotion (staging copy + atomic swap)
//   - SQLite ledger (WAL + busy_timeout=5000) for cloud_sessions & cloud_environments
//   - Startup self-healing for interrupted running/stopping sessions (gateway_restarted)
//   - Redacted callback summaries only (NEVER persists raw OAuth code/token/full query URL)
//   - Zero host filesystem path leakage in API-facing records
//
// Zero dependency on farm/, biz/, extensions/, products/, or fingerprint/desktop/.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export const MAX_METADATA_BYTES = 4096;
export const DEFAULT_LIST_LIMIT = 50;
export const MAX_LIST_LIMIT = 200;

const UNSAFE_METADATA_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const IGNORED_PROFILE_LOCK_NAMES = new Set([
    '.camoufox-leases~',
    'lock',
    '.parentlock',
    'parent.lock'
]);

function isIgnoredTransientProfileEntry(entryPath, st = null) {
    const base = path.basename(String(entryPath || ''));
    if (IGNORED_PROFILE_LOCK_NAMES.has(base)) return true;
    if (st && (st.isSocket() || st.isFIFO())) return true;
    return false;
}

function escapeSqliteLike(raw) {
    return String(raw || '').replace(/[\\%_]/g, '\\$&');
}

function chmodFileBestEffort(filePath, mode = 0o600) {
    try {
        if (fs.existsSync(filePath)) {
            fs.chmodSync(filePath, mode);
        }
    } catch {
        // best-effort permission hardening
    }
}

function sha256Hex(text) {
    return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

export function assertSafeId(raw, label = 'id', { maxLength = 160 } = {}) {
    if (typeof raw !== 'string') {
        throw Object.assign(new Error(`${label} must be a non-empty string`), {
            status: 400,
            code: 'invalid_identifier'
        });
    }
    const trimmed = raw.trim();
    if (!trimmed || trimmed.length > maxLength) {
        throw Object.assign(new Error(`${label} is required (1..${maxLength} chars)`), {
            status: 400,
            code: 'invalid_identifier'
        });
    }
    if (
        trimmed === '.'
        || trimmed === '..'
        || trimmed.includes('..')
        || trimmed.includes('/')
        || trimmed.includes('\\')
        || /[\x00-\x1f\x7f]/.test(trimmed)
    ) {
        throw Object.assign(new Error(`${label} contains disallowed path or control characters`), {
            status: 400,
            code: 'invalid_identifier'
        });
    }
    return trimmed;
}

function sanitizeSlug(raw, maxLen = 32) {
    const cleaned = String(raw || '')
        .replace(/[^A-Za-z0-9._-]+/g, '_')
        .replace(/^[._-]+/, '')
        .replace(/[._-]+$/, '')
        .slice(0, maxLen);
    return cleaned || 'item';
}

export function resolveTenantDir(tenantId) {
    const safeTenant = assertSafeId(tenantId, 'tenantId');
    return `${sanitizeSlug(safeTenant, 28)}__${sha256Hex(safeTenant).slice(0, 12)}`;
}

export function resolveProfileKey(subjectId) {
    const safeSubject = assertSafeId(subjectId, 'subjectId');
    return `${sanitizeSlug(safeSubject, 48)}__${sha256Hex(safeSubject).slice(0, 12)}`;
}

function assertWithinRoot(rootDir, targetPath) {
    const resolvedRoot = path.resolve(rootDir);
    const resolvedTarget = path.resolve(targetPath);
    if (!resolvedTarget.startsWith(resolvedRoot + path.sep)) {
        throw Object.assign(new Error('Resolved storage path escapes tenant boundary'), {
            status: 403,
            code: 'path_traversal_blocked'
        });
    }
    try {
        if (fs.existsSync(resolvedRoot)) {
            const realRoot = fs.realpathSync(resolvedRoot);
            let targetLstat = null;
            try {
                targetLstat = fs.lstatSync(resolvedTarget);
            } catch {
                targetLstat = null;
            }
            if (targetLstat) {
                if (targetLstat.isSymbolicLink()) {
                    const parentReal = fs.realpathSync(path.dirname(resolvedTarget));
                    if (parentReal !== realRoot && !parentReal.startsWith(realRoot + path.sep)) {
                        throw Object.assign(new Error('Resolved parent path escapes tenant boundary'), {
                            status: 403,
                            code: 'path_traversal_blocked'
                        });
                    }
                    const linkTarget = fs.readlinkSync(resolvedTarget);
                    const lexicalTarget = path.resolve(parentReal, linkTarget);
                    let resolvedLink = lexicalTarget;
                    try {
                        resolvedLink = fs.realpathSync(lexicalTarget);
                    } catch {
                        // Dangling symlink: keep lexicalTarget for boundary verification
                    }
                    if (!resolvedLink.startsWith(realRoot + path.sep)) {
                        throw Object.assign(new Error('Symlink target escapes tenant boundary'), {
                            status: 403,
                            code: 'path_traversal_blocked'
                        });
                    }
                } else {
                    const realTarget = fs.realpathSync(resolvedTarget);
                    if (!realTarget.startsWith(realRoot + path.sep)) {
                        throw Object.assign(new Error('Resolved real path escapes tenant boundary'), {
                            status: 403,
                            code: 'path_traversal_blocked'
                        });
                    }
                }
            }
        }
    } catch (err) {
        if (err?.code === 'path_traversal_blocked') throw err;
    }
    return resolvedTarget;
}

function assertNoEscapingSymlinks(dirPath, allowedRoot) {
    const rootReal = fs.realpathSync(path.resolve(allowedRoot));
    const startReal = fs.realpathSync(path.resolve(dirPath));
    const stack = [startReal];
    const visitedDirs = new Set();

    while (stack.length > 0) {
        const cur = stack.pop();
        let st;
        try {
            st = fs.lstatSync(cur);
        } catch {
            continue;
        }
        // Skip known browser transient locks & sockets/FIFOs (e.g. Firefox lock -> 127.0.1.1:+pid)
        if (cur !== startReal && isIgnoredTransientProfileEntry(cur, st)) {
            continue;
        }
        if (st.isSymbolicLink()) {
            const linkTarget = fs.readlinkSync(cur);
            const resolvedLink = path.resolve(path.dirname(cur), linkTarget);
            let candidate = resolvedLink;
            try {
                candidate = fs.realpathSync(resolvedLink);
            } catch {
                // Broken in-tree relative symlink: cur is already realpath-normalized
            }
            if (candidate !== rootReal && !candidate.startsWith(rootReal + path.sep)) {
                throw Object.assign(new Error('Symlink target escapes profile boundary'), {
                    status: 400,
                    code: 'symlink_escape_rejected'
                });
            }
            continue;
        }
        if (st.isDirectory()) {
            const realCur = fs.realpathSync(cur);
            if (realCur !== rootReal && !realCur.startsWith(rootReal + path.sep)) {
                throw Object.assign(new Error('Directory escapes profile boundary'), {
                    status: 403,
                    code: 'path_traversal_blocked'
                });
            }
            if (visitedDirs.has(realCur)) continue;
            visitedDirs.add(realCur);
            const entries = fs.readdirSync(realCur);
            for (const name of entries) {
                stack.push(path.join(realCur, name));
            }
        }
    }
}

function rewritePromotedProfileMetadata(stagingDir, { targetProfileId, targetDir }) {
    const metaPath = path.join(stagingDir, 'profile.json');
    let st;
    try {
        st = fs.lstatSync(metaPath);
    } catch {
        return;
    }
    if (!st.isFile() || st.isSymbolicLink()) return;
    let parsed;
    try {
        parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    } catch {
        return;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;

    // Rewrite identity & location metadata to match the promoted target profile directory
    // without touching immutable fingerprint fields hashed by identitySha256.
    parsed.id = targetProfileId;
    parsed.profileId = targetProfileId;
    parsed.profileDir = targetDir;
    parsed.storageStatePath = path.join(targetDir, 'storage-state.json');
    parsed._storageGeneration = crypto.randomUUID();

    fs.writeFileSync(metaPath, JSON.stringify(parsed, null, 2), { mode: 0o600 });
    chmodFileBestEffort(metaPath, 0o600);
}

const LOCAL_PROFILE_PATH_KEYS = new Set([
    'profileDir',
    'storageStatePath',
    'userDataDir',
    'nativeDir',
    'trafficDir'
]);

function stripHostPathsRecursive(node, depth = 0) {
    if (depth > 12 || node === null || node === undefined) return node;
    if (Array.isArray(node)) {
        return node.map((item) => stripHostPathsRecursive(item, depth + 1));
    }
    if (typeof node === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(node)) {
            if (LOCAL_PROFILE_PATH_KEYS.has(k)) continue;
            if (UNSAFE_METADATA_KEYS.has(k)) continue;
            out[k] = stripHostPathsRecursive(v, depth + 1);
        }
        return out;
    }
    return node;
}

function stripHostPathsFromProfileSpec(spec) {
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return spec;
    return stripHostPathsRecursive(spec, 0);
}

function measureRegularFilesBytes(dirPath, allowedRoot) {
    if (!fs.existsSync(dirPath)) {
        return { exists: false, sizeBytes: 0 };
    }
    assertWithinRoot(allowedRoot, dirPath);
    let rootStat;
    try {
        rootStat = fs.lstatSync(dirPath);
    } catch {
        return { exists: false, sizeBytes: 0 };
    }
    if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
        return { exists: false, sizeBytes: 0 };
    }

    const rootReal = fs.realpathSync(dirPath);
    const stack = [dirPath];
    const visited = new Set([rootReal]);
    let totalBytes = 0;

    while (stack.length > 0) {
        const cur = stack.pop();
        let entries;
        try {
            entries = fs.readdirSync(cur);
        } catch {
            continue;
        }
        for (const name of entries) {
            const full = path.join(cur, name);
            let st;
            try {
                st = fs.lstatSync(full);
            } catch {
                continue;
            }
            if (st.isSymbolicLink()) continue;
            if (st.isFile()) {
                totalBytes += Number(st.size) || 0;
            } else if (st.isDirectory()) {
                try {
                    const realChild = fs.realpathSync(full);
                    if (!realChild.startsWith(rootReal + path.sep)) continue;
                    if (visited.has(realChild)) continue;
                    visited.add(realChild);
                    stack.push(full);
                } catch {
                    // skip unreadable dir
                }
            }
        }
    }
    return { exists: true, sizeBytes: totalBytes };
}

function cleanPlainValue(val, depth = 0) {
    if (depth > 6) return null;
    if (val === null || val === undefined) return null;
    if (typeof val === 'string') return val.replace(/\x00/g, '').slice(0, 1024);
    if (typeof val === 'number') return Number.isFinite(val) ? val : null;
    if (typeof val === 'boolean') return val;
    if (Array.isArray(val)) {
        return val.slice(0, 100).map((item) => cleanPlainValue(item, depth + 1));
    }
    if (typeof val === 'object') {
        const out = {};
        let count = 0;
        for (const [k, v] of Object.entries(val)) {
            if (count >= 64) break;
            const key = String(k || '').replace(/\x00/g, '').trim().slice(0, 100);
            if (!key || UNSAFE_METADATA_KEYS.has(key)) continue;
            if (v === undefined) continue;
            out[key] = cleanPlainValue(v, depth + 1);
            count += 1;
        }
        return out;
    }
    return null;
}

export function sanitizeMetadata(rawMetadata, { maxBytes = MAX_METADATA_BYTES } = {}) {
    if (rawMetadata === undefined || rawMetadata === null) return {};
    if (typeof rawMetadata !== 'object' || Array.isArray(rawMetadata)) {
        throw Object.assign(new Error('metadata must be a plain JSON object'), {
            status: 400,
            code: 'invalid_metadata'
        });
    }
    let rawSerialized;
    try {
        rawSerialized = JSON.stringify(rawMetadata);
    } catch {
        throw Object.assign(new Error('metadata must be JSON-serializable'), {
            status: 400,
            code: 'invalid_metadata'
        });
    }
    if (typeof rawSerialized !== 'string') {
        throw Object.assign(new Error('metadata must be a plain JSON object'), {
            status: 400,
            code: 'invalid_metadata'
        });
    }
    if (Buffer.byteLength(rawSerialized, 'utf8') > maxBytes) {
        throw Object.assign(new Error(`metadata exceeds maximum size of ${maxBytes} bytes`), {
            status: 400,
            code: 'metadata_too_large'
        });
    }
    const cleaned = cleanPlainValue(rawMetadata, 0);
    let serialized;
    try {
        serialized = JSON.stringify(cleaned);
    } catch {
        throw Object.assign(new Error('metadata must be JSON-serializable'), {
            status: 400,
            code: 'invalid_metadata'
        });
    }
    if (Buffer.byteLength(serialized, 'utf8') > maxBytes) {
        throw Object.assign(new Error(`metadata exceeds maximum size of ${maxBytes} bytes`), {
            status: 400,
            code: 'metadata_too_large'
        });
    }
    return cleaned;
}

export function sanitizeCallbackSummaryForLedger(rawPayload) {
    if (!rawPayload || typeof rawPayload !== 'object') return null;
    const rawError = typeof rawPayload.error === 'string' && rawPayload.error.trim()
        ? rawPayload.error.trim().slice(0, 120)
        : null;
    return {
        origin: typeof rawPayload.origin === 'string' && rawPayload.origin ? rawPayload.origin.slice(0, 256) : null,
        pathname: typeof rawPayload.pathname === 'string' && rawPayload.pathname ? rawPayload.pathname.slice(0, 256) : null,
        hasCode: Boolean(rawPayload.code || rawPayload.hasCode),
        hasError: Boolean(rawError || rawPayload.hasError),
        error: rawError,
        capturedAt: typeof rawPayload.capturedAt === 'string' && rawPayload.capturedAt ? rawPayload.capturedAt : null
    };
}

function safeJsonParse(raw, fallback = null) {
    if (typeof raw !== 'string' || !raw) return fallback;
    try {
        return JSON.parse(raw);
    } catch {
        return fallback;
    }
}

function clampPagination(limit, offset) {
    const cleanLimit = Number.isFinite(Number(limit)) && Number(limit) > 0
        ? Math.min(MAX_LIST_LIMIT, Math.max(1, Math.floor(Number(limit))))
        : DEFAULT_LIST_LIMIT;
    const cleanOffset = Number.isFinite(Number(offset)) && Number(offset) >= 0
        ? Math.floor(Number(offset))
        : 0;
    return { limit: cleanLimit, offset: cleanOffset };
}

function formatSessionRow(row) {
    if (!row) return null;
    const callbackSummary = safeJsonParse(row.callback_summary_json, null);
    const metadata = safeJsonParse(row.metadata_json, {}) || {};
    return {
        sessionId: row.session_id,
        tenantId: row.tenant_id,
        productId: row.product_id,
        sessionMode: row.session_mode,
        subjectId: row.subject_id,
        subjectLabel: row.subject_label,
        profileId: row.profile_id || null,
        operatorId: row.operator_id,
        executionPolicy: row.execution_policy || 'cloud_only',
        startUrl: row.start_url_redacted || null,
        proxyRedacted: row.proxy_redacted || null,
        exitSummary: row.proxy_redacted ? { proxy: row.proxy_redacted } : null,
        status: row.status,
        callbackCaptured: Boolean(row.callback_captured),
        callbackEvent: callbackSummary ? { captured: true, ...callbackSummary } : null,
        promoted: Boolean(row.promoted),
        promotedSubjectId: row.promoted_subject_id || null,
        promotedProfileId: row.promoted_profile_id || null,
        promoteOnClose: Boolean(row.promote_on_close),
        metadata,
        createdAt: row.created_at,
        expiresAt: row.expires_at,
        stoppedAt: row.stopped_at || null,
        durationSec: row.duration_sec !== null && row.duration_sec !== undefined ? Number(row.duration_sec) : null,
        stopReason: row.stop_reason || null,
        revision: row.revision !== null && row.revision !== undefined ? Number(row.revision) : null,
        updatedAt: row.updated_at
    };
}

function formatEnvironmentRow(row) {
    if (!row) return null;
    return {
        tenantId: row.tenant_id,
        subjectId: row.subject_id,
        profileId: row.profile_id,
        subjectLabel: row.subject_label || row.subject_id,
        status: row.status,
        sourceMode: row.source_mode,
        specHash: row.spec_hash || null,
        proxyRedacted: row.proxy_redacted || null,
        fingerprintPreset: safeJsonParse(row.fingerprint_preset_json, null),
        metadata: safeJsonParse(row.metadata_json, {}) || {},
        lastSessionId: row.last_session_id || null,
        lastOperatorId: row.last_operator_id || null,
        sessionCount: Number(row.session_count) || 0,
        totalDurationSec: Number(row.total_duration_sec) || 0,
        callbackSuccessCount: Number(row.callback_success_count) || 0,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        lastUsedAt: row.last_used_at || null,
        deletedAt: row.deleted_at || null
    };
}

export function createCloudBaasStore({
    dataDir = null,
    dbPath = null,
    profilesRootDir = null,
    nowImpl = () => Date.now()
} = {}) {
    const resolvedDataDir = dataDir ? path.resolve(String(dataDir)) : null;
    const effectiveDbPath = dbPath
        ? (String(dbPath) === ':memory:' ? ':memory:' : path.resolve(String(dbPath)))
        : (resolvedDataDir ? path.join(resolvedDataDir, 'cloud-baas-ledger.sqlite') : ':memory:');
    const effectiveProfilesRoot = profilesRootDir
        ? path.resolve(String(profilesRootDir))
        : (resolvedDataDir ? path.join(resolvedDataDir, 'cloud-baas-profiles') : null);

    if (effectiveDbPath !== ':memory:') {
        fs.mkdirSync(path.dirname(effectiveDbPath), { recursive: true, mode: 0o700 });
    }
    if (effectiveProfilesRoot) {
        fs.mkdirSync(effectiveProfilesRoot, { recursive: true, mode: 0o700 });
        try { fs.chmodSync(effectiveProfilesRoot, 0o700); } catch {}
    }

    const db = new DatabaseSync(effectiveDbPath);
    if (effectiveDbPath !== ':memory:') {
        chmodFileBestEffort(effectiveDbPath, 0o600);
        db.exec('PRAGMA journal_mode = WAL;');
        db.exec('PRAGMA synchronous = NORMAL;');
        chmodFileBestEffort(`${effectiveDbPath}-wal`, 0o600);
        chmodFileBestEffort(`${effectiveDbPath}-shm`, 0o600);
    }
    db.exec('PRAGMA busy_timeout = 5000;');

    db.exec(`
        CREATE TABLE IF NOT EXISTS cloud_sessions (
            session_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            product_id TEXT NOT NULL,
            session_mode TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            subject_label TEXT,
            profile_id TEXT,
            operator_id TEXT NOT NULL,
            execution_policy TEXT NOT NULL DEFAULT 'cloud_only',
            start_url_redacted TEXT,
            proxy_redacted TEXT,
            status TEXT NOT NULL,
            callback_captured INTEGER NOT NULL DEFAULT 0,
            callback_summary_json TEXT,
            promoted INTEGER NOT NULL DEFAULT 0,
            promoted_subject_id TEXT,
            promoted_profile_id TEXT,
            promote_on_close INTEGER NOT NULL DEFAULT 0,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            stopped_at TEXT,
            stopped_at_ms INTEGER,
            duration_sec INTEGER,
            stop_reason TEXT,
            revision INTEGER,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_cloud_sessions_tenant_created
            ON cloud_sessions (tenant_id, created_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_cloud_sessions_tenant_subject
            ON cloud_sessions (tenant_id, subject_id, created_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_cloud_sessions_tenant_operator
            ON cloud_sessions (tenant_id, operator_id, created_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_cloud_sessions_tenant_status
            ON cloud_sessions (tenant_id, status);

        CREATE TABLE IF NOT EXISTS cloud_environments (
            tenant_id TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            profile_id TEXT NOT NULL,
            subject_label TEXT,
            status TEXT NOT NULL DEFAULT 'active',
            source_mode TEXT NOT NULL DEFAULT 'persistent',
            spec_hash TEXT,
            proxy_redacted TEXT,
            fingerprint_preset_json TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            last_session_id TEXT,
            last_operator_id TEXT,
            session_count INTEGER NOT NULL DEFAULT 0,
            total_duration_sec INTEGER NOT NULL DEFAULT 0,
            callback_success_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_used_at TEXT,
            deleted_at TEXT,
            PRIMARY KEY (tenant_id, subject_id)
        );

        CREATE INDEX IF NOT EXISTS idx_cloud_envs_tenant_status
            ON cloud_environments (tenant_id, status, last_used_at DESC);
        CREATE INDEX IF NOT EXISTS idx_cloud_envs_tenant_operator
            ON cloud_environments (tenant_id, last_operator_id, status);
    `);
    if (effectiveDbPath !== ':memory:') {
        chmodFileBestEffort(`${effectiveDbPath}-wal`, 0o600);
        chmodFileBestEffort(`${effectiveDbPath}-shm`, 0o600);
    }

    // Startup self-healing: mark interrupted running/stopping sessions as stopped (gateway_restarted)
    {
        const nowMs = nowImpl();
        const nowIso = new Date(nowMs).toISOString();
        db.prepare(`
            UPDATE cloud_sessions
            SET status = 'stopped',
                stop_reason = 'gateway_restarted',
                stopped_at = COALESCE(stopped_at, ?),
                stopped_at_ms = COALESCE(stopped_at_ms, ?),
                duration_sec = CASE
                    WHEN duration_sec IS NOT NULL AND duration_sec > 0 THEN duration_sec
                    ELSE MAX(0, CAST((? - created_at_ms) / 1000 AS INTEGER))
                END,
                updated_at = ?
            WHERE status IN ('running', 'stopping')
        `).run(nowIso, nowMs, nowMs, nowIso);
    }

    let closed = false;

    function ensureTenantProfilesDir(tenantId, subjectId = null) {
        const tenantDirName = resolveTenantDir(tenantId);
        const profileId = subjectId !== null && subjectId !== undefined && String(subjectId).trim() !== ''
            ? resolveProfileKey(String(subjectId))
            : null;
        if (!effectiveProfilesRoot) {
            return { tenantProfilesDir: null, profileId };
        }
        const tenantProfilesDir = assertWithinRoot(
            effectiveProfilesRoot,
            path.join(effectiveProfilesRoot, tenantDirName)
        );
        fs.mkdirSync(tenantProfilesDir, { recursive: true, mode: 0o700 });
        try { fs.chmodSync(tenantProfilesDir, 0o700); } catch {}
        if (profileId) {
            assertWithinRoot(tenantProfilesDir, path.join(tenantProfilesDir, profileId));
        }
        return { tenantProfilesDir, profileId };
    }

    function upsertSessionCreated(rec = {}) {
        const nowMs = Number(rec.createdAtMs) || nowImpl();
        const nowIso = rec.createdAt || new Date(nowMs).toISOString();
        const metaJson = JSON.stringify(sanitizeMetadata(rec.metadata || {}));
        db.prepare(`
            INSERT INTO cloud_sessions (
                session_id, tenant_id, product_id, session_mode, subject_id, subject_label,
                profile_id, operator_id, execution_policy, start_url_redacted, proxy_redacted,
                status, callback_captured, callback_summary_json, promoted, promoted_subject_id,
                promoted_profile_id, promote_on_close, metadata_json, created_at, created_at_ms,
                expires_at, stopped_at, stopped_at_ms, duration_sec, stop_reason, revision, updated_at
            ) VALUES (
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, NULL, NULL, NULL, NULL, NULL, ?
            )
            ON CONFLICT(session_id) DO UPDATE SET
                status = excluded.status,
                expires_at = excluded.expires_at,
                promote_on_close = excluded.promote_on_close,
                updated_at = excluded.updated_at
        `).run(
            String(rec.sessionId),
            String(rec.tenantId || 'default'),
            String(rec.productId || 'cloud-baas'),
            rec.sessionMode === 'ephemeral' ? 'ephemeral' : 'persistent',
            String(rec.subjectId),
            rec.subjectLabel ? String(rec.subjectLabel) : null,
            rec.profileId ? String(rec.profileId) : null,
            String(rec.operatorId || 'operator'),
            'cloud_only',
            rec.startUrlRedacted ? String(rec.startUrlRedacted) : null,
            rec.proxyRedacted ? String(rec.proxyRedacted) : null,
            String(rec.status || 'running'),
            rec.callbackCaptured ? 1 : 0,
            rec.callbackSummary ? JSON.stringify(sanitizeCallbackSummaryForLedger(rec.callbackSummary)) : null,
            rec.promoted ? 1 : 0,
            rec.promotedSubjectId ? String(rec.promotedSubjectId) : null,
            rec.promotedProfileId ? String(rec.promotedProfileId) : null,
            rec.promoteOnClose ? 1 : 0,
            metaJson,
            nowIso,
            nowMs,
            String(rec.expiresAt || nowIso),
            nowIso
        );
    }

    function markSessionCallback(sessionId, rawPayload) {
        const summary = sanitizeCallbackSummaryForLedger(rawPayload);
        const nowIso = new Date(nowImpl()).toISOString();
        db.prepare(`
            UPDATE cloud_sessions
            SET callback_captured = 1,
                callback_summary_json = ?,
                updated_at = ?
            WHERE session_id = ?
        `).run(JSON.stringify(summary), nowIso, String(sessionId));
    }

    function markSessionPromoteTarget(sessionId, promoteConfig) {
        const nowIso = new Date(nowImpl()).toISOString();
        const enabled = Boolean(promoteConfig);
        db.prepare(`
            UPDATE cloud_sessions
            SET promote_on_close = ?,
                updated_at = ?
            WHERE session_id = ?
        `).run(enabled ? 1 : 0, nowIso, String(sessionId));
    }

    function markSessionStopped(rec = {}) {
        const stoppedAtMs = Number(rec.stoppedAtMs) || nowImpl();
        const stoppedAt = rec.stoppedAt || new Date(stoppedAtMs).toISOString();
        const durationSec = Math.max(0, Math.floor(Number(rec.durationSec) || 0));
        const promoted = Boolean(rec.promoted);
        const promotedSubjectId = rec.promotedSubjectId ? String(rec.promotedSubjectId) : null;
        const promotedProfileId = rec.promotedProfileId ? String(rec.promotedProfileId) : null;
        const revision = rec.revision !== null && rec.revision !== undefined && Number.isFinite(Number(rec.revision))
            ? Number(rec.revision)
            : null;

        db.prepare(`
            UPDATE cloud_sessions
            SET status = 'stopped',
                stopped_at = ?,
                stopped_at_ms = ?,
                duration_sec = ?,
                stop_reason = ?,
                revision = COALESCE(?, revision),
                promoted = ?,
                promoted_subject_id = ?,
                promoted_profile_id = ?,
                updated_at = ?
            WHERE session_id = ?
        `).run(
            stoppedAt,
            stoppedAtMs,
            durationSec,
            String(rec.stopReason || 'stopped'),
            revision,
            promoted ? 1 : 0,
            promoted ? promotedSubjectId : null,
            promoted ? promotedProfileId : null,
            stoppedAt,
            String(rec.sessionId)
        );

        // Update persistent environment duration & callback counters when session stops
        if (rec.sessionMode === 'persistent' && rec.tenantId && rec.subjectId) {
            db.prepare(`
                UPDATE cloud_environments
                SET total_duration_sec = total_duration_sec + ?,
                    callback_success_count = callback_success_count + ?,
                    last_used_at = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND subject_id = ? AND status = 'active'
            `).run(
                durationSec,
                rec.callbackCaptured ? 1 : 0,
                stoppedAt,
                stoppedAt,
                String(rec.tenantId),
                String(rec.subjectId)
            );
        } else if (promoted && rec.tenantId && promotedSubjectId && durationSec > 0) {
            // If promoteProfileDir ran with 0 duration before stop finalized, keep total_duration_sec accurate
            db.prepare(`
                UPDATE cloud_environments
                SET total_duration_sec = CASE WHEN total_duration_sec < ? THEN ? ELSE total_duration_sec END,
                    last_used_at = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND subject_id = ? AND status = 'active'
            `).run(
                durationSec,
                durationSec,
                stoppedAt,
                stoppedAt,
                String(rec.tenantId),
                promotedSubjectId
            );
        }
    }

    function getSessionRecord(sessionId) {
        const row = db.prepare('SELECT * FROM cloud_sessions WHERE session_id = ?').get(String(sessionId || ''));
        return formatSessionRow(row);
    }

    function listSessions({
        tenantId = null,
        subjectId = null,
        operatorId = null,
        status = null,
        sessionMode = null,
        callbackCaptured = undefined,
        promoted = undefined,
        fromMs = null,
        toMs = null,
        limit = DEFAULT_LIST_LIMIT,
        offset = 0
    } = {}) {
        const where = [];
        const params = [];
        if (tenantId && tenantId !== '*') {
            where.push('tenant_id = ?');
            params.push(String(tenantId));
        }
        if (subjectId) {
            where.push('subject_id = ?');
            params.push(String(subjectId));
        }
        if (operatorId) {
            where.push('operator_id = ?');
            params.push(String(operatorId));
        }
        if (status) {
            where.push('status = ?');
            params.push(String(status));
        }
        if (sessionMode) {
            where.push('session_mode = ?');
            params.push(String(sessionMode));
        }
        if (typeof callbackCaptured === 'boolean') {
            where.push('callback_captured = ?');
            params.push(callbackCaptured ? 1 : 0);
        }
        if (typeof promoted === 'boolean') {
            where.push('promoted = ?');
            params.push(promoted ? 1 : 0);
        }
        if (Number.isFinite(Number(fromMs)) && fromMs !== null) {
            where.push('created_at_ms >= ?');
            params.push(Math.floor(Number(fromMs)));
        }
        if (Number.isFinite(Number(toMs)) && toMs !== null) {
            where.push('created_at_ms <= ?');
            params.push(Math.floor(Number(toMs)));
        }

        const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
        const pg = clampPagination(limit, offset);
        const totalRow = db.prepare(`SELECT COUNT(*) AS cnt FROM cloud_sessions ${whereSql}`).get(...params);
        const rows = db.prepare(
            `SELECT * FROM cloud_sessions ${whereSql} ORDER BY created_at_ms DESC, session_id DESC LIMIT ? OFFSET ?`
        ).all(...params, pg.limit, pg.offset);

        return {
            items: rows.map(formatSessionRow),
            total: Number(totalRow?.cnt) || 0,
            limit: pg.limit,
            offset: pg.offset
        };
    }

    function upsertEnvironmentActive(rec = {}) {
        const safeTenant = assertSafeId(String(rec.tenantId || 'default'), 'tenantId');
        const safeSubject = assertSafeId(String(rec.subjectId || ''), 'subjectId');
        const profileId = rec.profileId ? String(rec.profileId) : resolveProfileKey(safeSubject);
        const nowIso = rec.nowIso || new Date(nowImpl()).toISOString();
        const sourceMode = rec.sourceMode === 'promoted_from_ephemeral' ? 'promoted_from_ephemeral' : 'persistent';
        const fpJson = rec.fingerprintPreset !== undefined && rec.fingerprintPreset !== null
            ? JSON.stringify(cleanPlainValue(rec.fingerprintPreset, 0))
            : null;
        const metaJson = JSON.stringify(sanitizeMetadata(rec.metadata || {}));
        const addDuration = Math.max(0, Math.floor(Number(rec.durationSec) || 0));
        const addCallback = rec.callbackCaptured ? 1 : 0;
        const addSessions = rec.incrementSessionCount === false ? 0 : 1;

        db.prepare(`
            INSERT INTO cloud_environments (
                tenant_id, subject_id, profile_id, subject_label, status, source_mode,
                spec_hash, proxy_redacted, fingerprint_preset_json, metadata_json,
                last_session_id, last_operator_id, session_count, total_duration_sec,
                callback_success_count, created_at, updated_at, last_used_at, deleted_at
            ) VALUES (
                ?, ?, ?, ?, 'active', ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?, NULL
            )
            ON CONFLICT(tenant_id, subject_id) DO UPDATE SET
                profile_id = excluded.profile_id,
                subject_label = COALESCE(excluded.subject_label, cloud_environments.subject_label),
                status = 'active',
                source_mode = CASE
                    WHEN excluded.source_mode = 'promoted_from_ephemeral' THEN 'promoted_from_ephemeral'
                    ELSE cloud_environments.source_mode
                END,
                spec_hash = COALESCE(excluded.spec_hash, cloud_environments.spec_hash),
                proxy_redacted = COALESCE(excluded.proxy_redacted, cloud_environments.proxy_redacted),
                fingerprint_preset_json = COALESCE(excluded.fingerprint_preset_json, cloud_environments.fingerprint_preset_json),
                metadata_json = CASE
                    WHEN excluded.metadata_json != '{}' THEN excluded.metadata_json
                    ELSE cloud_environments.metadata_json
                END,
                last_session_id = COALESCE(excluded.last_session_id, cloud_environments.last_session_id),
                last_operator_id = COALESCE(excluded.last_operator_id, cloud_environments.last_operator_id),
                session_count = cloud_environments.session_count + excluded.session_count,
                total_duration_sec = cloud_environments.total_duration_sec + excluded.total_duration_sec,
                callback_success_count = cloud_environments.callback_success_count + excluded.callback_success_count,
                updated_at = excluded.updated_at,
                last_used_at = excluded.last_used_at,
                deleted_at = NULL
        `).run(
            safeTenant,
            safeSubject,
            profileId,
            rec.subjectLabel ? String(rec.subjectLabel) : safeSubject,
            sourceMode,
            rec.specHash ? String(rec.specHash) : null,
            rec.proxyRedacted ? String(rec.proxyRedacted) : null,
            fpJson,
            metaJson,
            rec.lastSessionId || rec.sessionId ? String(rec.lastSessionId || rec.sessionId) : null,
            rec.lastOperatorId || rec.operatorId ? String(rec.lastOperatorId || rec.operatorId) : null,
            addSessions,
            addDuration,
            addCallback,
            nowIso,
            nowIso,
            nowIso
        );
        return getEnvironment(safeTenant, safeSubject);
    }

    function getEnvironment(tenantId, subjectId) {
        const safeTenant = assertSafeId(String(tenantId || 'default'), 'tenantId');
        const safeSubject = assertSafeId(String(subjectId || ''), 'subjectId');
        const row = db.prepare(
            'SELECT * FROM cloud_environments WHERE tenant_id = ? AND subject_id = ?'
        ).get(safeTenant, safeSubject);
        return formatEnvironmentRow(row);
    }

    function listEnvironments({
        tenantId = null,
        subjectId = null,
        operatorId = null,
        includeDeleted = false,
        search = '',
        limit = DEFAULT_LIST_LIMIT,
        offset = 0
    } = {}) {
        const where = [];
        const params = [];
        if (tenantId && tenantId !== '*') {
            where.push('tenant_id = ?');
            params.push(String(tenantId));
        }
        if (subjectId) {
            where.push('subject_id = ?');
            params.push(String(subjectId));
        }
        if (operatorId) {
            where.push('last_operator_id = ?');
            params.push(String(operatorId));
        }
        if (!includeDeleted) {
            where.push("status = 'active'");
        }
        const cleanSearch = String(search || '').trim();
        if (cleanSearch) {
            const like = `%${escapeSqliteLike(cleanSearch)}%`;
            where.push("(subject_id LIKE ? ESCAPE '\\' OR subject_label LIKE ? ESCAPE '\\' OR last_operator_id LIKE ? ESCAPE '\\')");
            params.push(like, like, like);
        }

        const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
        const pg = clampPagination(limit, offset);
        const totalRow = db.prepare(`SELECT COUNT(*) AS cnt FROM cloud_environments ${whereSql}`).get(...params);
        const rows = db.prepare(
            `SELECT * FROM cloud_environments ${whereSql} ORDER BY COALESCE(last_used_at, created_at) DESC, subject_id ASC LIMIT ? OFFSET ?`
        ).all(...params, pg.limit, pg.offset);

        return {
            items: rows.map(formatEnvironmentRow),
            total: Number(totalRow?.cnt) || 0,
            limit: pg.limit,
            offset: pg.offset
        };
    }

    function inspectEnvironmentStorage(tenantId, subjectId) {
        const safeTenant = assertSafeId(String(tenantId || 'default'), 'tenantId');
        const safeSubject = assertSafeId(String(subjectId || ''), 'subjectId');
        if (!effectiveProfilesRoot) {
            return { exists: false, sizeBytes: 0 };
        }
        const tenantProfilesDir = assertWithinRoot(
            effectiveProfilesRoot,
            path.join(effectiveProfilesRoot, resolveTenantDir(safeTenant))
        );
        const profileId = resolveProfileKey(safeSubject);
        const targetDir = assertWithinRoot(tenantProfilesDir, path.join(tenantProfilesDir, profileId));
        return measureRegularFilesBytes(targetDir, tenantProfilesDir);
    }

    function readEnvironmentProfileBundle(tenantId, subjectId, { maxBytes = 12 * 1024 * 1024 } = {}) {
        const safeTenant = assertSafeId(String(tenantId || 'default'), 'tenantId');
        const safeSubject = assertSafeId(String(subjectId || ''), 'subjectId');
        const profileId = resolveProfileKey(safeSubject);
        const effectiveMaxBytes = Number.isFinite(Number(maxBytes)) && Number(maxBytes) > 0
            ? Math.floor(Number(maxBytes))
            : 12 * 1024 * 1024;

        if (!effectiveProfilesRoot) {
            return { exists: false, profileId, profileSpec: null, storageState: null };
        }

        const tenantProfilesDir = assertWithinRoot(
            effectiveProfilesRoot,
            path.join(effectiveProfilesRoot, resolveTenantDir(safeTenant))
        );
        const targetDir = assertWithinRoot(tenantProfilesDir, path.join(tenantProfilesDir, profileId));

        let dirStat;
        try {
            dirStat = fs.lstatSync(targetDir);
        } catch (err) {
            if (err?.code === 'ENOENT') {
                return { exists: false, profileId, profileSpec: null, storageState: null };
            }
            throw err;
        }
        if (dirStat.isSymbolicLink()) {
            throw Object.assign(new Error('Symlink target escapes profile boundary'), {
                status: 400,
                code: 'symlink_escape_rejected'
            });
        }
        if (!dirStat.isDirectory()) {
            throw Object.assign(new Error('Environment profile path is not a regular directory'), {
                status: 400,
                code: 'invalid_profile_dir'
            });
        }

        assertNoEscapingSymlinks(targetDir, targetDir);

        const readJsonArtifact = (fileName) => {
            const filePath = assertWithinRoot(targetDir, path.join(targetDir, fileName));
            let st;
            try {
                st = fs.lstatSync(filePath);
            } catch (err) {
                if (err?.code === 'ENOENT') return null;
                throw err;
            }
            if (st.isSymbolicLink()) {
                throw Object.assign(new Error(`${fileName} cannot be a symbolic link`), {
                    status: 400,
                    code: 'symlink_escape_rejected'
                });
            }
            if (!st.isFile()) {
                throw Object.assign(new Error(`${fileName} must be a regular file`), {
                    status: 400,
                    code: 'invalid_profile_file'
                });
            }
            if (Number(st.size) > effectiveMaxBytes) {
                throw Object.assign(
                    new Error(`${fileName} exceeds maximum allowed size of ${effectiveMaxBytes} bytes`),
                    { status: 413, code: 'profile_bundle_too_large' }
                );
            }
            const buf = fs.readFileSync(filePath);
            if (buf.length > effectiveMaxBytes) {
                throw Object.assign(
                    new Error(`${fileName} exceeds maximum allowed size of ${effectiveMaxBytes} bytes`),
                    { status: 413, code: 'profile_bundle_too_large' }
                );
            }
            let parsed;
            try {
                parsed = JSON.parse(buf.toString('utf8'));
            } catch {
                throw Object.assign(new Error(`Invalid JSON in ${fileName}`), {
                    status: 400,
                    code: 'invalid_profile_json'
                });
            }
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                throw Object.assign(new Error(`${fileName} must contain a JSON object`), {
                    status: 400,
                    code: 'invalid_profile_json'
                });
            }
            return parsed;
        };

        const rawProfileSpec = readJsonArtifact('profile.json');
        const profileSpec = rawProfileSpec ? stripHostPathsFromProfileSpec(rawProfileSpec) : null;
        const storageState = readJsonArtifact('storage-state.json');
        const exists = Boolean(profileSpec || storageState);

        return {
            exists,
            profileId,
            profileSpec,
            storageState
        };
    }

    function promoteProfileDir({
        tenantId,
        subjectId,
        sourceDir,
        sourceProfileId = null,
        subjectLabel = null,
        specHash = null,
        proxyRedacted = null,
        fingerprintPreset = null,
        metadata = {},
        operatorId = null,
        sessionId = null,
        durationSec = 0,
        callbackCaptured = false
    } = {}) {
        const safeTenant = assertSafeId(String(tenantId || 'default'), 'tenantId');
        const safeSubject = assertSafeId(String(subjectId || ''), 'subjectId');
        // Validate & sanitize metadata BEFORE touching disk so DB errors never leave unrecorded disk state
        const cleanMetadata = sanitizeMetadata(metadata);
        const targetProfileId = resolveProfileKey(safeSubject);
        let sizeBytes = 0;

        if (sourceDir && !effectiveProfilesRoot) {
            throw Object.assign(
                new Error('Persistent cloud profile storage is not configured (dataDir/profilesRootDir required)'),
                { status: 500, code: 'persistence_storage_unconfigured' }
            );
        }

        if (effectiveProfilesRoot && sourceDir) {
            const resolvedSourceRoot = path.resolve(String(sourceDir));
            if (!fs.existsSync(resolvedSourceRoot)) {
                throw Object.assign(new Error('Ephemeral source profile directory does not exist'), {
                    status: 404,
                    code: 'source_profile_missing'
                });
            }

            let effectiveSourceDir = resolvedSourceRoot;
            if (sourceProfileId) {
                const safeSrcId = assertSafeId(String(sourceProfileId), 'sourceProfileId');
                const nestedCandidate = path.resolve(resolvedSourceRoot, safeSrcId);
                if (
                    nestedCandidate.startsWith(resolvedSourceRoot + path.sep)
                    && fs.existsSync(nestedCandidate)
                    && fs.lstatSync(nestedCandidate).isDirectory()
                ) {
                    effectiveSourceDir = nestedCandidate;
                }
            }

            // Reject any escaping symlinks BEFORE copying (skipping known transient lock files & sockets/FIFOs)
            assertNoEscapingSymlinks(effectiveSourceDir, resolvedSourceRoot);

            const { tenantProfilesDir } = ensureTenantProfilesDir(safeTenant, safeSubject);
            const targetDir = assertWithinRoot(tenantProfilesDir, path.join(tenantProfilesDir, targetProfileId));
            const stagingDir = assertWithinRoot(
                tenantProfilesDir,
                path.join(tenantProfilesDir, `.promote-${targetProfileId}-${crypto.randomBytes(6).toString('hex')}`)
            );
            const backupDir = assertWithinRoot(
                tenantProfilesDir,
                path.join(tenantProfilesDir, `.backup-${targetProfileId}-${crypto.randomBytes(6).toString('hex')}`)
            );

            let movedOldToBackup = false;
            try {
                fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
                const normalizedSrcRoot = path.resolve(effectiveSourceDir);
                fs.cpSync(effectiveSourceDir, stagingDir, {
                    recursive: true,
                    dereference: false,
                    filter: (srcPath) => {
                        if (path.resolve(srcPath) === normalizedSrcRoot) return true;
                        let st = null;
                        try {
                            st = fs.lstatSync(srcPath);
                        } catch {
                            return false;
                        }
                        return !isIgnoredTransientProfileEntry(srcPath, st);
                    }
                });
                assertNoEscapingSymlinks(stagingDir, stagingDir);
                rewritePromotedProfileMetadata(stagingDir, { targetProfileId, targetDir });

                if (fs.existsSync(targetDir)) {
                    fs.renameSync(targetDir, backupDir);
                    movedOldToBackup = true;
                }
                fs.renameSync(stagingDir, targetDir);
                try { fs.chmodSync(targetDir, 0o700); } catch {}

                if (movedOldToBackup) {
                    try { fs.rmSync(backupDir, { recursive: true, force: true }); } catch {}
                }
            } catch (err) {
                try { fs.rmSync(stagingDir, { recursive: true, force: true }); } catch {}
                if (movedOldToBackup && !fs.existsSync(targetDir) && fs.existsSync(backupDir)) {
                    try { fs.renameSync(backupDir, targetDir); } catch {}
                }
                throw err;
            }

            sizeBytes = measureRegularFilesBytes(targetDir, tenantProfilesDir).sizeBytes;
        }

        upsertEnvironmentActive({
            tenantId: safeTenant,
            subjectId: safeSubject,
            profileId: targetProfileId,
            subjectLabel: subjectLabel || safeSubject,
            sourceMode: 'promoted_from_ephemeral',
            specHash,
            proxyRedacted,
            fingerprintPreset,
            metadata: cleanMetadata,
            lastSessionId: sessionId,
            lastOperatorId: operatorId,
            durationSec,
            callbackCaptured,
            incrementSessionCount: true
        });

        return {
            promoted: true,
            subjectId: safeSubject,
            profileId: targetProfileId,
            sizeBytes
        };
    }

    function deleteEnvironmentStorage(tenantId, subjectId) {
        const safeTenant = assertSafeId(String(tenantId || 'default'), 'tenantId');
        const safeSubject = assertSafeId(String(subjectId || ''), 'subjectId');
        const existing = getEnvironment(safeTenant, safeSubject);
        let removedStorage = false;

        if (effectiveProfilesRoot) {
            const tenantProfilesDir = assertWithinRoot(
                effectiveProfilesRoot,
                path.join(effectiveProfilesRoot, resolveTenantDir(safeTenant))
            );
            const targetDir = assertWithinRoot(
                tenantProfilesDir,
                path.join(tenantProfilesDir, resolveProfileKey(safeSubject))
            );
            let targetExists = false;
            try {
                fs.lstatSync(targetDir);
                targetExists = true;
            } catch {
                targetExists = false;
            }
            if (targetExists) {
                fs.rmSync(targetDir, { recursive: true, force: true });
                removedStorage = true;
            }
        }

        const nowIso = new Date(nowImpl()).toISOString();
        const res = db.prepare(`
            UPDATE cloud_environments
            SET status = 'deleted',
                deleted_at = ?,
                updated_at = ?
            WHERE tenant_id = ? AND subject_id = ?
        `).run(nowIso, nowIso, safeTenant, safeSubject);

        return {
            deleted: Boolean(existing || removedStorage || Number(res?.changes || 0) > 0),
            hadRecord: Boolean(existing),
            removedStorage
        };
    }

    function getStats({
        tenantId = null,
        operatorId = null,
        fromMs = null,
        toMs = null
    } = {}) {
        const sessWhere = [];
        const sessParams = [];
        if (tenantId && tenantId !== '*') {
            sessWhere.push('tenant_id = ?');
            sessParams.push(String(tenantId));
        }
        if (operatorId) {
            sessWhere.push('operator_id = ?');
            sessParams.push(String(operatorId));
        }
        if (Number.isFinite(Number(fromMs)) && fromMs !== null) {
            sessWhere.push('created_at_ms >= ?');
            sessParams.push(Math.floor(Number(fromMs)));
        }
        if (Number.isFinite(Number(toMs)) && toMs !== null) {
            sessWhere.push('created_at_ms <= ?');
            sessParams.push(Math.floor(Number(toMs)));
        }
        const sessWhereSql = sessWhere.length > 0 ? `WHERE ${sessWhere.join(' AND ')}` : '';

        const agg = db.prepare(`
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS running,
                SUM(CASE WHEN status = 'stopped' THEN 1 ELSE 0 END) AS stopped,
                SUM(CASE WHEN session_mode = 'persistent' THEN 1 ELSE 0 END) AS persistent,
                SUM(CASE WHEN session_mode = 'ephemeral' THEN 1 ELSE 0 END) AS ephemeral,
                SUM(CASE WHEN callback_captured = 1 THEN 1 ELSE 0 END) AS callback_captured,
                SUM(CASE WHEN promoted = 1 THEN 1 ELSE 0 END) AS promoted,
                COALESCE(SUM(COALESCE(duration_sec, 0)), 0) AS total_duration_sec,
                SUM(CASE WHEN duration_sec IS NOT NULL THEN 1 ELSE 0 END) AS duration_count
            FROM cloud_sessions
            ${sessWhereSql}
        `).get(...sessParams) || {};

        const totalDurationSec = Number(agg.total_duration_sec) || 0;
        const durationCount = Number(agg.duration_count) || 0;
        const avgDurationSec = durationCount > 0 ? Math.round(totalDurationSec / durationCount) : 0;

        const byOperatorRows = db.prepare(`
            SELECT
                operator_id,
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS running,
                SUM(CASE WHEN status = 'stopped' THEN 1 ELSE 0 END) AS stopped,
                SUM(CASE WHEN session_mode = 'persistent' THEN 1 ELSE 0 END) AS persistent,
                SUM(CASE WHEN session_mode = 'ephemeral' THEN 1 ELSE 0 END) AS ephemeral,
                SUM(CASE WHEN callback_captured = 1 THEN 1 ELSE 0 END) AS callback_captured,
                SUM(CASE WHEN promoted = 1 THEN 1 ELSE 0 END) AS promoted,
                COALESCE(SUM(COALESCE(duration_sec, 0)), 0) AS total_duration_sec,
                SUM(CASE WHEN duration_sec IS NOT NULL THEN 1 ELSE 0 END) AS duration_count
            FROM cloud_sessions
            ${sessWhereSql}
            GROUP BY operator_id
            ORDER BY total DESC, operator_id ASC
        `).all(...sessParams);

        const byDayRows = db.prepare(`
            SELECT
                substr(created_at, 1, 10) AS day,
                COUNT(*) AS total,
                SUM(CASE WHEN session_mode = 'persistent' THEN 1 ELSE 0 END) AS persistent,
                SUM(CASE WHEN session_mode = 'ephemeral' THEN 1 ELSE 0 END) AS ephemeral,
                SUM(CASE WHEN callback_captured = 1 THEN 1 ELSE 0 END) AS callback_captured,
                SUM(CASE WHEN promoted = 1 THEN 1 ELSE 0 END) AS promoted,
                COALESCE(SUM(COALESCE(duration_sec, 0)), 0) AS total_duration_sec
            FROM cloud_sessions
            ${sessWhereSql}
            GROUP BY day
            ORDER BY day ASC
        `).all(...sessParams);

        const envWhere = [];
        const envParams = [];
        if (tenantId && tenantId !== '*') {
            envWhere.push('tenant_id = ?');
            envParams.push(String(tenantId));
        }
        const envWhereSql = envWhere.length > 0 ? `WHERE ${envWhere.join(' AND ')}` : '';
        const envAgg = db.prepare(`
            SELECT
                SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS total_active,
                SUM(CASE WHEN status = 'deleted' THEN 1 ELSE 0 END) AS deleted_total
            FROM cloud_environments
            ${envWhereSql}
        `).get(...envParams) || {};

        const rangeWhere = [...envWhere];
        const rangeParams = [...envParams];
        if (Number.isFinite(Number(fromMs)) && fromMs !== null) {
            rangeWhere.push('created_at >= ?');
            rangeParams.push(new Date(Math.floor(Number(fromMs))).toISOString());
        }
        if (Number.isFinite(Number(toMs)) && toMs !== null) {
            rangeWhere.push('created_at <= ?');
            rangeParams.push(new Date(Math.floor(Number(toMs))).toISOString());
        }
        const rangeWhereSql = rangeWhere.length > 0 ? `WHERE ${rangeWhere.join(' AND ')}` : '';
        const envRangeAgg = db.prepare(`
            SELECT
                COUNT(*) AS created_in_range,
                SUM(CASE WHEN source_mode = 'promoted_from_ephemeral' THEN 1 ELSE 0 END) AS promoted_in_range
            FROM cloud_environments
            ${rangeWhereSql}
        `).get(...rangeParams) || {};

        return {
            sessions: {
                total: Number(agg.total) || 0,
                running: Number(agg.running) || 0,
                stopped: Number(agg.stopped) || 0,
                persistent: Number(agg.persistent) || 0,
                ephemeral: Number(agg.ephemeral) || 0,
                callbackCaptured: Number(agg.callback_captured) || 0,
                promoted: Number(agg.promoted) || 0,
                avgDurationSec,
                totalDurationSec
            },
            environments: {
                totalActive: Number(envAgg.total_active) || 0,
                createdInRange: Number(envRangeAgg.created_in_range) || 0,
                promotedInRange: Number(envRangeAgg.promoted_in_range) || 0,
                deletedTotal: Number(envAgg.deleted_total) || 0
            },
            byOperator: byOperatorRows.map((r) => {
                const dur = Number(r.total_duration_sec) || 0;
                const dCnt = Number(r.duration_count) || 0;
                return {
                    operatorId: r.operator_id,
                    total: Number(r.total) || 0,
                    running: Number(r.running) || 0,
                    stopped: Number(r.stopped) || 0,
                    persistent: Number(r.persistent) || 0,
                    ephemeral: Number(r.ephemeral) || 0,
                    callbackCaptured: Number(r.callback_captured) || 0,
                    promoted: Number(r.promoted) || 0,
                    totalDurationSec: dur,
                    avgDurationSec: dCnt > 0 ? Math.round(dur / dCnt) : 0
                };
            }),
            byDay: byDayRows.map((r) => ({
                day: r.day,
                total: Number(r.total) || 0,
                persistent: Number(r.persistent) || 0,
                ephemeral: Number(r.ephemeral) || 0,
                callbackCaptured: Number(r.callback_captured) || 0,
                promoted: Number(r.promoted) || 0,
                totalDurationSec: Number(r.total_duration_sec) || 0
            }))
        };
    }

    function close() {
        if (closed) return;
        closed = true;
        try {
            db.close();
        } catch {
            // best-effort close
        }
    }

    return {
        isInMemory: effectiveDbPath === ':memory:',
        resolveTenantDir,
        resolveProfileKey,
        ensureTenantProfilesDir,
        promoteProfileDir,
        inspectEnvironmentStorage,
        readEnvironmentProfileBundle,
        deleteEnvironmentStorage,
        upsertSessionCreated,
        markSessionCallback,
        markSessionPromoteTarget,
        markSessionStopped,
        getSessionRecord,
        listSessions,
        upsertEnvironmentActive,
        getEnvironment,
        listEnvironments,
        getStats,
        close
    };
}
