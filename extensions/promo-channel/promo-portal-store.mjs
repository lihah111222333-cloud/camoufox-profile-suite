// SPDX-License-Identifier: AGPL-3.0-or-later
// SQLite-backed store for Promo Channel standalone web portal:
//   - promo_operators (scrypt password hashing + per-operator tenant scope)
//   - promo_web_sessions (SHA-256 hashed cfx_pm_* bearer tokens, 12h default TTL)
//   - promo_submissions (strictly non-secret submission & Vault sync ledger)
//   - In-memory sliding-window login brute-force protection (8 failures / 60s -> 429)
//
// Zero third-party dependencies; strictly isolated to promo-channel extension state.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export const PROMO_TOKEN_PREFIX = 'cfx_pm_';
export const DEFAULT_PROMO_TENANT_ID = 'promo';
export const DEFAULT_PROMO_PRODUCT_ID = 'promo-cloud';
export const DEFAULT_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
export const LOGIN_RATE_WINDOW_MS = 60 * 1000;
export const LOGIN_RATE_MAX_FAILURES = 8;
export const MAX_NOTE_LENGTH = 500;
export const DEFAULT_LIST_LIMIT = 50;
export const MAX_LIST_LIMIT = 200;

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;

const USERNAME_RE = /^[A-Za-z0-9._-]{2,64}$/;
const SAFE_ID_RE = /^[A-Za-z0-9._-]{1,80}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ALLOWED_OPERATOR_STATUSES = new Set(['active', 'disabled']);
const ALLOWED_SYNC_STATUSES = new Set(['pending', 'synced', 'failed', 'unconfigured']);

// Precomputed dummy hash used when username does not exist to equalize scrypt timing
const DUMMY_SALT_HEX = '0123456789abcdef0123456789abcdef';
const DUMMY_HASH_BUF = crypto.scryptSync('camoufox-dummy-timing-guard', Buffer.from(DUMMY_SALT_HEX, 'hex'), SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P
});

function makeStoreError(message, status = 400, code = 'promo_portal_error', extra = null) {
    const err = new Error(message);
    err.status = status;
    err.code = code;
    if (extra && typeof extra === 'object') {
        Object.assign(err, extra);
    }
    return err;
}

function sha256Hex(value) {
    return crypto.createHash('sha256').update(String(value ?? ''), 'utf8').digest('hex');
}

export function computeDeterministicAcctId(email) {
    const norm = assertValidPromoEmail(email);
    const digest = crypto.createHash('sha1').update(norm, 'utf8').digest('hex').slice(0, 12);
    return `acct-${digest}`;
}

export function assertValidPromoUsername(rawUsername) {
    const trimmed = String(rawUsername ?? '').trim().toLowerCase();
    if (!trimmed || !USERNAME_RE.test(trimmed) || trimmed.includes('..')) {
        throw makeStoreError(
            '用户名须为 2-64 位字母、数字、点、下划线或短横线，且不得包含 ..',
            400,
            'invalid_username'
        );
    }
    return trimmed;
}

export function assertValidPromoTenantId(rawTenantId, fallback = DEFAULT_PROMO_TENANT_ID) {
    const raw = rawTenantId === undefined || rawTenantId === null || String(rawTenantId).trim() === ''
        ? fallback
        : String(rawTenantId).trim();
    if (!raw || raw === '*' || raw.includes('..') || !SAFE_ID_RE.test(raw)) {
        throw makeStoreError('tenantId 格式非法', 400, 'invalid_tenant_id');
    }
    return raw;
}

export function assertValidPromoSubjectId(rawSubjectId, label = 'subjectId') {
    const trimmed = String(rawSubjectId ?? '').trim();
    if (
        !trimmed
        || trimmed.includes('..')
        || trimmed.includes('/')
        || trimmed.includes('\\')
        || /[\x00-\x1f\x7f]/.test(trimmed)
        || !SAFE_ID_RE.test(trimmed)
    ) {
        throw makeStoreError(`${label} 格式非法`, 400, 'invalid_subject_id');
    }
    return trimmed;
}

export function assertValidPromoEmail(rawEmail) {
    const norm = String(rawEmail ?? '').trim().toLowerCase();
    if (!norm || norm.length > 254 || /[\x00-\x1f\x7f]/.test(norm) || !EMAIL_RE.test(norm)) {
        throw makeStoreError('请输入有效的账号邮箱地址', 400, 'invalid_email');
    }
    return norm;
}

export function assertValidPromoPassword(rawPassword) {
    const pwd = typeof rawPassword === 'string' ? rawPassword : '';
    if (pwd.length < 6 || pwd.length > 256 || pwd.includes('\x00')) {
        throw makeStoreError('密码长度须为 6-256 个字符', 400, 'invalid_password');
    }
    return pwd;
}

export function sanitizePromoNote(rawNote) {
    if (rawNote === undefined || rawNote === null) return '';
    return String(rawNote).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim().slice(0, MAX_NOTE_LENGTH);
}

export function sanitizeVaultSyncError(rawError) {
    if (rawError === undefined || rawError === null) return null;
    const text = String(rawError instanceof Error ? rawError.message : rawError)
        .replace(/[\r\n\t]+/g, ' ')
        .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
        .replace(/((?:https?|socks5h?|socks4a?):\/\/)([^/\s"'<>]+)@/gi, '$1[REDACTED]@')
        .replace(/(?:\/Users\/|\/home\/|\/root\/|\/opt\/|\/var\/|\/tmp\/|\/private\/)[A-Za-z0-9._/+~-]+/g, '[path]')
        .replace(/[A-Za-z]:\\[^\s"'<>]+/g, '[path]')
        .trim();
    return text ? text.slice(0, 240) : null;
}

export function hashPromoPassword(password) {
    const valid = assertValidPromoPassword(password);
    const salt = crypto.randomBytes(16);
    const derived = crypto.scryptSync(valid, salt, SCRYPT_KEYLEN, {
        N: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P
    });
    return `scrypt$${salt.toString('hex')}$${derived.toString('hex')}`;
}

export function verifyPromoPassword(password, storedHash) {
    if (typeof password !== 'string' || !password || typeof storedHash !== 'string') {
        return false;
    }
    const parts = storedHash.split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') {
        return false;
    }
    const saltHex = parts[1];
    const hashHex = parts[2];
    if (!/^[0-9a-f]{32}$/i.test(saltHex) || !/^[0-9a-f]{128}$/i.test(hashHex)) {
        return false;
    }
    try {
        const salt = Buffer.from(saltHex, 'hex');
        const expected = Buffer.from(hashHex, 'hex');
        const actual = crypto.scryptSync(password, salt, expected.length, {
            N: SCRYPT_N,
            r: SCRYPT_R,
            p: SCRYPT_P
        });
        if (actual.length !== expected.length) return false;
        return crypto.timingSafeEqual(actual, expected);
    } catch {
        return false;
    }
}

function escapeSqlLikeLiteral(raw) {
    return String(raw || '').replace(/([%_\\])/g, '\\$1');
}

function clampPagination(limit, offset) {
    const parsedLimit = Number.parseInt(String(limit ?? DEFAULT_LIST_LIMIT), 10);
    const parsedOffset = Number.parseInt(String(offset ?? 0), 10);
    return {
        limit: Number.isFinite(parsedLimit) && parsedLimit > 0 ? Math.min(parsedLimit, MAX_LIST_LIMIT) : DEFAULT_LIST_LIMIT,
        offset: Number.isFinite(parsedOffset) && parsedOffset >= 0 ? parsedOffset : 0
    };
}

function formatOperatorRow(row) {
    if (!row) return null;
    return {
        id: row.id,
        username: row.username,
        displayName: row.display_name,
        tenantId: row.tenant_id,
        status: row.status,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        lastLoginAt: row.last_login_at || null
    };
}

function formatSubmissionRow(row) {
    if (!row) return null;
    return {
        id: row.id,
        operatorId: row.operator_id,
        operatorUsername: row.operator_username,
        tenantId: row.tenant_id,
        productId: row.product_id,
        email: row.email,
        acctId: row.acct_id,
        environmentSubjectId: row.environment_subject_id,
        sessionId: row.session_id || null,
        platformType: row.platform_type || 'google',
        note: row.note || '',
        vaultSyncStatus: row.vault_sync_status,
        vaultAccountId: row.vault_account_id || null,
        vaultDeviceId: row.vault_device_id || null,
        vaultBundleSynced: Boolean(row.vault_bundle_synced),
        vaultSyncError: row.vault_sync_error || null,
        createdAt: row.created_at,
        updatedAt: row.updated_at
    };
}

function chmodIfExists(filePath, mode) {
    if (!filePath || filePath === ':memory:') return;
    try {
        if (fs.existsSync(filePath)) {
            fs.chmodSync(filePath, mode);
        }
    } catch {
        // best-effort on filesystems without POSIX mode support
    }
}

export function createPromoPortalStore({
    dataDir = null,
    dbPath = null,
    sessionTtlMs = DEFAULT_SESSION_TTL_MS,
    rateLimitWindowMs = LOGIN_RATE_WINDOW_MS,
    rateLimitMaxFailures = LOGIN_RATE_MAX_FAILURES,
    bootstrapOperatorsJson = process.env.PROMO_OPERATORS_JSON,
    nowImpl = () => Date.now()
} = {}) {
    let resolvedDbPath = ':memory:';
    if (typeof dbPath === 'string' && dbPath.trim()) {
        resolvedDbPath = dbPath.trim() === ':memory:' ? ':memory:' : path.resolve(dbPath.trim());
    } else if (typeof dataDir === 'string' && dataDir.trim()) {
        const dir = path.resolve(dataDir.trim());
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        chmodIfExists(dir, 0o700);
        resolvedDbPath = path.join(dir, 'promo-portal.sqlite');
    }

    if (resolvedDbPath !== ':memory:') {
        const parentDir = path.dirname(resolvedDbPath);
        fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
        chmodIfExists(parentDir, 0o700);
    }

    const db = new DatabaseSync(resolvedDbPath);
    let closed = false;

    if (resolvedDbPath !== ':memory:') {
        db.exec('PRAGMA journal_mode = WAL;');
        db.exec('PRAGMA busy_timeout = 5000;');
    }
    db.exec('PRAGMA foreign_keys = ON;');

    db.exec(`
        CREATE TABLE IF NOT EXISTS promo_operators (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            tenant_id TEXT NOT NULL DEFAULT 'promo',
            password_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_login_at TEXT
        );

        CREATE TABLE IF NOT EXISTS promo_web_sessions (
            token_hash TEXT PRIMARY KEY,
            operator_id TEXT NOT NULL,
            ip TEXT NOT NULL DEFAULT '',
            ua_hash TEXT NOT NULL DEFAULT '',
            created_at_ms INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (operator_id) REFERENCES promo_operators(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS promo_web_sessions_operator_idx
            ON promo_web_sessions (operator_id, revoked, expires_at_ms);

        CREATE TABLE IF NOT EXISTS promo_submissions (
            id TEXT PRIMARY KEY,
            operator_id TEXT NOT NULL,
            operator_username TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            product_id TEXT NOT NULL DEFAULT 'promo-cloud',
            email TEXT NOT NULL,
            acct_id TEXT NOT NULL,
            environment_subject_id TEXT NOT NULL,
            session_id TEXT,
            platform_type TEXT NOT NULL DEFAULT 'google',
            note TEXT NOT NULL DEFAULT '',
            vault_sync_status TEXT NOT NULL DEFAULT 'pending',
            vault_account_id TEXT,
            vault_device_id TEXT,
            vault_bundle_synced INTEGER NOT NULL DEFAULT 0,
            vault_sync_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS promo_submissions_operator_idx
            ON promo_submissions (operator_id, created_at DESC);

        CREATE INDEX IF NOT EXISTS promo_submissions_env_idx
            ON promo_submissions (tenant_id, environment_subject_id, created_at DESC);
    `);

    if (resolvedDbPath !== ':memory:') {
        chmodIfExists(resolvedDbPath, 0o600);
        chmodIfExists(`${resolvedDbPath}-wal`, 0o600);
        chmodIfExists(`${resolvedDbPath}-shm`, 0o600);
    }

    const effectiveSessionTtlMs = Math.max(60_000, Number(sessionTtlMs) || DEFAULT_SESSION_TTL_MS);
    const effectiveRateWindowMs = Math.max(1000, Number(rateLimitWindowMs) || LOGIN_RATE_WINDOW_MS);
    const effectiveMaxFailures = Math.max(1, Number(rateLimitMaxFailures) || LOGIN_RATE_MAX_FAILURES);

    // In-memory sliding-window login failure tracker keyed by IP and username
    const ipFailures = new Map();
    const userFailures = new Map();

    function pruneWindow(bucketMap, key, nowMs) {
        const list = bucketMap.get(key);
        if (!list || list.length === 0) return [];
        const cutoff = nowMs - effectiveRateWindowMs;
        const fresh = list.filter((ts) => ts > cutoff);
        if (fresh.length === 0) {
            bucketMap.delete(key);
        } else if (fresh.length !== list.length) {
            bucketMap.set(key, fresh);
        }
        return fresh;
    }

    function trimRateMapIfOversized(bucketMap, nowMs) {
        if (bucketMap.size <= 1024) return;
        const cutoff = nowMs - effectiveRateWindowMs;
        for (const [k, list] of bucketMap.entries()) {
            const fresh = list.filter((ts) => ts > cutoff);
            if (fresh.length === 0) bucketMap.delete(k);
            else bucketMap.set(k, fresh);
        }
    }

    function checkLoginRateLimit(ipKey, userKey, nowMs) {
        const ipList = ipKey ? pruneWindow(ipFailures, ipKey, nowMs) : [];
        const userList = userKey ? pruneWindow(userFailures, userKey, nowMs) : [];
        if (ipList.length >= effectiveMaxFailures || userList.length >= effectiveMaxFailures) {
            const oldestRelevant = Math.min(
                ipList.length >= effectiveMaxFailures ? ipList[0] : Infinity,
                userList.length >= effectiveMaxFailures ? userList[0] : Infinity
            );
            const retryAfterSec = Number.isFinite(oldestRelevant)
                ? Math.max(1, Math.ceil((oldestRelevant + effectiveRateWindowMs - nowMs) / 1000))
                : Math.ceil(effectiveRateWindowMs / 1000);
            throw makeStoreError(
                '登录失败次数过多，请稍后再试',
                429,
                'too_many_login_attempts',
                { retryAfterSec }
            );
        }
    }

    function recordLoginFailure(ipKey, userKey, nowMs) {
        if (ipKey) {
            const list = pruneWindow(ipFailures, ipKey, nowMs);
            list.push(nowMs);
            ipFailures.set(ipKey, list);
            trimRateMapIfOversized(ipFailures, nowMs);
        }
        if (userKey) {
            const list = pruneWindow(userFailures, userKey, nowMs);
            list.push(nowMs);
            userFailures.set(userKey, list);
            trimRateMapIfOversized(userFailures, nowMs);
        }
    }

    function clearLoginFailures(userKey) {
        if (userKey) userFailures.delete(userKey);
    }

    function createOperator({
        username,
        password,
        passwordHash = null,
        displayName = '',
        tenantId = DEFAULT_PROMO_TENANT_ID,
        status = 'active'
    } = {}) {
        const cleanUsername = assertValidPromoUsername(username);
        const cleanTenantId = assertValidPromoTenantId(tenantId, DEFAULT_PROMO_TENANT_ID);
        const cleanStatus = String(status || 'active').trim().toLowerCase();
        if (!ALLOWED_OPERATOR_STATUSES.has(cleanStatus)) {
            throw makeStoreError('status 仅支持 active 或 disabled', 400, 'invalid_operator_status');
        }
        const cleanDisplayName = String(displayName || '').replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 80) || cleanUsername;
        const storedHash = (typeof passwordHash === 'string' && /^scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}$/i.test(passwordHash.trim()))
            ? passwordHash.trim()
            : hashPromoPassword(password);

        const existing = db.prepare('SELECT id FROM promo_operators WHERE username = ?').get(cleanUsername);
        if (existing) {
            throw makeStoreError(`地推员账号 ${cleanUsername} 已存在`, 409, 'operator_exists');
        }

        const id = `op_${crypto.randomBytes(10).toString('hex')}`;
        const nowIso = new Date(nowImpl()).toISOString();
        db.prepare(`
            INSERT INTO promo_operators (
                id, username, display_name, tenant_id, password_hash, status, created_at, updated_at, last_login_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
        `).run(id, cleanUsername, cleanDisplayName, cleanTenantId, storedHash, cleanStatus, nowIso, nowIso);

        return formatOperatorRow(db.prepare('SELECT * FROM promo_operators WHERE id = ?').get(id));
    }

    function getOperatorById(id) {
        const cleanId = String(id || '').trim();
        if (!cleanId) return null;
        return formatOperatorRow(db.prepare('SELECT * FROM promo_operators WHERE id = ?').get(cleanId));
    }

    function getOperatorByUsername(username) {
        const clean = String(username || '').trim().toLowerCase();
        if (!clean) return null;
        return formatOperatorRow(db.prepare('SELECT * FROM promo_operators WHERE username = ?').get(clean));
    }

    function updateOperator(id, { displayName, password, tenantId, status } = {}) {
        const cleanId = String(id || '').trim();
        if (!cleanId) return null;
        const existing = db.prepare('SELECT * FROM promo_operators WHERE id = ?').get(cleanId);
        if (!existing) return null;

        let nextDisplayName = existing.display_name;
        if (displayName !== undefined && displayName !== null) {
            const trimmed = String(displayName).replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 80);
            if (trimmed) nextDisplayName = trimmed;
        }

        let nextTenantId = existing.tenant_id;
        if (tenantId !== undefined && tenantId !== null && String(tenantId).trim() !== '') {
            nextTenantId = assertValidPromoTenantId(tenantId, existing.tenant_id);
        }

        let nextStatus = existing.status;
        if (status !== undefined && status !== null && String(status).trim() !== '') {
            const cleanStatus = String(status).trim().toLowerCase();
            if (!ALLOWED_OPERATOR_STATUSES.has(cleanStatus)) {
                throw makeStoreError('status 仅支持 active 或 disabled', 400, 'invalid_operator_status');
            }
            nextStatus = cleanStatus;
        }

        let nextPasswordHash = existing.password_hash;
        let shouldRevokeSessions = nextStatus === 'disabled' || nextTenantId !== existing.tenant_id;
        if (password !== undefined && password !== null && String(password) !== '') {
            nextPasswordHash = hashPromoPassword(password);
            shouldRevokeSessions = true;
        }

        const nowIso = new Date(nowImpl()).toISOString();
        db.prepare(`
            UPDATE promo_operators
            SET display_name = ?, tenant_id = ?, password_hash = ?, status = ?, updated_at = ?
            WHERE id = ?
        `).run(nextDisplayName, nextTenantId, nextPasswordHash, nextStatus, nowIso, cleanId);

        if (shouldRevokeSessions) {
            db.prepare('UPDATE promo_web_sessions SET revoked = 1 WHERE operator_id = ?').run(cleanId);
        }

        return formatOperatorRow(db.prepare('SELECT * FROM promo_operators WHERE id = ?').get(cleanId));
    }

    function listOperators({ status = null, tenantId = null, search = null, limit = DEFAULT_LIST_LIMIT, offset = 0 } = {}) {
        const where = [];
        const params = [];
        if (status && String(status).trim() && String(status).trim().toLowerCase() !== 'all') {
            where.push('status = ?');
            params.push(String(status).trim().toLowerCase());
        }
        if (tenantId && String(tenantId).trim() && String(tenantId).trim() !== '*') {
            where.push('tenant_id = ?');
            params.push(String(tenantId).trim());
        }
        if (search && String(search).trim()) {
            const pat = `%${escapeSqlLikeLiteral(String(search).trim())}%`;
            where.push("(username LIKE ? ESCAPE '\\' OR display_name LIKE ? ESCAPE '\\')");
            params.push(pat, pat);
        }

        const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
        const totalRow = db.prepare(`SELECT COUNT(*) AS cnt FROM promo_operators ${whereSql}`).get(...params);
        const page = clampPagination(limit, offset);
        const rows = db.prepare(`
            SELECT * FROM promo_operators
            ${whereSql}
            ORDER BY created_at DESC, username ASC
            LIMIT ? OFFSET ?
        `).all(...params, page.limit, page.offset);

        return {
            items: rows.map(formatOperatorRow),
            total: Number(totalRow?.cnt || 0),
            limit: page.limit,
            offset: page.offset
        };
    }

    function login({ username, password, ip = '', userAgent = '' } = {}) {
        const nowMs = nowImpl();
        const ipKey = String(ip || '').trim() || 'unknown';
        const rawUser = String(username ?? '').trim().toLowerCase();
        const userKey = rawUser || '__empty__';

        checkLoginRateLimit(ipKey, userKey, nowMs);

        if (!rawUser || typeof password !== 'string' || !password) {
            recordLoginFailure(ipKey, userKey, nowMs);
            throw makeStoreError('用户名或密码错误', 401, 'invalid_credentials');
        }

        const row = db.prepare('SELECT * FROM promo_operators WHERE username = ?').get(rawUser);
        if (!row) {
            // Timing equalization against username enumeration
            try {
                const probe = crypto.scryptSync(password, Buffer.from(DUMMY_SALT_HEX, 'hex'), SCRYPT_KEYLEN, {
                    N: SCRYPT_N,
                    r: SCRYPT_R,
                    p: SCRYPT_P
                });
                crypto.timingSafeEqual(probe, DUMMY_HASH_BUF);
            } catch {
                // ignore
            }
            recordLoginFailure(ipKey, userKey, nowMs);
            throw makeStoreError('用户名或密码错误', 401, 'invalid_credentials');
        }

        const ok = verifyPromoPassword(password, row.password_hash);
        if (!ok) {
            recordLoginFailure(ipKey, userKey, nowMs);
            throw makeStoreError('用户名或密码错误', 401, 'invalid_credentials');
        }

        if (row.status !== 'active') {
            recordLoginFailure(ipKey, userKey, nowMs);
            throw makeStoreError('该地推员账号已被停用，请联系管理员', 403, 'operator_disabled');
        }

        clearLoginFailures(userKey);

        const rawToken = `${PROMO_TOKEN_PREFIX}${crypto.randomBytes(32).toString('base64url')}`;
        const tokenHash = sha256Hex(rawToken);
        const uaHash = sha256Hex(String(userAgent || '').trim());
        const expiresAtMs = nowMs + effectiveSessionTtlMs;
        const nowIso = new Date(nowMs).toISOString();

        db.prepare(`
            INSERT INTO promo_web_sessions (
                token_hash, operator_id, ip, ua_hash, created_at_ms, expires_at_ms, revoked
            ) VALUES (?, ?, ?, ?, ?, ?, 0)
        `).run(tokenHash, row.id, ipKey.slice(0, 128), uaHash, nowMs, expiresAtMs);

        db.prepare('UPDATE promo_operators SET last_login_at = ?, updated_at = ? WHERE id = ?')
            .run(nowIso, nowIso, row.id);

        // Opportunistic prune of expired sessions
        db.prepare('DELETE FROM promo_web_sessions WHERE expires_at_ms <= ? OR revoked = 1').run(nowMs - 86_400_000);

        const freshOperator = formatOperatorRow(db.prepare('SELECT * FROM promo_operators WHERE id = ?').get(row.id));
        return {
            token: rawToken,
            expiresAt: new Date(expiresAtMs).toISOString(),
            operator: freshOperator
        };
    }

    function verifyWebSession(rawToken) {
        const clean = String(rawToken || '').trim();
        if (!clean || !clean.startsWith(PROMO_TOKEN_PREFIX) || clean.length < PROMO_TOKEN_PREFIX.length + 16) {
            return null;
        }
        const nowMs = nowImpl();
        const tokenHash = sha256Hex(clean);
        const row = db.prepare(`
            SELECT
                s.token_hash, s.operator_id, s.expires_at_ms, s.revoked,
                o.id, o.username, o.display_name, o.tenant_id, o.status,
                o.created_at, o.updated_at, o.last_login_at
            FROM promo_web_sessions s
            JOIN promo_operators o ON o.id = s.operator_id
            WHERE s.token_hash = ?
        `).get(tokenHash);
        if (!row) return null;
        if (Number(row.revoked) !== 0) return null;
        if (nowMs >= Number(row.expires_at_ms)) return null;
        if (row.status !== 'active') return null;

        return {
            tokenHash: row.token_hash,
            expiresAt: new Date(Number(row.expires_at_ms)).toISOString(),
            operator: formatOperatorRow(row)
        };
    }

    function revokeWebSession(rawToken) {
        const clean = String(rawToken || '').trim();
        if (!clean || !clean.startsWith(PROMO_TOKEN_PREFIX)) {
            return { revoked: false };
        }
        const tokenHash = sha256Hex(clean);
        const info = db.prepare('UPDATE promo_web_sessions SET revoked = 1 WHERE token_hash = ?').run(tokenHash);
        return { revoked: Number(info?.changes || 0) > 0 };
    }

    function revokeOperatorSessions(operatorId) {
        const cleanId = String(operatorId || '').trim();
        if (!cleanId) return { revokedCount: 0 };
        const info = db.prepare('UPDATE promo_web_sessions SET revoked = 1 WHERE operator_id = ? AND revoked = 0').run(cleanId);
        return { revokedCount: Number(info?.changes || 0) };
    }

    function createSubmission({
        operatorId,
        operatorUsername,
        tenantId,
        productId = DEFAULT_PROMO_PRODUCT_ID,
        email,
        acctId = null,
        environmentSubjectId,
        sessionId = null,
        platformType = 'google',
        note = '',
        vaultSyncStatus = 'pending',
        vaultAccountId = null,
        vaultDeviceId = null,
        vaultBundleSynced = false,
        vaultSyncError = null
    } = {}) {
        const cleanEmail = assertValidPromoEmail(email);
        const cleanAcctId = String(acctId || '').trim() || computeDeterministicAcctId(cleanEmail);
        const cleanEnvSubjectId = assertValidPromoSubjectId(environmentSubjectId, 'environmentSubjectId');
        const cleanTenantId = assertValidPromoTenantId(tenantId, DEFAULT_PROMO_TENANT_ID);
        const cleanStatus = ALLOWED_SYNC_STATUSES.has(String(vaultSyncStatus || '').trim().toLowerCase())
            ? String(vaultSyncStatus).trim().toLowerCase()
            : 'pending';
        const cleanPlatform = String(platformType || 'google').replace(/[^A-Za-z0-9._-]/g, '').slice(0, 40) || 'google';
        const cleanNote = sanitizePromoNote(note);
        const cleanError = sanitizeVaultSyncError(vaultSyncError);

        const id = `sub_${crypto.randomBytes(10).toString('hex')}`;
        const nowIso = new Date(nowImpl()).toISOString();

        db.prepare(`
            INSERT INTO promo_submissions (
                id, operator_id, operator_username, tenant_id, product_id,
                email, acct_id, environment_subject_id, session_id, platform_type, note,
                vault_sync_status, vault_account_id, vault_device_id, vault_bundle_synced, vault_sync_error,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
            id,
            String(operatorId || '').trim(),
            String(operatorUsername || '').trim().toLowerCase(),
            cleanTenantId,
            String(productId || DEFAULT_PROMO_PRODUCT_ID).trim() || DEFAULT_PROMO_PRODUCT_ID,
            cleanEmail,
            cleanAcctId,
            cleanEnvSubjectId,
            sessionId ? String(sessionId).trim() : null,
            cleanPlatform,
            cleanNote,
            cleanStatus,
            vaultAccountId ? String(vaultAccountId).trim() : null,
            vaultDeviceId ? String(vaultDeviceId).trim() : null,
            vaultBundleSynced ? 1 : 0,
            cleanError,
            nowIso,
            nowIso
        );

        return formatSubmissionRow(db.prepare('SELECT * FROM promo_submissions WHERE id = ?').get(id));
    }

    function updateSubmissionSync(id, {
        vaultSyncStatus,
        vaultAccountId = undefined,
        vaultDeviceId = undefined,
        vaultBundleSynced = undefined,
        vaultSyncError = undefined
    } = {}) {
        const cleanId = String(id || '').trim();
        if (!cleanId) return null;
        const existing = db.prepare('SELECT * FROM promo_submissions WHERE id = ?').get(cleanId);
        if (!existing) return null;

        const nextStatus = vaultSyncStatus && ALLOWED_SYNC_STATUSES.has(String(vaultSyncStatus).trim().toLowerCase())
            ? String(vaultSyncStatus).trim().toLowerCase()
            : existing.vault_sync_status;
        const nextAccountId = vaultAccountId !== undefined
            ? (vaultAccountId ? String(vaultAccountId).trim() : null)
            : existing.vault_account_id;
        const nextDeviceId = vaultDeviceId !== undefined
            ? (vaultDeviceId ? String(vaultDeviceId).trim() : null)
            : existing.vault_device_id;
        const nextBundleSynced = vaultBundleSynced !== undefined
            ? (vaultBundleSynced ? 1 : 0)
            : existing.vault_bundle_synced;
        const nextError = vaultSyncError !== undefined
            ? sanitizeVaultSyncError(vaultSyncError)
            : existing.vault_sync_error;
        const nowIso = new Date(nowImpl()).toISOString();

        db.prepare(`
            UPDATE promo_submissions
            SET vault_sync_status = ?,
                vault_account_id = ?,
                vault_device_id = ?,
                vault_bundle_synced = ?,
                vault_sync_error = ?,
                updated_at = ?
            WHERE id = ?
        `).run(nextStatus, nextAccountId, nextDeviceId, nextBundleSynced, nextError, nowIso, cleanId);

        return formatSubmissionRow(db.prepare('SELECT * FROM promo_submissions WHERE id = ?').get(cleanId));
    }

    function getSubmissionById(id) {
        const cleanId = String(id || '').trim();
        if (!cleanId) return null;
        return formatSubmissionRow(db.prepare('SELECT * FROM promo_submissions WHERE id = ?').get(cleanId));
    }

    function listSubmissions({
        operatorId = null,
        operatorUsername = null,
        tenantId = null,
        email = null,
        environmentSubjectId = null,
        vaultSyncStatus = null,
        limit = DEFAULT_LIST_LIMIT,
        offset = 0
    } = {}) {
        const where = [];
        const params = [];
        if (operatorId && String(operatorId).trim()) {
            where.push('operator_id = ?');
            params.push(String(operatorId).trim());
        }
        if (operatorUsername && String(operatorUsername).trim()) {
            where.push('operator_username = ?');
            params.push(String(operatorUsername).trim().toLowerCase());
        }
        if (tenantId && String(tenantId).trim() && String(tenantId).trim() !== '*') {
            where.push('tenant_id = ?');
            params.push(String(tenantId).trim());
        }
        if (email && String(email).trim()) {
            where.push('email = ?');
            params.push(String(email).trim().toLowerCase());
        }
        if (environmentSubjectId && String(environmentSubjectId).trim()) {
            where.push('environment_subject_id = ?');
            params.push(String(environmentSubjectId).trim());
        }
        if (vaultSyncStatus && String(vaultSyncStatus).trim() && String(vaultSyncStatus).trim().toLowerCase() !== 'all') {
            where.push('vault_sync_status = ?');
            params.push(String(vaultSyncStatus).trim().toLowerCase());
        }

        const whereSql = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
        const totalRow = db.prepare(`SELECT COUNT(*) AS cnt FROM promo_submissions ${whereSql}`).get(...params);
        const page = clampPagination(limit, offset);
        const rows = db.prepare(`
            SELECT * FROM promo_submissions
            ${whereSql}
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
        `).all(...params, page.limit, page.offset);

        return {
            items: rows.map(formatSubmissionRow),
            total: Number(totalRow?.cnt || 0),
            limit: page.limit,
            offset: page.offset
        };
    }

    function getOperatorSubmissionStats(operatorId) {
        const cleanId = String(operatorId || '').trim();
        if (!cleanId) {
            return {
                submissionsTotal: 0,
                submissionsSynced: 0,
                submissionsFailed: 0,
                submissionsPending: 0,
                submissionsUnconfigured: 0
            };
        }
        const rows = db.prepare(`
            SELECT vault_sync_status, COUNT(*) AS cnt
            FROM promo_submissions
            WHERE operator_id = ?
            GROUP BY vault_sync_status
        `).all(cleanId);
        const out = {
            submissionsTotal: 0,
            submissionsSynced: 0,
            submissionsFailed: 0,
            submissionsPending: 0,
            submissionsUnconfigured: 0
        };
        for (const r of rows) {
            const cnt = Number(r.cnt || 0);
            out.submissionsTotal += cnt;
            if (r.vault_sync_status === 'synced') out.submissionsSynced += cnt;
            else if (r.vault_sync_status === 'failed') out.submissionsFailed += cnt;
            else if (r.vault_sync_status === 'pending') out.submissionsPending += cnt;
            else if (r.vault_sync_status === 'unconfigured') out.submissionsUnconfigured += cnt;
        }
        return out;
    }

    function getLatestSubmissionsByEnvironment(operatorId, tenantId = null) {
        const cleanOpId = String(operatorId || '').trim();
        const result = new Map();
        if (!cleanOpId) return result;
        const rows = tenantId
            ? db.prepare(`
                SELECT * FROM promo_submissions
                WHERE operator_id = ? AND tenant_id = ?
                ORDER BY created_at DESC, id DESC
            `).all(cleanOpId, String(tenantId).trim())
            : db.prepare(`
                SELECT * FROM promo_submissions
                WHERE operator_id = ?
                ORDER BY created_at DESC, id DESC
            `).all(cleanOpId);
        for (const row of rows) {
            if (!result.has(row.environment_subject_id)) {
                result.set(row.environment_subject_id, formatSubmissionRow(row));
            }
        }
        return result;
    }

    function bootstrapOperators(rawSpec) {
        if (!rawSpec) return 0;
        let parsed = rawSpec;
        if (typeof rawSpec === 'string') {
            const trimmed = rawSpec.trim();
            if (!trimmed) return 0;
            try {
                parsed = JSON.parse(trimmed);
            } catch {
                return 0;
            }
        }
        const entries = [];
        if (Array.isArray(parsed)) {
            for (const item of parsed) {
                if (item && typeof item === 'object') entries.push(item);
            }
        } else if (parsed && typeof parsed === 'object') {
            for (const [uname, cfg] of Object.entries(parsed)) {
                if (typeof cfg === 'string') {
                    entries.push({ username: uname, password: cfg });
                } else if (cfg && typeof cfg === 'object') {
                    entries.push({ username: uname, ...cfg });
                }
            }
        }
        let created = 0;
        for (const item of entries) {
            try {
                const cleanUsername = assertValidPromoUsername(item.username);
                const exists = db.prepare('SELECT id FROM promo_operators WHERE username = ?').get(cleanUsername);
                if (exists) continue;
                createOperator({
                    username: cleanUsername,
                    password: item.password,
                    passwordHash: item.passwordHash,
                    displayName: item.displayName || item.name || cleanUsername,
                    tenantId: item.tenantId || DEFAULT_PROMO_TENANT_ID,
                    status: item.status || 'active'
                });
                created += 1;
            } catch {
                // Skip invalid bootstrap item without breaking startup
            }
        }
        return created;
    }

    bootstrapOperators(bootstrapOperatorsJson);

    function close() {
        if (closed) return;
        closed = true;
        try {
            db.close();
        } catch {
            // ignore double close
        }
    }

    return {
        isInMemory: resolvedDbPath === ':memory:',
        createOperator,
        getOperatorById,
        getOperatorByUsername,
        updateOperator,
        listOperators,
        login,
        verifyWebSession,
        revokeWebSession,
        revokeOperatorSessions,
        createSubmission,
        updateSubmissionSync,
        getSubmissionById,
        listSubmissions,
        getOperatorSubmissionStats,
        getLatestSubmissionsByEnvironment,
        bootstrapOperators,
        close
    };
}
