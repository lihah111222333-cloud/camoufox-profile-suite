import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export const ALL_PERMS = Object.freeze([
    'view',
    'launch',
    'edit_profile',
    'edit_fingerprint',
    'edit_proxy',
    'reveal_secrets',
    'export_cookies',
    'create_profile',
    'delete_profile',
    'manage_access'
]);

export const ROLE_TEMPLATES = Object.freeze({
    operator: {
        name: '运营员（仅查看/打开）',
        perms: ['view', 'launch']
    },
    editor: {
        name: '操作员（查看/打开/编辑资料）',
        perms: ['view', 'launch', 'edit_profile', 'create_profile']
    },
    manager: {
        name: '组长（不含账密/导出）',
        perms: ['view', 'launch', 'edit_profile', 'edit_fingerprint', 'edit_proxy', 'create_profile', 'delete_profile']
    },
    full: {
        name: '完整项目权限',
        perms: [...ALL_PERMS]
    }
});

export const VALID_ROLES = Object.freeze(['owner', 'admin', 'manager', 'member']);

// Unambiguous alphanumeric charset (excludes 0/O/I/l/1)
const USERNAME_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
const PASSWORD_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_+=';

export function generateRandomString(length, alphabet) {
    const out = [];
    const maxUnbiased = Math.floor(256 / alphabet.length) * alphabet.length;
    while (out.length < length) {
        const buf = crypto.randomBytes(length * 2);
        for (let i = 0; i < buf.length && out.length < length; i++) {
            const b = buf[i];
            if (b < maxUnbiased) {
                out.push(alphabet[b % alphabet.length]);
            }
        }
    }
    return out.join('');
}

export function generateAdminUsername(length = 12) {
    return generateRandomString(length, USERNAME_ALPHABET);
}

export function generateStrongPassword(length = 16) {
    // Guarantee at least 1 uppercase, 1 lowercase, 1 digit, 1 symbol
    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const lower = 'abcdefghijkmnopqrstuvwxyz';
    const digits = '23456789';
    const symbols = '!@#$%^&*-_+=';
    const required = [
        generateRandomString(1, upper),
        generateRandomString(1, lower),
        generateRandomString(1, digits),
        generateRandomString(1, symbols)
    ];
    const rest = generateRandomString(Math.max(0, length - required.length), PASSWORD_ALPHABET).split('');
    const combined = [...required, ...rest];
    // Fisher-Yates shuffle with CSPRNG
    for (let i = combined.length - 1; i > 0; i--) {
        const j = crypto.randomInt(0, i + 1);
        [combined[i], combined[j]] = [combined[j], combined[i]];
    }
    return combined.join('');
}

export function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 });
    return `scrypt$16384$8$1$${salt}$${derived.toString('hex')}`;
}

export function hashPasswordAsync(password) {
    return new Promise((resolve, reject) => {
        const salt = crypto.randomBytes(16).toString('hex');
        crypto.scrypt(String(password), salt, 64, { N: 16384, r: 8, p: 1 }, (err, derived) => {
            if (err) {
                reject(err);
                return;
            }
            resolve(`scrypt$16384$8$1$${salt}$${derived.toString('hex')}`);
        });
    });
}

export function verifyPassword(password, storedHash) {
    if (!storedHash || typeof storedHash !== 'string') return false;
    const parts = storedHash.split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const N = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    const salt = parts[4];
    const expectedHex = parts[5];
    if (!salt || !expectedHex || !Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p)) return false;
    try {
        const actual = crypto.scryptSync(String(password), salt, expectedHex.length / 2, { N, r, p });
        const expected = Buffer.from(expectedHex, 'hex');
        if (actual.length !== expected.length) return false;
        return crypto.timingSafeEqual(actual, expected);
    } catch {
        return false;
    }
}

export function verifyPasswordAsync(password, storedHash) {
    if (!storedHash || typeof storedHash !== 'string') return Promise.resolve(false);
    const parts = storedHash.split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return Promise.resolve(false);
    const N = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    const salt = parts[4];
    const expectedHex = parts[5];
    if (!salt || !expectedHex || !Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p)) {
        return Promise.resolve(false);
    }
    let expected;
    try {
        expected = Buffer.from(expectedHex, 'hex');
    } catch {
        return Promise.resolve(false);
    }
    if (expected.length === 0 || expected.length * 2 !== expectedHex.length) {
        return Promise.resolve(false);
    }
    return new Promise((resolve) => {
        crypto.scrypt(String(password), salt, expected.length, { N, r, p }, (err, actual) => {
            if (err || !actual || actual.length !== expected.length) {
                resolve(false);
                return;
            }
            try {
                resolve(crypto.timingSafeEqual(actual, expected));
            } catch {
                resolve(false);
            }
        });
    });
}

export function sha256Hex(value) {
    return crypto.createHash('sha256').update(String(value)).digest('hex');
}

export function normalizePerms(rawPerms) {
    const list = Array.isArray(rawPerms) ? rawPerms : [];
    const allowed = new Set(ALL_PERMS);
    const out = new Set(['view']);
    for (const p of list) {
        const key = String(p || '').trim();
        if (allowed.has(key)) out.add(key);
    }
    return ALL_PERMS.filter((p) => out.has(p));
}

export function normalizeUsername(raw) {
    const u = String(raw || '').trim();
    if (!/^[A-Za-z0-9._@-]{3,64}$/.test(u)) {
        return null;
    }
    return u;
}

export function createCloudDb(dbPath, { sessionTtlMs = 24 * 60 * 60 * 1000 } = {}) {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
    const db = new DatabaseSync(dbPath);
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA foreign_keys = ON;');
    db.exec('PRAGMA busy_timeout = 5000;');

    db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            display_name TEXT NOT NULL DEFAULT '',
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'member',
            disabled INTEGER NOT NULL DEFAULT 0,
            token_version INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_login_at TEXT,
            last_login_ip TEXT
        );

        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            token_version INTEGER NOT NULL,
            ip TEXT,
            user_agent TEXT,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
        CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

        CREATE TABLE IF NOT EXISTS project_grants (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            project_id TEXT NOT NULL,
            perms_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(user_id, project_id)
        );
        CREATE INDEX IF NOT EXISTS idx_grants_user ON project_grants(user_id);
        CREATE INDEX IF NOT EXISTS idx_grants_project ON project_grants(project_id);

        CREATE TABLE IF NOT EXISTS profile_grants (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            profile_id TEXT NOT NULL,
            perms_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(user_id, profile_id)
        );
        CREATE INDEX IF NOT EXISTS idx_profile_grants_user ON profile_grants(user_id);
        CREATE INDEX IF NOT EXISTS idx_profile_grants_profile ON profile_grants(profile_id);

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            user_id TEXT,
            username TEXT,
            ip TEXT,
            action TEXT NOT NULL,
            target TEXT,
            detail_json TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts DESC);
    `);

    const nowIso = () => new Date().toISOString();

    function bootstrapAdmin({ credentialsFile = null, username = null, password = null } = {}) {
        const existing = db.prepare("SELECT id, username, role FROM users WHERE role = 'owner' LIMIT 1").get();
        if (existing) {
            return { created: false, user: existing };
        }
        const adminUsername = username || generateAdminUsername(12);
        const adminPassword = password || generateStrongPassword(16);
        const id = crypto.randomUUID();
        const ts = nowIso();
        db.prepare(`
            INSERT INTO users (id, username, display_name, password_hash, role, disabled, token_version, created_at, updated_at)
            VALUES (?, ?, ?, ?, 'owner', 0, 1, ?, ?)
        `).run(id, adminUsername, '主管理员', hashPassword(adminPassword), ts, ts);

        if (credentialsFile) {
            fs.mkdirSync(path.dirname(credentialsFile), { recursive: true, mode: 0o700 });
            const payload = {
                created_at: ts,
                role: 'owner',
                username: adminUsername,
                password: adminPassword,
                note: 'Initial Camoufox Cloud Gateway owner credentials (12-char username, 16-char password).'
            };
            fs.writeFileSync(credentialsFile, JSON.stringify(payload, null, 2) + '\n', { mode: 0o600 });
            try { fs.chmodSync(credentialsFile, 0o600); } catch {}
        }

        appendAudit({
            userId: id,
            username: adminUsername,
            ip: '127.0.0.1',
            action: 'system.bootstrap_owner',
            target: id,
            detail: { usernameLength: adminUsername.length }
        });

        return {
            created: true,
            user: { id, username: adminUsername, role: 'owner' },
            credentials: { username: adminUsername, password: adminPassword }
        };
    }

    function appendAudit({ userId = null, username = null, ip = null, action, target = null, detail = null }) {
        try {
            db.prepare(`
                INSERT INTO audit_logs (ts, user_id, username, ip, action, target, detail_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            `).run(
                nowIso(),
                userId || null,
                username || null,
                ip || null,
                String(action || 'unknown'),
                target ? String(target) : null,
                detail ? JSON.stringify(detail) : null
            );
        } catch {
            // Do not crash caller on audit failure
        }
    }

    function listAudit({ limit = 200 } = {}) {
        const safeLimit = Math.max(1, Math.min(1000, Number(limit) || 200));
        return db.prepare(`
            SELECT id, ts, user_id, username, ip, action, target, detail_json
            FROM audit_logs
            ORDER BY id DESC
            LIMIT ?
        `).all(safeLimit).map((row) => ({
            id: row.id,
            ts: row.ts,
            user_id: row.user_id,
            username: row.username,
            ip: row.ip,
            action: row.action,
            target: row.target,
            detail: row.detail_json ? safeJsonParse(row.detail_json, null) : null
        }));
    }

    function safeJsonParse(text, fallback) {
        try { return JSON.parse(text); } catch { return fallback; }
    }

    function getUserById(id) {
        return db.prepare(`
            SELECT id, username, display_name, role, disabled, token_version, created_at, updated_at, last_login_at, last_login_ip
            FROM users WHERE id = ?
        `).get(id) || null;
    }

    function getUserWithHashByUsername(username) {
        return db.prepare(`
            SELECT id, username, display_name, password_hash, role, disabled, token_version, created_at, updated_at, last_login_at, last_login_ip
            FROM users WHERE username = ? COLLATE NOCASE
        `).get(String(username || '').trim()) || null;
    }

    function getUserWithHashById(id) {
        return db.prepare(`
            SELECT id, username, display_name, password_hash, role, disabled, token_version, created_at, updated_at, last_login_at, last_login_ip
            FROM users WHERE id = ?
        `).get(id) || null;
    }

    function issueSessionForUser(user, { ip = null, userAgent = null, auditAction = 'auth.login' } = {}) {
        const rawToken = crypto.randomBytes(32).toString('base64url');
        const tokenHash = sha256Hex(rawToken);
        const sessionId = crypto.randomUUID();
        const ts = nowIso();
        const expiresAt = new Date(Date.now() + sessionTtlMs).toISOString();

        db.prepare(`
            INSERT INTO sessions (id, user_id, token_hash, token_version, ip, user_agent, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).run(sessionId, user.id, tokenHash, user.token_version, ip || null, String(userAgent || '').slice(0, 256), ts, expiresAt);

        if (auditAction === 'auth.login') {
            db.prepare(`
                UPDATE users SET last_login_at = ?, last_login_ip = ? WHERE id = ?
            `).run(ts, ip || null, user.id);
        }

        if (auditAction) {
            appendAudit({ userId: user.id, username: user.username, ip, action: auditAction, target: sessionId });
        }

        return {
            ok: true,
            token: rawToken,
            sessionId,
            expiresAt,
            user: {
                id: user.id,
                username: user.username,
                display_name: user.display_name,
                role: user.role,
                disabled: Boolean(user.disabled)
            }
        };
    }

    async function authenticate(username, password, { ip = null, userAgent = null } = {}) {
        const user = getUserWithHashByUsername(username);
        const valid = user ? await verifyPasswordAsync(password, user.password_hash) : false;
        if (!user || !valid) {
            appendAudit({ username: String(username || ''), ip, action: 'auth.login_failed', detail: { reason: 'bad_credentials' } });
            return { ok: false, error: '账号或密码错误', status: 401 };
        }
        if (user.disabled) {
            appendAudit({ userId: user.id, username: user.username, ip, action: 'auth.login_denied', detail: { reason: 'disabled' } });
            return { ok: false, error: '该账号已被管理员禁用', status: 403 };
        }
        return issueSessionForUser(user, { ip, userAgent, auditAction: 'auth.login' });
    }

    async function changeOwnPassword(userId, currentPassword, newPassword, { ip = null, userAgent = null } = {}) {
        const user = getUserWithHashById(userId);
        if (!user) {
            throw Object.assign(new Error('用户不存在'), { status: 404 });
        }
        if (user.disabled) {
            throw Object.assign(new Error('该账号已被管理员禁用'), { status: 403 });
        }
        const ok = await verifyPasswordAsync(currentPassword, user.password_hash);
        if (!ok) {
            return { ok: false, error: '原密码错误', status: 400 };
        }
        const cleanNew = String(newPassword || '');
        if (cleanNew.length < 8) {
            throw Object.assign(new Error('新密码长度不能少于 8 位'), { status: 400 });
        }
        const newHash = await hashPasswordAsync(cleanNew);
        const ts = nowIso();
        const nextTokenVersion = Number(user.token_version || 1) + 1;

        db.prepare(`
            UPDATE users
            SET password_hash = ?, token_version = ?, updated_at = ?
            WHERE id = ?
        `).run(newHash, nextTokenVersion, ts, userId);
        db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(ts, userId);

        const refreshed = { ...user, token_version: nextTokenVersion };
        const session = issueSessionForUser(refreshed, { ip, userAgent, auditAction: null });

        appendAudit({
            userId: user.id,
            username: user.username,
            ip,
            action: 'auth.change_password',
            target: user.id,
            detail: { sessionId: session.sessionId }
        });

        return session;
    }

    function verifySessionToken(rawToken) {
        if (!rawToken || typeof rawToken !== 'string') return null;
        const tokenHash = sha256Hex(rawToken);
        const row = db.prepare(`
            SELECT s.id AS session_id, s.token_version AS session_tv, s.expires_at, s.revoked_at,
                   u.id, u.username, u.display_name, u.role, u.disabled, u.token_version AS user_tv
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            LIMIT 1
        `).get(tokenHash);
        if (!row) return null;
        if (row.revoked_at) return null;
        if (row.disabled) return null;
        if (row.session_tv !== row.user_tv) return null;
        if (Date.parse(row.expires_at) <= Date.now()) return null;
        return {
            sessionId: row.session_id,
            expiresAt: row.expires_at,
            user: {
                id: row.id,
                username: row.username,
                display_name: row.display_name,
                role: row.role,
                disabled: Boolean(row.disabled)
            }
        };
    }

    function revokeSession(rawToken, { ip = null } = {}) {
        if (!rawToken) return;
        const tokenHash = sha256Hex(rawToken);
        const session = verifySessionToken(rawToken);
        db.prepare('UPDATE sessions SET revoked_at = ? WHERE token_hash = ?').run(nowIso(), tokenHash);
        if (session?.user) {
            appendAudit({ userId: session.user.id, username: session.user.username, ip, action: 'auth.logout', target: session.sessionId });
        }
    }

    function assertCanManageTargetUser(target, actor, actionLabel = '操作') {
        if (!target) {
            throw Object.assign(new Error('用户不存在'), { status: 404 });
        }
        if (target.role === 'owner' && actor && actor.role !== 'owner') {
            throw Object.assign(new Error(`仅主管理员可${actionLabel}主管理员账号`), { status: 403 });
        }
    }

    function revokeAllUserSessions(userId, { actor = null } = {}) {
        const target = getUserById(userId);
        if (target) {
            assertCanManageTargetUser(target, actor, '踢出或修改');
        }
        const ts = nowIso();
        db.prepare('UPDATE users SET token_version = token_version + 1, updated_at = ? WHERE id = ?').run(ts, userId);
        db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(ts, userId);
    }

    function listUsers() {
        const users = db.prepare(`
            SELECT id, username, display_name, role, disabled, created_at, updated_at, last_login_at, last_login_ip
            FROM users
            ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'manager' THEN 2 ELSE 3 END, created_at ASC
        `).all();
        const projGrants = db.prepare('SELECT user_id, project_id, perms_json FROM project_grants').all();
        const profGrants = db.prepare('SELECT user_id, profile_id, perms_json FROM profile_grants').all();

        const projMap = new Map();
        for (const g of projGrants) {
            if (!projMap.has(g.user_id)) projMap.set(g.user_id, []);
            projMap.get(g.user_id).push({ project_id: g.project_id, perms: safeJsonParse(g.perms_json, ['view']) });
        }
        const profMap = new Map();
        for (const g of profGrants) {
            if (!profMap.has(g.user_id)) profMap.set(g.user_id, []);
            profMap.get(g.user_id).push({ profile_id: g.profile_id, perms: safeJsonParse(g.perms_json, ['view']) });
        }

        return users.map((u) => ({
            id: u.id,
            username: u.username,
            display_name: u.display_name,
            role: u.role,
            disabled: Boolean(u.disabled),
            created_at: u.created_at,
            updated_at: u.updated_at,
            last_login_at: u.last_login_at,
            last_login_ip: u.last_login_ip,
            project_grants: projMap.get(u.id) || [],
            profile_grants: profMap.get(u.id) || []
        }));
    }

    async function createUser({ username, password, displayName = '', role = 'member', actor = null, ip = null }) {
        const cleanUser = normalizeUsername(username);
        if (!cleanUser) {
            throw Object.assign(new Error('用户名格式无效（3-64位字母/数字/._@-）'), { status: 400 });
        }
        const cleanPassword = String(password || '');
        if (cleanPassword.length < 8) {
            throw Object.assign(new Error('密码长度不能少于 8 位'), { status: 400 });
        }
        const safeRole = VALID_ROLES.includes(role) && role !== 'owner' ? role : 'member';
        const existing = getUserWithHashByUsername(cleanUser);
        if (existing) {
            throw Object.assign(new Error(`用户名 "${cleanUser}" 已存在`), { status: 409 });
        }
        const passwordHash = await hashPasswordAsync(cleanPassword);
        const id = crypto.randomUUID();
        const ts = nowIso();
        db.prepare(`
            INSERT INTO users (id, username, display_name, password_hash, role, disabled, token_version, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 0, 1, ?, ?)
        `).run(id, cleanUser, String(displayName || cleanUser).trim().slice(0, 64), passwordHash, safeRole, ts, ts);

        appendAudit({
            userId: actor?.id,
            username: actor?.username,
            ip,
            action: 'user.create',
            target: id,
            detail: { username: cleanUser, role: safeRole }
        });

        return getUserById(id);
    }

    async function updateUser(userId, { displayName, role, disabled, password }, { actor = null, ip = null } = {}) {
        const target = getUserById(userId);
        if (!target) {
            throw Object.assign(new Error('用户不存在'), { status: 404 });
        }
        assertCanManageTargetUser(target, actor, '修改或重置');
        if (target.role === 'owner' && (disabled === true || (role && role !== 'owner'))) {
            throw Object.assign(new Error('主管理员不可降级或禁用'), { status: 400 });
        }
        const ts = nowIso();
        const nextDisplay = displayName !== undefined ? String(displayName).trim().slice(0, 64) : target.display_name;
        const nextRole = (role !== undefined && target.role !== 'owner' && VALID_ROLES.includes(role) && role !== 'owner')
            ? role
            : target.role;
        const nextDisabled = disabled !== undefined ? (disabled ? 1 : 0) : target.disabled;

        if (password !== undefined && String(password).length > 0) {
            if (String(password).length < 8) {
                throw Object.assign(new Error('新密码长度不能少于 8 位'), { status: 400 });
            }
            const passwordHash = await hashPasswordAsync(password);
            db.prepare(`
                UPDATE users
                SET display_name = ?, role = ?, disabled = ?, password_hash = ?, token_version = token_version + 1, updated_at = ?
                WHERE id = ?
            `).run(nextDisplay, nextRole, nextDisabled, passwordHash, ts, userId);
            db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(ts, userId);
        } else {
            db.prepare(`
                UPDATE users
                SET display_name = ?, role = ?, disabled = ?, updated_at = ?
                WHERE id = ?
            `).run(nextDisplay, nextRole, nextDisabled, ts, userId);
            if (nextDisabled === 1 || nextRole !== target.role) {
                revokeAllUserSessions(userId, { actor });
            }
        }

        appendAudit({
            userId: actor?.id,
            username: actor?.username,
            ip,
            action: 'user.update',
            target: userId,
            detail: {
                username: target.username,
                role: nextRole,
                disabled: Boolean(nextDisabled),
                passwordReset: Boolean(password)
            }
        });

        return getUserById(userId);
    }

    function deleteUser(userId, { actor = null, ip = null } = {}) {
        const target = getUserById(userId);
        if (!target) {
            throw Object.assign(new Error('用户不存在'), { status: 404 });
        }
        assertCanManageTargetUser(target, actor, '删除');
        if (target.role === 'owner') {
            throw Object.assign(new Error('主管理员不可删除'), { status: 400 });
        }
        revokeAllUserSessions(userId, { actor });
        db.prepare('DELETE FROM users WHERE id = ?').run(userId);
        appendAudit({
            userId: actor?.id,
            username: actor?.username,
            ip,
            action: 'user.delete',
            target: userId,
            detail: { username: target.username }
        });
        return { deleted: true, id: userId, username: target.username };
    }

    function setProjectGrant(userId, projectId, perms, { actor = null, ip = null } = {}) {
        const user = getUserById(userId);
        if (!user) throw Object.assign(new Error('用户不存在'), { status: 404 });
        const cleanProj = String(projectId || '').trim();
        if (!cleanProj) throw Object.assign(new Error('projectId 不能为空'), { status: 400 });
        const normalized = normalizePerms(perms);
        const ts = nowIso();
        const existing = db.prepare('SELECT id FROM project_grants WHERE user_id = ? AND project_id = ?').get(userId, cleanProj);
        if (existing) {
            db.prepare('UPDATE project_grants SET perms_json = ?, updated_at = ? WHERE id = ?')
                .run(JSON.stringify(normalized), ts, existing.id);
        } else {
            db.prepare('INSERT INTO project_grants (id, user_id, project_id, perms_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
                .run(crypto.randomUUID(), userId, cleanProj, JSON.stringify(normalized), ts, ts);
        }
        appendAudit({
            userId: actor?.id,
            username: actor?.username,
            ip,
            action: 'grant.project_set',
            target: `${userId}:${cleanProj}`,
            detail: { targetUser: user.username, projectId: cleanProj, perms: normalized }
        });
        return { user_id: userId, project_id: cleanProj, perms: normalized };
    }

    function removeProjectGrant(userId, projectId, { actor = null, ip = null } = {}) {
        const user = getUserById(userId);
        db.prepare('DELETE FROM project_grants WHERE user_id = ? AND project_id = ?').run(userId, String(projectId || ''));
        appendAudit({
            userId: actor?.id,
            username: actor?.username,
            ip,
            action: 'grant.project_revoke',
            target: `${userId}:${projectId}`,
            detail: { targetUser: user?.username || userId, projectId }
        });
        return { revoked: true };
    }

    function setProfileGrant(userId, profileId, perms, { actor = null, ip = null } = {}) {
        const user = getUserById(userId);
        if (!user) throw Object.assign(new Error('用户不存在'), { status: 404 });
        const cleanProf = String(profileId || '').trim();
        if (!cleanProf) throw Object.assign(new Error('profileId 不能为空'), { status: 400 });
        const normalized = normalizePerms(perms);
        const ts = nowIso();
        const existing = db.prepare('SELECT id FROM profile_grants WHERE user_id = ? AND profile_id = ?').get(userId, cleanProf);
        if (existing) {
            db.prepare('UPDATE profile_grants SET perms_json = ?, updated_at = ? WHERE id = ?')
                .run(JSON.stringify(normalized), ts, existing.id);
        } else {
            db.prepare('INSERT INTO profile_grants (id, user_id, profile_id, perms_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
                .run(crypto.randomUUID(), userId, cleanProf, JSON.stringify(normalized), ts, ts);
        }
        appendAudit({
            userId: actor?.id,
            username: actor?.username,
            ip,
            action: 'grant.profile_set',
            target: `${userId}:${cleanProf}`,
            detail: { targetUser: user.username, profileId: cleanProf, perms: normalized }
        });
        return { user_id: userId, profile_id: cleanProf, perms: normalized };
    }

    function removeProfileGrant(userId, profileId, { actor = null, ip = null } = {}) {
        const user = getUserById(userId);
        db.prepare('DELETE FROM profile_grants WHERE user_id = ? AND profile_id = ?').run(userId, String(profileId || ''));
        appendAudit({
            userId: actor?.id,
            username: actor?.username,
            ip,
            action: 'grant.profile_revoke',
            target: `${userId}:${profileId}`,
            detail: { targetUser: user?.username || userId, profileId }
        });
        return { revoked: true };
    }

    function getUserGrants(userId) {
        const projRows = db.prepare('SELECT project_id, perms_json FROM project_grants WHERE user_id = ?').all(userId);
        const profRows = db.prepare('SELECT profile_id, perms_json FROM profile_grants WHERE user_id = ?').all(userId);
        const projectMap = new Map();
        for (const r of projRows) {
            projectMap.set(r.project_id, new Set(safeJsonParse(r.perms_json, ['view'])));
        }
        const profileMap = new Map();
        for (const r of profRows) {
            profileMap.set(r.profile_id, new Set(safeJsonParse(r.perms_json, ['view'])));
        }
        return { projectMap, profileMap };
    }

    function isAdmin(user) {
        return Boolean(user && (user.role === 'owner' || user.role === 'admin'));
    }

    function resolveProfilePerms(user, profile) {
        if (!user || !profile) return [];
        if (isAdmin(user)) return [...ALL_PERMS];
        const { projectMap, profileMap } = getUserGrants(user.id);
        const direct = profileMap.get(profile.id);
        const byProj = profile.project_id ? projectMap.get(profile.project_id) : null;
        if (!direct && !byProj) return [];
        const merged = new Set(['view']);
        if (byProj) for (const p of byProj) merged.add(p);
        if (direct) for (const p of direct) merged.add(p);
        return ALL_PERMS.filter((p) => merged.has(p));
    }

    function hasProfilePerm(user, profile, perm) {
        return resolveProfilePerms(user, profile).includes(perm);
    }

    function hasProjectPerm(user, projectId, perm) {
        if (!user) return false;
        if (isAdmin(user)) return true;
        if (!projectId) return false;
        const { projectMap } = getUserGrants(user.id);
        const set = projectMap.get(projectId);
        return Boolean(set && set.has(perm));
    }

    function hasAnyPerm(user, permList = []) {
        if (!user) return false;
        if (isAdmin(user)) return true;
        const wanted = Array.isArray(permList) ? permList : [permList];
        if (!wanted.length) return false;
        const { projectMap, profileMap } = getUserGrants(user.id);
        for (const set of projectMap.values()) {
            for (const p of wanted) {
                if (set.has(p)) return true;
            }
        }
        for (const set of profileMap.values()) {
            for (const p of wanted) {
                if (set.has(p)) return true;
            }
        }
        return false;
    }

    function cleanupExpired({ sessionRetentionMs = 7 * 24 * 60 * 60 * 1000, maxAuditRows = 20000 } = {}) {
        const cutoffIso = new Date(Date.now() - Math.max(0, Number(sessionRetentionMs) || 0)).toISOString();
        const delSessions = db.prepare(`
            DELETE FROM sessions
            WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)
        `).run(cutoffIso, cutoffIso);

        let prunedAudit = 0;
        const keepRows = Math.max(100, Number(maxAuditRows) || 20000);
        const pivot = db.prepare(`
            SELECT id FROM audit_logs ORDER BY id DESC LIMIT 1 OFFSET ?
        `).get(keepRows);
        if (pivot && typeof pivot.id === 'number') {
            const delAudit = db.prepare('DELETE FROM audit_logs WHERE id <= ?').run(pivot.id);
            prunedAudit = Number(delAudit?.changes || 0);
        }

        return {
            deletedSessions: Number(delSessions?.changes || 0),
            deletedAuditLogs: prunedAudit
        };
    }

    function close() {
        try { db.close(); } catch {}
    }

    return {
        db,
        bootstrapAdmin,
        appendAudit,
        listAudit,
        getUserById,
        getUserWithHashByUsername,
        authenticate,
        changeOwnPassword,
        verifySessionToken,
        revokeSession,
        revokeAllUserSessions,
        listUsers,
        createUser,
        updateUser,
        deleteUser,
        setProjectGrant,
        removeProjectGrant,
        setProfileGrant,
        removeProfileGrant,
        getUserGrants,
        isAdmin,
        resolveProfilePerms,
        hasProfilePerm,
        hasProjectPerm,
        hasAnyPerm,
        cleanupExpired,
        close
    };
}
