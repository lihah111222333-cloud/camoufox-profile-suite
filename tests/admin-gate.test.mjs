import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-admin-gate-'));
process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.CAMOUFOX_ADMIN_GATE_ENFORCE = '1';
process.env.GMAIL_CREATOR_STATE_DIR = path.join(tmpRoot, 'state');
process.env.CAMOUFOX_STORAGE_DIR = path.join(tmpRoot, 'storage');
process.env.CAMOUFOX_PROFILES_DIR = path.join(tmpRoot, 'profiles');
fs.mkdirSync(process.env.GMAIL_CREATOR_STATE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.CAMOUFOX_STORAGE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.CAMOUFOX_PROFILES_DIR, { recursive: true, mode: 0o700 });

const { __serverTestHooks: H } = await import('../desktop/server.mjs');

function generateSelfSignedCert(dir) {
    const keyPath = path.join(dir, 'key.pem');
    const certPath = path.join(dir, 'cert.pem');
    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath,
        '-out', certPath,
        '-days', '1',
        '-subj', '/CN=127.0.0.1'
    ], { stdio: 'pipe' });
    const certPem = fs.readFileSync(certPath, 'utf8');
    const keyPem = fs.readFileSync(keyPath, 'utf8');
    const x509 = new crypto.X509Certificate(certPem);
    return { keyPem, certPem, fingerprint256: x509.fingerprint256 };
}

function createMockCloudGateway(cert) {
    const sessions = new Map();
    const state = {
        revokedTokens: new Set(),
        downgradedUsers: new Set(),
        logoutCount: 0,
        loginCalls: []
    };
    const users = {
        boss: { password: 'AdminSecret#2026', role: 'owner', isAdmin: true },
        opsadmin: { password: 'OpsSecret#2026', role: 'admin', isAdmin: true },
        subuser: { password: 'MemberSecret#2026', role: 'member', isAdmin: false }
    };

    const server = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            let body = {};
            try { body = raw ? JSON.parse(raw) : {}; } catch {}

            if (req.url === '/api/auth/login' && req.method === 'POST') {
                const username = String(body.username || '');
                const password = String(body.password || '');
                state.loginCalls.push({ username });
                const u = users[username];
                if (!u || u.password !== password) {
                    res.writeHead(401, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'Invalid credentials' }));
                    return;
                }
                const tok = crypto.randomBytes(16).toString('hex');
                sessions.set(tok, { username, role: u.role, isAdmin: u.isAdmin });
                res.writeHead(200, {
                    'Content-Type': 'application/json',
                    'Set-Cookie': `cfx_cloud_token=${tok}; Path=/; HttpOnly; Secure`
                });
                res.end(JSON.stringify({ ok: true, user: { username, role: u.role }, isAdmin: u.isAdmin }));
                return;
            }

            const cookieHeader = String(req.headers.cookie || '');
            const m = /cfx_cloud_token=([a-f0-9]+)/i.exec(cookieHeader);
            const tok = m ? m[1] : null;
            const sess = tok && !state.revokedTokens.has(tok) ? sessions.get(tok) : null;

            if (req.url === '/api/admin/sync/profiles' && req.method === 'GET') {
                const allowed = sess?.isAdmin && !state.downgradedUsers.has(sess.username);
                res.writeHead(allowed ? 200 : 403, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(allowed ? { ok: true, profiles: [{ id: sess.username }] } : { ok: false }));
                return;
            }

            if (req.url === '/api/admin/sync/pull-profile' && req.method === 'POST') {
                const allowed = sess?.isAdmin && !state.downgradedUsers.has(sess.username);
                if (!allowed) {
                    res.writeHead(403, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'Forbidden' }));
                    return;
                }
                const profileId = String(body.profileId || 'pulled-1');
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok: true,
                    bundle: {
                        format: 'camoufox-profile-sync-v1',
                        profile: {
                            id: `${profileId}-${sess.username}`,
                            name: `Pulled by ${sess.username}`
                        },
                        dataArchiveBase64: null,
                        dataArchiveBytes: 0,
                        dataArchiveRawBytes: 0
                    }
                }));
                return;
            }

            if (req.url === '/api/auth/me' && req.method === 'GET') {
                if (!sess) {
                    res.writeHead(401, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'Unauthorized' }));
                    return;
                }
                const downgraded = state.downgradedUsers.has(sess.username);
                const role = downgraded ? 'member' : sess.role;
                const isAdmin = downgraded ? false : sess.isAdmin;
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, user: { username: sess.username, role }, isAdmin }));
                return;
            }

            if (req.url === '/api/auth/logout' && req.method === 'POST') {
                state.logoutCount += 1;
                if (tok) state.revokedTokens.add(tok);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true }));
                return;
            }

            if (req.url?.startsWith('/api/releases/latest') && req.method === 'GET') {
                if (!sess) {
                    res.writeHead(401, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'Unauthorized', code: 'update_auth_required' }));
                    return;
                }
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok: true,
                    release: {
                        version: '9.9.9',
                        edition: 'admin',
                        notes: 'Studio member self-update test',
                        platforms: {
                            universal: {
                                platform: 'universal',
                                filename: 'Camoufox-Studio-patch-9.9.9.tar.gz',
                                downloadPath: '/api/releases/download/Camoufox-Studio-patch-9.9.9.tar.gz',
                                sha256: 'a'.repeat(64),
                                size: 1234,
                                kind: 'app-patch'
                            }
                        }
                    }
                }));
                return;
            }

            res.writeHead(404, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'Not found' }));
        });
    });

    return {
        server,
        state,
        sessions,
        async listen() {
            await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
            const addr = server.address();
            return `https://127.0.0.1:${addr.port}`;
        },
        async close() {
            await new Promise((resolve) => server.close(() => resolve()));
        }
    };
}

let gw;
let gwUrl;
let cert;

test.before(async () => {
    cert = generateSelfSignedCert(tmpRoot);
    gw = createMockCloudGateway(cert);
    gwUrl = await gw.listen();
    const st = H.loadState();
    st.cloudConfig = {
        serverUrl: gwUrl,
        tlsFingerprintSha256: cert.fingerprint256,
        knockToken: '',
        lastUsername: '',
        lastKnockedAt: null
    };
    st.adminGateSession = null;
    H.saveState(st);
    H.flushPendingStateSync();
    H.resetAdminGateRateLimitForTests();
});

test.after(async () => {
    try { await gw?.close(); } catch {}
    try { H.flushPendingStateSync(); } catch {}
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

test('Admin Gate: locked by default, hides default server URL until user sets it, blocks protected RPCs', async () => {
    assert.equal(H.isAdminGateEnabled(), true);

    const shell = await H.handleRpc('shell_state', {});
    assert.equal(shell.admin_gate_required, true);
    assert.equal(shell.admin_gate_unlocked, false);
    assert.equal(shell.admin_gate_user, null);
    assert.equal(shell.admin_gate_server_url, null);

    const status = await H.handleRpc('admin_gate_status', {});
    assert.equal(status.required, true);
    assert.equal(status.unlocked, false);
    assert.equal(status.serverUrl, null);

    // Protected admin RPCs must fail closed with 401 admin_gate_locked
    for (const method of ['profiles', 'projects', 'proxies', 'cloud_save_config', 'cloud_sync_list_cloud']) {
        await assert.rejects(
            () => H.handleRpc(method, {}),
            (err) => err?.status === 401 && err?.code === 'admin_gate_locked',
            `Expected ${method} to be blocked while Admin Gate is locked`
        );
    }

    // install_update while completely unauthenticated fails closed with 401 update_auth_required
    await assert.rejects(
        () => H.handleRpc('install_update', {}),
        (err) => err?.status === 401 && err?.code === 'update_auth_required',
        'Expected install_update to require an authenticated cloud session'
    );

    // check_update while locked returns status=unauthenticated without leaking server release info
    const lockedCheck = await H.handleRpc('check_update', {});
    assert.equal(lockedCheck.status, 'unauthenticated');
    assert.equal(lockedCheck.code, 'update_auth_required');
});

test('Admin Gate: rejects non-admin member accounts (403 admin_role_required) and stays locked', async () => {
    H.resetAdminGateRateLimitForTests();
    const beforeLogouts = gw.state.logoutCount;
    await assert.rejects(
        () => H.handleRpc('admin_gate_login', { username: 'subuser', password: 'MemberSecret#2026' }),
        (err) => err?.status === 403 && err?.code === 'admin_role_required'
    );
    const status = await H.handleRpc('admin_gate_status', {});
    assert.equal(status.unlocked, false);
    assert.equal(status.username, null);
    await new Promise((r) => setTimeout(r, 80));
    assert.ok(gw.state.logoutCount > beforeLogouts, 'Non-admin session should be revoked on gateway');
});

test('Admin Gate: wrong password rejected and 5 consecutive failures trigger 429 rate limit', async () => {
    H.resetAdminGateRateLimitForTests();
    for (let i = 0; i < 5; i += 1) {
        await assert.rejects(
            () => H.handleRpc('admin_gate_login', { username: 'boss', password: `wrong-${i}` }),
            (err) => err?.status === 401 && err?.code === 'admin_gate_login_failed'
        );
    }
    await assert.rejects(
        () => H.handleRpc('admin_gate_login', { username: 'boss', password: 'AdminSecret#2026' }),
        (err) => err?.status === 429 && err?.code === 'admin_gate_rate_limited'
    );
    H.resetAdminGateRateLimitForTests();
});

test('Admin Gate: validates custom serverUrl, remembers it persistently, and unlocks admin session', async () => {
    H.resetAdminGateRateLimitForTests();
    // Malformed / non-http(s) URLs must be rejected
    await assert.rejects(
        () => H.handleRpc('admin_gate_login', {
            username: 'opsadmin',
            password: 'OpsSecret#2026',
            serverUrl: 'javascript:alert(1)'
        }),
        (err) => err?.status === 400 && err?.code === 'invalid_server_url'
    );

    // Valid user-provided serverUrl authenticates and gets remembered (serverUrlUserSet=true)
    const res = await H.handleRpc('admin_gate_login', {
        username: 'opsadmin',
        password: 'OpsSecret#2026',
        serverUrl: gwUrl
    });
    assert.equal(res.ok, true);
    assert.equal(res.unlocked, true);
    assert.equal(res.serverUrl, gwUrl);
    assert.equal(res.username, 'opsadmin');
    assert.equal(res.role, 'admin');
    assert.ok(res.expiresAt - res.unlockedAt === H.ADMIN_GATE_SESSION_TTL_MS);

    // Protected RPCs now succeed
    const projects = await H.handleRpc('projects', {});
    assert.ok(Array.isArray(projects));

    // Shell reflects unlocked admin state AND remembered server URL
    const shell = await H.handleRpc('shell_state', {});
    assert.equal(shell.admin_gate_unlocked, true);
    assert.equal(shell.admin_gate_user?.username, 'opsadmin');
    assert.equal(shell.admin_gate_user?.role, 'admin');
    assert.equal(shell.admin_gate_server_url, gwUrl);
});

test('admin home and an independently signed-in sync dialog list and pull profiles under their own identities', async () => {
    await H.handleRpc('admin_gate_login', { username: 'opsadmin', password: 'OpsSecret#2026', serverUrl: gwUrl });
    const other = await H.handleRpc('cloud_sync_login', { username: 'boss', password: 'AdminSecret#2026' });
    assert.equal(other.isAdmin, true);
    const home = await H.handleRpc('cloud_sync_list_cloud', { adminWorkspace: true });
    assert.deepEqual(home.profiles, [{ id: 'opsadmin' }]);
    assert.ok(Array.isArray(home.localProfileIds));
    const dialog = await H.handleRpc('cloud_sync_list_cloud', {});
    assert.deepEqual(dialog.profiles, [{ id: 'boss' }]);
    assert.equal(dialog.localProfileIds, undefined);

    const homePull = await H.handleRpc('cloud_sync_pull', {
        profileIds: ['profhome'],
        mode: 'upsert',
        adminWorkspace: true
    });
    assert.equal(homePull.ok, true);
    assert.equal(homePull.results?.[0]?.ok, true);
    assert.equal(homePull.results?.[0]?.profileId, 'profhome-opsadmin');
    assert.equal(homePull.results?.[0]?.profileName, 'Pulled by opsadmin');

    const dialogPull = await H.handleRpc('cloud_sync_pull', {
        profileIds: ['profdlg'],
        mode: 'upsert'
    });
    assert.equal(dialogPull.ok, true);
    assert.equal(dialogPull.results?.[0]?.ok, true);
    assert.equal(dialogPull.results?.[0]?.profileId, 'profdlg-boss');
});

test('Admin Gate: rejects tampered HMAC or expired 24h session in persisted state', async () => {
    const st = H.loadState();
    assert.ok(st.adminGateSession?.mac, 'Session should be HMAC-signed');

    // 1. Tamper username -> must fail closed and revoke session+cookie
    const savedGood = { ...st.adminGateSession };
    st.adminGateSession = { ...savedGood, username: 'forged-root' };
    assert.equal(H.getValidAdminGateSession(st), null);

    // 2. Fresh login, then verify valid within 24h and rejected past 24h expiry
    const relog = await H.handleRpc('admin_gate_login', { username: 'boss', password: 'AdminSecret#2026' });
    assert.equal(relog.unlocked, true);
    assert.equal(relog.role, 'owner');
    const st2 = H.loadState();
    assert.ok(H.getValidAdminGateSession(st2, { now: relog.unlockedAt + 1000 }));
    assert.equal(H.getValidAdminGateSession(st2, { now: relog.expiresAt + 1 }), null);

    // 3. Re-login cleanly for next test
    const relog2 = await H.handleRpc('admin_gate_login', { username: 'boss', password: 'AdminSecret#2026' });
    assert.equal(relog2.unlocked, true);
    assert.equal(relog2.role, 'owner');
});

test('Admin Gate: online re-verification immediately locks if role is downgraded or session revoked', async () => {
    const st = H.loadState();
    assert.ok(H.getValidAdminGateSession(st));

    // Downgrade 'boss' to 'member' on the cloud gateway
    gw.state.downgradedUsers.add('boss');
    const rev = await H.reverifyAdminGateSessionOnline(st, { force: true });
    assert.equal(rev.valid, false);
    assert.equal(rev.revoked, true);

    const status = await H.handleRpc('admin_gate_status', {});
    assert.equal(status.unlocked, false);

    // Restore role and verify manual logout locks immediately
    gw.state.downgradedUsers.delete('boss');
    await H.handleRpc('admin_gate_login', { username: 'boss', password: 'AdminSecret#2026' });
    assert.equal((await H.handleRpc('admin_gate_status', {})).unlocked, true);

    const locked = await H.handleRpc('admin_gate_logout', {});
    assert.equal(locked.unlocked, false);
    await assert.rejects(
        () => H.handleRpc('profiles', {}),
        (err) => err?.status === 401 && err?.code === 'admin_gate_locked'
    );
});

test('Admin Gate: dual-role login (allowUserMode=true) routes non-admin member to User Mode while keeping Admin RPCs locked', async () => {
    H.resetAdminGateRateLimitForTests();
    const res = await H.handleRpc('admin_gate_login', {
        username: 'subuser',
        password: 'MemberSecret#2026',
        allowUserMode: true
    });
    assert.equal(res.ok, true);
    assert.equal(res.unlocked, false);
    assert.equal(res.userSessionActive, true);
    assert.equal(res.workspaceMode, 'user');
    assert.equal(res.username, 'subuser');
    assert.equal(res.role, 'member');
    assert.ok(typeof res._setCloudCookie === 'string' && res._setCloudCookie.startsWith('cfx_cloud_token='));

    // Admin Gate MUST remain strictly locked for local Admin RPCs
    const status = await H.handleRpc('admin_gate_status', {});
    assert.equal(status.unlocked, false);
    await assert.rejects(
        () => H.handleRpc('cloud_sync_list_cloud', { adminWorkspace: true }),
        err => err?.status === 401 && err?.code === 'admin_gate_locked'
    );
    for (const method of ['profiles', 'projects', 'proxies', 'cloud_save_config', 'cloud_sync_list_cloud']) {
        await assert.rejects(
            () => H.handleRpc(method, {}),
            (err) => err?.status === 401 && err?.code === 'admin_gate_locked',
            `Expected ${method} to remain blocked after non-admin user login`
        );
    }
    // Authenticated member in User Mode CAN check for Studio updates using their cloud session cookie
    const memberUserModeCheck = await H.handleRpc('check_update', { allowAutoKnock: false });
    assert.equal(memberUserModeCheck.status, 'available');
    assert.equal(memberUserModeCheck.latest, '9.9.9');
    assert.equal(memberUserModeCheck.asset?.filename, 'Camoufox-Studio-patch-9.9.9.tar.gz');

    // User-mode Cloud Console read RPCs work while Admin Gate is locked
    const cloudCfg = await H.handleRpc('cloud_get_config', {});
    assert.equal(cloudCfg.serverUrl, gwUrl);
});

test('Admin Gate: 7-day TTL and automatic sliding renewal on online re-verification', async () => {
    H.resetAdminGateRateLimitForTests();
    assert.equal(H.ADMIN_GATE_SESSION_TTL_MS, 7 * 24 * 60 * 60 * 1000);
    const login = await H.handleRpc('admin_gate_login', {
        username: 'boss',
        password: 'AdminSecret#2026'
    });
    assert.equal(login.unlocked, true);
    const st = H.loadState();
    const initialExpiresAt = st.adminGateSession.expiresAt;
    await new Promise((r) => setTimeout(r, 20));
    const rev = await H.reverifyAdminGateSessionOnline(st, { force: true });
    assert.equal(rev.valid, true);
    assert.equal(rev.renewed, true);
    assert.ok(st.adminGateSession.expiresAt > initialExpiresAt, 'sliding renewal must extend expiresAt');
    assert.ok(H.getValidAdminGateSession(st), 'renewed session must pass HMAC validation');
});
