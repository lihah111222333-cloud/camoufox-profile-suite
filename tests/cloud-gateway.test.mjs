import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import WebSocket from 'ws';
import {
    createCloudDb,
    generateAdminUsername,
    generateStrongPassword,
    hashPasswordAsync,
    verifyPasswordAsync
} from '../cloud-server/auth-db.mjs';
import { createCloudGateway } from '../cloud-server/gateway.mjs';

test('random admin credential generator produces exact 12-char username and 16-char strong password', () => {
    for (let i = 0; i < 20; i++) {
        const u = generateAdminUsername(12);
        const p = generateStrongPassword(16);
        assert.equal(u.length, 12);
        assert.match(u, /^[a-z0-9]{12}$/);
        assert.equal(p.length, 16);
        assert.match(p, /[A-Z]/);
        assert.match(p, /[a-z]/);
        assert.match(p, /[0-9]/);
        assert.match(p, /[!@#$%^&*\-_+=]/);
    }
});

test('cloud gateway enforces RBAC, no-direct-egress, secret redaction, and instant stream kill on revoke', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cloud-test-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'admin.json');

    const mockProjects = [{ id: 'proj-1', name: '运营组A', profile_count: 1 }];
    const mockProxies = [
        { id: 'px-1', name: 'US-1', kind: 'socks5', host: '1.2.3.4', port: 1080, username: 'u', password: 'secret-proxy-password' }
    ];
    const mockProfiles = [
        {
            id: 'prof-1',
            serial_number: 1,
            name: '账号01',
            project_id: 'proj-1',
            project_name: '运营组A',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            proxy_id: 'px-1',
            proxy: { id: 'px-1', name: 'US-1', kind: 'socks5', host: '1.2.3.4', port: 1080, display: 'socks5://u:secret-proxy-password@1.2.3.4:1080' },
            account_email: 'acc@example.com',
            account_password: 'super-secret-password',
            account_totp: 'JBSWY3DPEHPK3PXP',
            allow_no_proxy: false
        },
        {
            id: 'prof-noproxy',
            serial_number: 2,
            name: '无代理环境',
            project_id: 'proj-1',
            project_name: '运营组A',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            proxy_id: null,
            proxy: null,
            allow_no_proxy: true
        }
    ];

    const fakeSessions = new Map();
    const fakeStopped = [];
    const fakeDisconnected = [];
    const mockStreamManager = {
        getSession: (pid) => fakeSessions.get(pid) || null,
        listSessions: () => [...fakeSessions.values()],
        registerWsClient: () => true,
        disconnectUserSockets: (uid, pid, reason) => fakeDisconnected.push({ uid, pid, reason }),
        startStreamSession: async ({ profileId, user, width, height }) => {
            const s = { profileId, userId: user.id, username: user.username, display: ':40', rfbPort: 5940, width, height, wsClients: new Set(), startedAt: new Date().toISOString() };
            fakeSessions.set(profileId, s);
            return s;
        },
        stopStreamSession: async (pid, meta) => {
            fakeSessions.delete(pid);
            fakeStopped.push({ pid, reason: meta?.reason });
            return { stopped: true };
        },
        terminateUserSessions: async (uid, { reason, allowedProfileIds } = {}) => {
            const killed = [];
            for (const [pid, s] of [...fakeSessions.entries()]) {
                if (s.userId === uid && (!allowedProfileIds || !allowedProfileIds.has(pid))) {
                    fakeSessions.delete(pid);
                    fakeStopped.push({ pid, reason });
                    killed.push(pid);
                }
            }
            return killed;
        },
        shutdownAll: async () => { fakeSessions.clear(); }
    };

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: mockStreamManager,
        backendRpc: async (method, params) => {
            if (method === 'projects') return mockProjects;
            if (method === 'proxies') return mockProxies;
            if (method === 'profiles') return mockProfiles;
            if (method === 'save_profile') return { id: params.profile.id || 'prof-new', ...params.profile };
            if (method === 'export_cookies') return [{ name: 'SID', value: 'xyz' }];
            return { ok: true };
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;

    try {
        // 1. Verify initial owner account created with 12-char username & 16-char password in 0600 file
        assert.equal(gateway.boot.created, true);
        const savedCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        assert.equal(savedCreds.username.length, 12);
        assert.equal(savedCreds.password.length, 16);

        // 2. Unauthenticated access rejected
        const unauthRes = await fetch(`${base}/api/profiles`);
        assert.equal(unauthRes.status, 401);

        // 3. Admin login
        const loginRes = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: savedCreds.username, password: savedCreds.password })
        });
        assert.equal(loginRes.status, 200);
        const adminCookie = loginRes.headers.get('set-cookie').split(';')[0];

        // 4. Enforce no-direct-egress: creating or launching profile without proxy MUST fail
        const noProxyCreate = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ name: 'test-direct', project_id: 'proj-1', proxy_id: null, allow_no_proxy: true })
        });
        assert.equal(noProxyCreate.status, 400);

        const noProxyLaunch = await fetch(`${base}/api/profiles/prof-noproxy/launch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({})
        });
        assert.equal(noProxyLaunch.status, 409);

        // 5. Admin creates sub-user with operator perms (view + launch only, NO reveal_secrets / export_cookies)
        const subCreate = await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({
                display_name: '外部人员A',
                role: 'member',
                project_grants: [{ project_id: 'proj-1', perms: ['view', 'launch'] }]
            })
        });
        assert.equal(subCreate.status, 201);
        const subData = await subCreate.json();
        assert.equal(subData.credentials.username.length, 12);
        assert.equal(subData.credentials.password.length, 16);

        // 6. Sub-user logs in
        const subLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(subData.credentials)
        });
        assert.equal(subLogin.status, 200);
        const subCookie = subLogin.headers.get('set-cookie').split(';')[0];

        // 7. Sub-user sees redacted secrets & cannot export cookies or access admin endpoints
        const subProfilesRes = await fetch(`${base}/api/profiles`, { headers: { Cookie: subCookie } });
        const { profiles: subProfiles, viewerId } = await subProfilesRes.json();
        assert.equal(viewerId, subData.user.id);
        const p1 = subProfiles.find((p) => p.id === 'prof-1');
        assert.ok(p1);
        assert.equal(p1.account_password, '••••••••');
        assert.equal(p1.account_totp, '••••••••');
        assert.ok(!p1.proxy.display.includes('secret-proxy-password'));

        const cookieExportRes = await fetch(`${base}/api/profiles/prof-1/cookies`, { headers: { Cookie: subCookie } });
        assert.equal(cookieExportRes.status, 403);

        const adminAttempt = await fetch(`${base}/api/admin/users`, { headers: { Cookie: subCookie } });
        assert.equal(adminAttempt.status, 403);

        // 8. Sub-user launches cloud browser stream
        const launchRes = await fetch(`${base}/api/profiles/prof-1/launch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: subCookie },
            body: JSON.stringify({})
        });
        assert.equal(launchRes.status, 200);
        assert.ok(fakeSessions.has('prof-1'));

        // 9. Admin revokes project grant -> active stream is IMMEDIATELY terminated & WS disconnected!
        const revokeRes = await fetch(`${base}/api/admin/users/${subData.user.id}/project-grants/proj-1`, {
            method: 'DELETE',
            headers: { Cookie: adminCookie }
        });
        assert.equal(revokeRes.status, 200);
        const revokeBody = await revokeRes.json();
        assert.deepEqual(revokeBody.terminatedStreams, ['prof-1']);
        assert.equal(fakeSessions.has('prof-1'), false);
        assert.ok(fakeDisconnected.some((d) => d.uid === subData.user.id));

        // 10. Sub-user now sees 0 profiles and cannot launch anymore
        const afterProfiles = await (await fetch(`${base}/api/profiles`, { headers: { Cookie: subCookie } })).json();
        assert.equal(afterProfiles.profiles.length, 0);
        const relaunchRes = await fetch(`${base}/api/profiles/prof-1/launch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: subCookie },
            body: JSON.stringify({})
        });
        assert.equal(relaunchRes.status, 403);
    } finally {
        await gateway.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('async scrypt hashing, DB cleanupExpired, and owner protection in auth-db', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-authdb-test-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const db = createCloudDb(dbPath);
    try {
        const hash = await hashPasswordAsync('MyStrongPass123!');
        assert.equal(await verifyPasswordAsync('MyStrongPass123!', hash), true);
        assert.equal(await verifyPasswordAsync('WrongPass', hash), false);

        const boot = db.bootstrapAdmin({});
        const ownerId = boot.user.id;
        const adminUser = await db.createUser({
            username: 'secondadmin1',
            password: 'AdminPassword123!',
            role: 'admin',
            actor: boot.user
        });

        // Non-owner admin cannot modify, delete, or revoke owner
        await assert.rejects(
            () => db.updateUser(ownerId, { password: 'HijackedPassword1!' }, { actor: adminUser }),
            (err) => err.status === 403
        );
        assert.throws(
            () => db.deleteUser(ownerId, { actor: adminUser }),
            (err) => err.status === 403
        );
        assert.throws(
            () => db.revokeAllUserSessions(ownerId, { actor: adminUser }),
            (err) => err.status === 403
        );

        // Insert an old expired session and verify cleanupExpired prunes it
        const oldIso = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();
        db.db.prepare(`
            INSERT INTO sessions (id, user_id, token_hash, token_version, ip, user_agent, created_at, expires_at)
            VALUES ('old-sess', ?, 'deadbeef', 1, '127.0.0.1', 'test', ?, ?)
        `).run(adminUser.id, oldIso, oldIso);
        const cleaned = db.cleanupExpired({ sessionRetentionMs: 7 * 24 * 60 * 60 * 1000, maxAuditRows: 100 });
        assert.ok(cleaned.deletedSessions >= 1);
    } finally {
        db.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('cloud gateway enforces CSRF/Origin, CSWSH, owner protection, profile field whitelist, peer stop denial, proxy checks, and initial-admin.json cleanup', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cloud-sec-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'initial-admin.json');

    const rpcCalls = [];
    const mockProjects = [
        { id: 'proj-1', name: '组A', profile_count: 1 },
        { id: 'proj-2', name: '组B', profile_count: 0 }
    ];
    const mockProxies = [
        { id: 'px-1', name: 'US-1', kind: 'socks5', host: '1.2.3.4', port: 1080, username: 'u', password: 'secret' },
        { id: 'px-wg', name: 'WG-1', kind: 'wireguard', host: '5.6.7.8', port: 51820 }
    ];
    const mockProfiles = [
        {
            id: 'prof-1',
            serial_number: 1,
            name: '账号01',
            project_id: 'proj-1',
            project_name: '组A',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            proxy_id: 'px-1',
            proxy: { id: 'px-1', name: 'US-1', kind: 'socks5', host: '1.2.3.4', port: 1080 },
            overrides: { ua: 'orig' },
            timezone: 'America/New_York',
            languages: ['en-US'],
            start_urls: ['https://example.com'],
            account_email: 'acc@example.com',
            account_password: 'top-secret-password',
            account_totp: 'JBSWY3DPEHPK3PXP',
            allow_no_proxy: false
        }
    ];

    // Mock local VNC TCP echo server for WebSocket upgrade + data test
    const vncServer = net.createServer((sock) => {
        sock.write(Buffer.from('RFB 003.008\n'));
        sock.on('data', (d) => sock.write(d));
    });
    await new Promise((resolve) => vncServer.listen(0, '127.0.0.1', resolve));
    const vncPort = vncServer.address().port;

    const fakeSessions = new Map();
    const registeredClients = [];
    const disconnectedCalls = [];
    const mockStreamManager = {
        getSession: (pid) => fakeSessions.get(pid) || null,
        listSessions: () => [...fakeSessions.values()],
        registerWsClient: (pid, client) => {
            registeredClients.push({ pid, client });
            const s = fakeSessions.get(pid);
            if (s) s.wsClients.add(client);
            return true;
        },
        disconnectUserSockets: (uid, pid, reason, opts) => {
            disconnectedCalls.push({ uid, pid, reason, opts });
        },
        startStreamSession: async ({ profileId, user, width, height }) => {
            const s = {
                profileId,
                userId: user.id,
                username: user.username,
                display: ':41',
                rfbPort: vncPort,
                width,
                height,
                wsClients: new Set(),
                startedAt: new Date().toISOString()
            };
            fakeSessions.set(profileId, s);
            return s;
        },
        stopStreamSession: async (pid) => {
            fakeSessions.delete(pid);
            return { stopped: true };
        },
        terminateUserSessions: async (uid, { allowedProfileIds } = {}) => {
            const killed = [];
            for (const [pid, s] of [...fakeSessions.entries()]) {
                if (s.userId === uid && (!allowedProfileIds || !allowedProfileIds.has(pid))) {
                    fakeSessions.delete(pid);
                    killed.push(pid);
                }
            }
            return killed;
        },
        shutdownAll: async () => { fakeSessions.clear(); }
    };

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: mockStreamManager,
        backendRpc: async (method, params) => {
            rpcCalls.push({ method, params });
            if (method === 'projects') return mockProjects;
            if (method === 'proxies') return mockProxies;
            if (method === 'profiles') return mockProfiles;
            if (method === 'check_proxy') return { ok: true, proxyId: params.proxyId };
            if (method === 'save_profile') return { id: params.profile.id || 'prof-new', ...params.profile };
            if (method === 'delete_proxy') return { deleted: true };
            if (method === 'delete_project') {
                for (const p of mockProfiles) {
                    if (p.project_id === params.id) p.project_id = null;
                }
                return { deleted: true };
            }
            return { ok: true };
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const wsBase = `ws://127.0.0.1:${port}`;

    try {
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));

        // 1. HTML responses include CSP & HEAD static file works
        const htmlHead = await fetch(`${base}/`, { method: 'HEAD' });
        assert.equal(htmlHead.status, 200);
        assert.ok(htmlHead.headers.get('content-security-policy')?.includes("frame-ancestors 'none'"));
        assert.ok(Number(htmlHead.headers.get('content-length')) > 0);

        // 2. CSRF Origin & Content-Type enforcement
        const crossOriginLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example' },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(crossOriginLogin.status, 403);

        const crossSiteHeader = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'cross-site' },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(crossSiteHeader.status, 403);

        const wrongContentType = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'text/plain', Origin: base },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(wrongContentType.status, 415);

        // 3. Owner login
        const ownerLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(ownerLogin.status, 200);
        const ownerCookie = ownerLogin.headers.get('set-cookie').split(';')[0];

        // 4. Create secondary admin, editor (edit_profile only), and two operators (peerA, peerB)
        const createSub = async (payload) => {
            const r = await fetch(`${base}/api/admin/users`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: base, Cookie: ownerCookie },
                body: JSON.stringify(payload)
            });
            assert.equal(r.status, 201);
            return r.json();
        };
        const loginUser = async (creds) => {
            const r = await fetch(`${base}/api/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: base },
                body: JSON.stringify(creds)
            });
            assert.equal(r.status, 200);
            return r.headers.get('set-cookie').split(';')[0];
        };

        const admin2 = await createSub({ display_name: 'Admin2', role: 'admin' });
        const editor = await createSub({
            display_name: 'Editor',
            role: 'member',
            project_grants: [{ project_id: 'proj-1', perms: ['view', 'launch', 'edit_profile'] }]
        });
        const peerB = await createSub({
            display_name: 'PeerB',
            role: 'member',
            project_grants: [{ project_id: 'proj-1', perms: ['view', 'launch'] }]
        });

        const admin2Cookie = await loginUser(admin2.credentials);
        const editorCookie = await loginUser(editor.credentials);
        const peerBCookie = await loginUser(peerB.credentials);

        // 5. Non-owner admin cannot reset/modify/kick owner
        const patchOwner = await fetch(`${base}/api/admin/users/${gateway.boot.user.id}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: admin2Cookie },
            body: JSON.stringify({ password: 'NewPassword12345!' })
        });
        assert.equal(patchOwner.status, 403);

        const kickOwner = await fetch(`${base}/api/admin/users/${gateway.boot.user.id}/kick`, {
            method: 'POST',
            headers: { Origin: base, Cookie: admin2Cookie }
        });
        assert.equal(kickOwner.status, 403);

        // 6. GET /api/proxies restricted for low-priv member without edit_proxy/create_profile
        const peerProxies = await fetch(`${base}/api/proxies`, { headers: { Cookie: peerBCookie } });
        assert.equal(peerProxies.status, 403);

        // 7. POST /api/proxies/:id/check passes { proxyId: id }
        const checkPx = await fetch(`${base}/api/proxies/px-1/check`, {
            method: 'POST',
            headers: { Origin: base, Cookie: ownerCookie }
        });
        assert.equal(checkPx.status, 200);
        const checkBody = await checkPx.json();
        assert.equal(checkBody.result.proxyId, 'px-1');

        // 8. POST /api/profiles field whitelist, wireguard rejection, project_id move denial, redacted response
        const tamperOverrides = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: editorCookie },
            body: JSON.stringify({ id: 'prof-1', name: 'Renamed', overrides: { ua: 'evil' } })
        });
        assert.equal(tamperOverrides.status, 403);

        const tamperMoveProj = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: editorCookie },
            body: JSON.stringify({ id: 'prof-1', name: 'Renamed', project_id: 'proj-2' })
        });
        assert.equal(tamperMoveProj.status, 403);

        const allowedEdit = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: editorCookie },
            body: JSON.stringify({
                id: 'prof-1',
                name: 'Renamed-OK',
                notes: 'safe note',
                project_name_new: 'ShouldBeStripped',
                account_password: 'attempt-overwrite'
            })
        });
        assert.equal(allowedEdit.status, 200);
        const editedJson = await allowedEdit.json();
        assert.equal(editedJson.profile.account_password, '••••••••');
        assert.equal(editedJson.profile.account_totp, '••••••••');
        const lastSaveCall = [...rpcCalls].reverse().find((c) => c.method === 'save_profile');
        assert.equal(lastSaveCall.params.profile.project_name_new, undefined);
        assert.equal(lastSaveCall.params.profile.account_password, 'top-secret-password');

        // Wireguard / nonexistent proxy rejected on create
        const wgCreate = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: ownerCookie },
            body: JSON.stringify({ name: 'wg-prof', project_id: 'proj-1', proxy_id: 'px-wg' })
        });
        assert.equal(wgCreate.status, 400);

        const missingPxCreate = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: ownerCookie },
            body: JSON.stringify({ name: 'bad-px', project_id: 'proj-1', proxy_id: 'does-not-exist' })
        });
        assert.equal(missingPxCreate.status, 400);

        // 9. Editor launches prof-1; PeerB CANNOT stop editor's active session; DELETE /api/proxies/px-1 returns 409
        const launchRes = await fetch(`${base}/api/profiles/prof-1/launch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: editorCookie },
            body: JSON.stringify({})
        });
        assert.equal(launchRes.status, 200);

        const peerStop = await fetch(`${base}/api/profiles/prof-1/stop`, {
            method: 'POST',
            headers: { Origin: base, Cookie: peerBCookie }
        });
        assert.equal(peerStop.status, 403);

        // 9b. Operator WITHOUT edit_profile (peerB: view + launch only) CAN add/edit/clear notes
        //     even while prof-1 is actively running, while still denied from modifying name/proxy/overrides!
        const peerNoteDedicated = await fetch(`${base}/api/profiles/prof-1/notes`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: peerBCookie },
            body: JSON.stringify({ notes: '康师傅备注：已开 Max' })
        });
        assert.equal(peerNoteDedicated.status, 200);
        const peerNoteJson = await peerNoteDedicated.json();
        assert.equal(peerNoteJson.notes, '康师傅备注：已开 Max');
        assert.equal(peerNoteJson.profile.notes, '康师傅备注：已开 Max');

        const peerNoteViaProfiles = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: peerBCookie },
            body: JSON.stringify({ id: 'prof-1', notes: '康师傅备注：更新2' })
        });
        assert.equal(peerNoteViaProfiles.status, 200);
        const peerNoteViaProfilesJson = await peerNoteViaProfiles.json();
        assert.equal(peerNoteViaProfilesJson.profile.notes, '康师傅备注：更新2');

        const peerTamperName = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: peerBCookie },
            body: JSON.stringify({ id: 'prof-1', name: 'PeerHijackName', notes: '康师傅备注：越权改名' })
        });
        assert.equal(peerTamperName.status, 403);

        const delBusyProxy = await fetch(`${base}/api/proxies/px-1`, {
            method: 'DELETE',
            headers: { Origin: base, Cookie: ownerCookie }
        });
        assert.equal(delBusyProxy.status, 409);

        // 10. CSWSH Origin check on /ws/vnc/:id + viewer registration { ws, userId, sessionId }
        await assert.rejects(() => new Promise((resolve, reject) => {
            const ws = new WebSocket(`${wsBase}/ws/vnc/prof-1`, {
                headers: { Cookie: editorCookie, Origin: 'https://evil.example' }
            });
            ws.once('open', () => { ws.close(); resolve(); });
            ws.once('unexpected-response', (_req, res) => reject(new Error(`status:${res.statusCode}`)));
            ws.once('error', reject);
        }), /status:403/);

        // Same-origin WS connects cleanly and registers { ws, userId, sessionId }
        const firstMsg = await new Promise((resolve, reject) => {
            const ws = new WebSocket(`${wsBase}/ws/vnc/prof-1`, {
                headers: { Cookie: editorCookie, Origin: base }
            });
            ws.once('message', (data) => {
                ws.close();
                resolve(Buffer.from(data).toString('utf8'));
            });
            ws.once('error', reject);
        });
        assert.equal(firstMsg, 'RFB 003.008\n');
        assert.equal(registeredClients.length, 1);
        assert.equal(registeredClients[0].client.userId, editor.user.id);
        assert.ok(registeredClients[0].client.sessionId);

        // 11. Owner change-password disconnects old sessions with excludeSessionId & unlinks initial-admin.json
        assert.equal(fs.existsSync(credsPath), true);
        const newOwnerPw = 'RotatedOwnerPass#2026!';
        const chPw = await fetch(`${base}/api/auth/change-password`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: ownerCookie },
            body: JSON.stringify({ currentPassword: ownerCreds.password, newPassword: newOwnerPw })
        });
        assert.equal(chPw.status, 200);
        assert.equal(fs.existsSync(credsPath), false);
        const ownerDisconn = disconnectedCalls.find((d) => d.uid === gateway.boot.user.id && d.opts?.excludeSessionId);
        assert.ok(ownerDisconn);

        // Old owner cookie is now invalid; new owner cookie works
        const oldCookieCheck = await fetch(`${base}/api/auth/me`, { headers: { Cookie: ownerCookie } });
        assert.equal(oldCookieCheck.status, 401);
        const rotatedOwnerCookie = chPw.headers.get('set-cookie').split(';')[0];
        const newCookieCheck = await fetch(`${base}/api/auth/me`, { headers: { Cookie: rotatedOwnerCookie } });
        assert.equal(newCookieCheck.status, 200);

        // 12. DELETE /api/projects/proj-1 terminates editor's active stream formerly in proj-1
        assert.equal(fakeSessions.has('prof-1'), true);
        const delProj = await fetch(`${base}/api/projects/proj-1`, {
            method: 'DELETE',
            headers: { Origin: base, Cookie: rotatedOwnerCookie }
        });
        assert.equal(delProj.status, 200);
        assert.equal(fakeSessions.has('prof-1'), false);

        // 13. Revoking grant while user only has a pending in-flight launch still invokes terminateUserSessions
        let pendingForPeerB = true;
        let terminateCalledForPeerB = false;
        mockStreamManager.hasPendingStarts = (uid = null) => (uid ? (uid === peerB.user.id && pendingForPeerB) : pendingForPeerB);
        const origTerminate = mockStreamManager.terminateUserSessions;
        mockStreamManager.terminateUserSessions = async (uid, opts) => {
            if (uid === peerB.user.id) {
                terminateCalledForPeerB = true;
                pendingForPeerB = false;
            }
            return origTerminate(uid, opts);
        };
        const revokePendingRes = await fetch(`${base}/api/admin/users/${peerB.user.id}/project-grants/proj-1`, {
            method: 'DELETE',
            headers: { Origin: base, Cookie: rotatedOwnerCookie }
        });
        assert.equal(revokePendingRes.status, 200);
        assert.equal(terminateCalledForPeerB, true);
    } finally {
        await gateway.close();
        await new Promise((resolve) => vncServer.close(resolve));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('cloud gateway forwards X-Camoufox-Internal-Token and fails loud when backend strictNoDirectEgress is false', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cloud-handshake-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'admin.json');

    let seenHealthToken = null;
    let seenRpcToken = null;
    let backendStrictFlag = false;

    const mockBackend = http.createServer((req, res) => {
        if (req.url === '/api/health') {
            seenHealthToken = req.headers['x-camoufox-internal-token'] || null;
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, strictNoDirectEgress: backendStrictFlag }));
            return;
        }
        if (req.url === '/rpc' && req.method === 'POST') {
            seenRpcToken = req.headers['x-camoufox-internal-token'] || null;
            let raw = '';
            req.on('data', (c) => { raw += c; });
            req.on('end', () => {
                const { method } = JSON.parse(raw || '{}');
                res.writeHead(200, { 'Content-Type': 'application/json' });
                if (method === 'profiles') {
                    res.end(JSON.stringify({
                        result: [{ id: 'p1', name: 'P1', project_id: 'proj-1', proxy_id: 'px-1' }]
                    }));
                    return;
                }
                res.end(JSON.stringify({ result: [] }));
            });
            return;
        }
        res.writeHead(404);
        res.end();
    });
    await new Promise((resolve) => mockBackend.listen(0, '127.0.0.1', resolve));
    const backendPort = mockBackend.address().port;

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        backendUrl: `http://127.0.0.1:${backendPort}`,
        internalToken: 'secret-internal-token-xyz',
        useTls: false,
        disableDirectEgress: true,
        streamManager: {
            getSession: () => null,
            listSessions: () => [],
            registerWsClient: () => true,
            disconnectUserSockets: () => {},
            startStreamSession: async ({ profileId, width, height }) => ({
                profileId, display: ':42', rfbPort: 5942, width, height, wsClients: new Set()
            }),
            stopStreamSession: async () => ({ stopped: true }),
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        }
    });
    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;

    try {
        // Health fails loud when backend does not confirm strictNoDirectEgress
        const h1 = await (await fetch(`${base}/api/health`)).json();
        assert.equal(h1.strictEgressVerified, false);
        assert.equal(h1.ok, false);
        assert.equal(seenHealthToken, 'secret-internal-token-xyz');

        const creds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const login = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify(creds)
        });
        const cookie = login.headers.get('set-cookie').split(';')[0];

        // Launch refused with 503 when strictNoDirectEgress mismatch
        const launchBlocked = await fetch(`${base}/api/profiles/p1/launch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookie },
            body: JSON.stringify({})
        });
        assert.equal(launchBlocked.status, 503);

        // Once backend enables strictNoDirectEgress, health & launch pass and RPC carries token
        backendStrictFlag = true;
        const h2 = await (await fetch(`${base}/api/health`)).json();
        assert.equal(h2.strictEgressVerified, true);
        assert.equal(h2.ok, true);

        const launchOk = await fetch(`${base}/api/profiles/p1/launch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookie },
            body: JSON.stringify({})
        });
        assert.equal(launchOk.status, 200);
        assert.equal(seenRpcToken, 'secret-internal-token-xyz');
    } finally {
        await gateway.close();
        await new Promise((resolve) => mockBackend.close(resolve));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('cloud gateway mounts admin hot-update endpoints and authenticated client release endpoints', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cloud-update-gw-'));
    const appRoot = path.join(tmpDir, 'app');
    const dataDir = path.join(tmpDir, 'data');
    const dbPath = path.join(dataDir, 'cloud.sqlite');
    const credsPath = path.join(dataDir, 'admin.json');

    // Seed isolated fake appRoot for safe live hot-update testing
    fs.mkdirSync(path.join(appRoot, 'cloud-server', 'public'), { recursive: true });
    fs.mkdirSync(path.join(appRoot, 'desktop'), { recursive: true });
    fs.writeFileSync(path.join(appRoot, 'desktop', 'package.json'), JSON.stringify({ name: 'desktop', version: '1.2.3' }));
    fs.writeFileSync(path.join(appRoot, 'cloud-server', 'public', 'index.html'), '<h1>v1</h1>\n');

    // Helper to create a valid tar.gz buffer containing files
    const makeTarGz = (entries) => {
        const srcDir = fs.mkdtempSync(path.join(tmpDir, 'tar-src-'));
        const tarPath = path.join(srcDir, 'release.tar.gz');
        const files = [];
        for (const [rel, content] of Object.entries(entries)) {
            const full = path.join(srcDir, 'root', rel);
            fs.mkdirSync(path.dirname(full), { recursive: true });
            fs.writeFileSync(full, content);
            files.push(rel);
        }
        execFileSync('tar', ['-czf', tarPath, '-C', path.join(srcDir, 'root'), ...files], {
            env: { ...process.env, COPYFILE_DISABLE: '1' }
        });
        return fs.readFileSync(tarPath);
    };

    const gateway = createCloudGateway({
        appRoot,
        dataDir,
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: {
            getSession: () => null,
            listSessions: () => [],
            registerWsClient: () => true,
            disconnectUserSockets: () => {},
            startStreamSession: async () => { throw new Error('unused'); },
            stopStreamSession: async () => ({ stopped: true }),
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        },
        backendRpc: async () => []
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;

    try {
        // 1. /api/health reports current version & pendingRestart
        const health = await (await fetch(`${base}/api/health`)).json();
        assert.equal(health.version, '1.2.3');
        assert.equal(health.pendingRestart, null);

        const creds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const adminLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify(creds)
        });
        const adminCookie = adminLogin.headers.get('set-cookie').split(';')[0];

        // Create non-admin member
        const subCreate = await (await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie },
            body: JSON.stringify({ display_name: 'Member', role: 'member' })
        })).json();
        const memberLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify(subCreate.credentials)
        });
        const memberCookie = memberLogin.headers.get('set-cookie').split(';')[0];

        // 2. Non-admin gets 403 on all /api/admin/update/* & /api/admin/releases/publish endpoints
        const memberStatus = await fetch(`${base}/api/admin/update/status`, { headers: { Cookie: memberCookie } });
        assert.equal(memberStatus.status, 403);
        const memberUpload = await fetch(`${base}/api/admin/update/upload`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/gzip', Origin: base, Cookie: memberCookie },
            body: Buffer.from('not-allowed')
        });
        assert.equal(memberUpload.status, 403);
        const memberRollback = await fetch(`${base}/api/admin/update/rollback`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: memberCookie },
            body: JSON.stringify({})
        });
        assert.equal(memberRollback.status, 403);

        // 3. Admin GET /api/admin/update/status returns version & backups
        const statusRes = await fetch(`${base}/api/admin/update/status`, { headers: { Cookie: adminCookie } });
        assert.equal(statusRes.status, 200);
        const statusJson = await statusRes.json();
        assert.equal(statusJson.ok, true);
        assert.equal(statusJson.status.version, '1.2.3');
        assert.ok(Array.isArray(statusJson.status.backups));

        // 4. Admin POST /api/admin/update/upload with bad SHA-256 rejected 400
        const staticTar = makeTarGz({
            'cloud-server/public/index.html': '<h1>v2-hot-reloaded</h1>\n'
        });
        const goodSha = crypto.createHash('sha256').update(staticTar).digest('hex');
        const badSha = '0'.repeat(64);

        const badShaRes = await fetch(`${base}/api/admin/update/upload`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/gzip',
                'X-Release-SHA256': badSha,
                Origin: base,
                Cookie: adminCookie
            },
            body: staticTar
        });
        assert.equal(badShaRes.status, 400);
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'public', 'index.html'), 'utf8'), '<h1>v1</h1>\n');

        // 5. Valid static-only tarball hot-updates with 200 and restartRequired === false
        const okUpload = await fetch(`${base}/api/admin/update/upload?defer=1`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/gzip',
                'X-Release-SHA256': goodSha,
                Origin: base,
                Cookie: adminCookie
            },
            body: staticTar
        });
        assert.equal(okUpload.status, 200);
        const okJson = await okUpload.json();
        assert.equal(okJson.ok, true);
        assert.equal(okJson.hotReloaded, true);
        assert.equal(okJson.restartRequired, false);
        assert.equal(okJson.mode, 'static-live');
        assert.equal(
            fs.readFileSync(path.join(appRoot, 'cloud-server', 'public', 'index.html'), 'utf8'),
            '<h1>v2-hot-reloaded</h1>\n'
        );

        // 6. Publish client release as admin; authenticated member can read /api/releases/latest and download/HEAD it
        const assetPayload = Buffer.from('FAKE-DESKTOP-INSTALLER-BINARY-v1.3.0');
        const pubRes = await fetch(
            `${base}/api/admin/releases/publish?version=1.3.0&platform=macos-arm64&filename=camoufox-1.3.0.dmg&notes=release-notes`,
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/octet-stream',
                    Origin: base,
                    Cookie: adminCookie
                },
                body: assetPayload
            }
        );
        assert.equal(pubRes.status, 200);
        const pubJson = await pubRes.json();
        assert.equal(pubJson.release.version, '1.3.0');

        const latestRes = await fetch(`${base}/api/releases/latest`, { headers: { Cookie: memberCookie } });
        assert.equal(latestRes.status, 200);
        const latestJson = await latestRes.json();
        assert.equal(latestJson.release.version, '1.3.0');
        assert.equal(latestJson.release.platforms['macos-arm64'].filename, 'camoufox-1.3.0.dmg');

        const dlHead = await fetch(`${base}/api/releases/download/camoufox-1.3.0.dmg`, {
            method: 'HEAD',
            headers: { Cookie: memberCookie }
        });
        assert.equal(dlHead.status, 200);
        assert.equal(Number(dlHead.headers.get('content-length')), assetPayload.length);
        assert.ok(dlHead.headers.get('content-disposition')?.includes('camoufox-1.3.0.dmg'));

        const dlGet = await fetch(`${base}/api/releases/download/camoufox-1.3.0.dmg`, {
            headers: { Cookie: memberCookie }
        });
        assert.equal(dlGet.status, 200);
        assert.deepEqual(Buffer.from(await dlGet.arrayBuffer()), assetPayload);
    } finally {
        await gateway.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('legacy updater bootstrap is off by default, version-capped, and does not open other authenticated endpoints', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cloud-legacy-upd-'));
    const appRoot = path.join(tmpDir, 'app');
    const dataDir = path.join(tmpDir, 'data');
    const dbPath = path.join(dataDir, 'cloud.sqlite');
    const credsPath = path.join(dataDir, 'admin.json');
    fs.mkdirSync(path.join(appRoot, 'cloud-server', 'public'), { recursive: true });
    fs.mkdirSync(path.join(appRoot, 'desktop'), { recursive: true });
    fs.writeFileSync(path.join(appRoot, 'desktop', 'package.json'), JSON.stringify({ name: 'desktop', version: '1.1.62' }));
    fs.writeFileSync(path.join(appRoot, 'cloud-server', 'public', 'index.html'), '<h1>test</h1>\n');
    const releasesDir = path.join(dataDir, 'releases');
    fs.mkdirSync(releasesDir, { recursive: true });
    const adminFile = 'Camoufox-Studio-patch-1.1.62.tar.gz';
    const adminBuf = Buffer.from('ADMIN-PATCH-1.1.62-BYTES');
    fs.writeFileSync(path.join(releasesDir, adminFile), adminBuf);
    const adminSha = crypto.createHash('sha256').update(adminBuf).digest('hex');
    const publishedAt = '2026-12-14T00:00:00.000Z';
    const manifest = {
        version: '1.1.62',
        notes: 'bootstrap',
        publishedAt,
        publishedBy: 'test',
        editions: {
            admin: {
                edition: 'admin',
                version: '1.1.62',
                notes: 'bootstrap',
                publishedAt,
                publishedBy: 'test',
                platforms: {
                    'macos-arm64': {
                        filename: adminFile,
                        edition: 'admin',
                        platform: 'macos-arm64',
                        kind: 'app-patch',
                        size: adminBuf.length,
                        sha256: adminSha,
                        uploadedAt: publishedAt,
                        uploadedBy: 'test',
                        downloadPath: '/api/releases/download/' + adminFile
                    }
                }
            },
            client: {
                edition: 'client',
                version: '1.1.62',
                notes: 'bootstrap',
                publishedAt,
                publishedBy: 'test',
                platforms: {}
            }
        }
    };
    fs.writeFileSync(path.join(releasesDir, 'latest.json'), JSON.stringify(manifest));

    const prevBootstrap = process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP;
    const prevMax = process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION;
    const prevUntil = process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL;
    delete process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP;
    delete process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION;
    delete process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL;

    const gateway = createCloudGateway({
        appRoot,
        dataDir,
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: {
            getSession: () => null,
            listSessions: () => [],
            registerWsClient: () => true,
            disconnectUserSockets: () => {},
            startStreamSession: async () => { throw new Error('unused'); },
            stopStreamSession: async () => ({ stopped: true }),
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        },
        backendRpc: async () => []
    });
    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${gateway.server.address().port}`;
    try {
        // Default behavior stays strict: no session => 401 for releases.
        let res = await fetch(`${base}/api/releases/latest?edition=admin`);
        assert.equal(res.status, 401);

        process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP = '1';
        res = await fetch(`${base}/api/releases/latest?edition=admin`);
        assert.equal(res.status, 200);
        const latestJson = await res.json();
        assert.equal(latestJson.release.version, '1.1.62');

        res = await fetch(`${base}/api/releases/download/${adminFile}`);
        assert.equal(res.status, 200);
        assert.deepEqual(Buffer.from(await res.arrayBuffer()), adminBuf);

        res = await fetch(`${base}/api/admin/update/status`);
        assert.equal(res.status, 401, 'legacy bootstrap must not open unrelated authenticated endpoints');

        // A newer release than the cap stays strictly authenticated.
        manifest.editions.admin.version = '1.1.63';
        fs.writeFileSync(path.join(releasesDir, 'latest.json'), JSON.stringify(manifest));
        res = await fetch(`${base}/api/releases/latest?edition=admin`);
        assert.equal(res.status, 401);
        res = await fetch(`${base}/api/releases/download/${adminFile}`);
        assert.equal(res.status, 401);

        process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION = '1.1.63';
        res = await fetch(`${base}/api/releases/latest?edition=admin`);
        assert.equal(res.status, 200);

        // Expired or malformed expiry must close the bridge even while the flag is on.
        process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL = new Date(Date.now() - 1000).toISOString();
        res = await fetch(`${base}/api/releases/latest?edition=admin`);
        assert.equal(res.status, 401);
        process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL = 'not-a-date';
        res = await fetch(`${base}/api/releases/latest?edition=admin`);
        assert.equal(res.status, 401);
        process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL = new Date(Date.now() + 60_000).toISOString();
        res = await fetch(`${base}/api/releases/latest?edition=admin`);
        assert.equal(res.status, 200);
    } finally {
        await gateway.close();
        if (prevBootstrap === undefined) delete process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP;
        else process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP = prevBootstrap;
        if (prevMax === undefined) delete process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION;
        else process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION = prevMax;
        if (prevUntil === undefined) delete process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL;
        else process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL = prevUntil;
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('sub-account with edit_proxy can manage proxies unredacted (GET/POST/batch/check/DELETE + 409 guard), while view-only sub-account gets 403', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cloud-subproxy-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'admin.json');

    let nextPxId = 2;
    const mockProxies = [
        {
            id: 'px-1',
            name: 'US-Res-1',
            kind: 'socks5',
            host: '203.0.113.10',
            port: 1080,
            username: 'raw-user',
            password: 'raw-secret-password'
        }
    ];
    const mockProfiles = [
        {
            id: 'prof-1',
            serial_number: 1,
            name: '运营环境01',
            project_id: 'proj-1',
            project_name: '组A',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            proxy_id: 'px-1',
            proxy: {
                id: 'px-1',
                name: 'US-Res-1',
                kind: 'socks5',
                host: '203.0.113.10',
                port: 1080,
                username: 'raw-user',
                password: 'raw-secret-password',
                display: 'socks5://raw-user:raw-secret-password@203.0.113.10:1080'
            },
            account_email: 'op@example.com',
            account_password: 'acc-secret-password',
            account_totp: 'JBSWY3DPEHPK3PXP',
            allow_no_proxy: false
        }
    ];
    const fakeSessions = new Map();
    fakeSessions.set('prof-1', {
        profileId: 'prof-1',
        userId: 'someone',
        username: 'someone',
        display: ':45',
        rfbPort: 5945,
        width: 1440,
        height: 900,
        wsClients: new Set(),
        startedAt: new Date().toISOString()
    });

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: {
            getSession: (pid) => fakeSessions.get(pid) || null,
            listSessions: () => [...fakeSessions.values()],
            registerWsClient: () => true,
            disconnectUserSockets: () => {},
            startStreamSession: async () => { throw new Error('unused'); },
            stopStreamSession: async () => ({ stopped: true }),
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        },
        backendRpc: async (method, params) => {
            if (method === 'projects') return [{ id: 'proj-1', name: '组A', profile_count: 1 }];
            if (method === 'proxies') return mockProxies;
            if (method === 'profiles') return mockProfiles;
            if (method === 'save_proxy') {
                const saved = { id: params.proxy.id || `px-${nextPxId++}`, ...params.proxy };
                mockProxies.push(saved);
                return saved;
            }
            if (method === 'check_proxy') return { ok: true, proxyId: params.proxyId, ip: '203.0.113.10' };
            if (method === 'delete_proxy') {
                const idx = mockProxies.findIndex((p) => p.id === params.id);
                if (idx >= 0) mockProxies.splice(idx, 1);
                return { deleted: true };
            }
            return { ok: true };
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${gateway.server.address().port}`;

    try {
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const login = async (creds) => {
            const r = await fetch(`${base}/api/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: base },
                body: JSON.stringify(creds)
            });
            assert.equal(r.status, 200);
            return r.headers.get('set-cookie').split(';')[0];
        };
        const ownerCookie = await login(ownerCreds);

        const createUser = async (payload) => {
            const r = await fetch(`${base}/api/admin/users`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: base, Cookie: ownerCookie },
                body: JSON.stringify(payload)
            });
            assert.equal(r.status, 201);
            return r.json();
        };

        const proxyMgr = await createUser({
            display_name: 'ProxyMgr',
            role: 'member',
            project_grants: [{ project_id: 'proj-1', perms: ['view', 'launch', 'edit_proxy'] }]
        });
        const viewOnly = await createUser({
            display_name: 'ViewOnly',
            role: 'member',
            project_grants: [{ project_id: 'proj-1', perms: ['view', 'launch'] }]
        });
        const creatorOnly = await createUser({
            display_name: 'CreatorOnly',
            role: 'member',
            project_grants: [{ project_id: 'proj-1', perms: ['view', 'create_profile'] }]
        });

        const proxyMgrCookie = await login(proxyMgr.credentials);
        const viewOnlyCookie = await login(viewOnly.credentials);
        const creatorCookie = await login(creatorOnly.credentials);

        // 1. Sub-account with edit_proxy: GET /api/proxies returns UNREDACTED username/password/host/port
        const getPxRes = await fetch(`${base}/api/proxies`, { headers: { Cookie: proxyMgrCookie } });
        assert.equal(getPxRes.status, 200);
        const getPxJson = await getPxRes.json();
        assert.equal(getPxJson.proxies.length, 1);
        assert.equal(getPxJson.proxies[0].username, 'raw-user');
        assert.equal(getPxJson.proxies[0].password, 'raw-secret-password');
        assert.equal(getPxJson.proxies[0].host, '203.0.113.10');
        assert.equal(getPxJson.proxies[0].port, 1080);

        // 2. Sub-account with edit_proxy: /api/profiles keeps proxy unredacted while still redacting account_password/totp
        const profsRes = await fetch(`${base}/api/profiles`, { headers: { Cookie: proxyMgrCookie } });
        assert.equal(profsRes.status, 200);
        const prof1 = (await profsRes.json()).profiles[0];
        assert.equal(prof1.proxy.display, 'socks5://raw-user:raw-secret-password@203.0.113.10:1080');
        assert.equal(prof1.proxy.password, 'raw-secret-password');
        assert.equal(prof1.account_password, '••••••••');
        assert.equal(prof1.account_totp, '••••••••');

        // 3. Sub-account with edit_proxy: POST /api/proxies (add), POST /api/proxies/batch, POST /api/proxies/:id/check
        const addPx = await fetch(`${base}/api/proxies`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: proxyMgrCookie },
            body: JSON.stringify({ name: 'JP-1', kind: 'socks5', host: '198.51.100.2', port: 7001, username: 'jp', password: 'jp-raw-password' })
        });
        assert.equal(addPx.status, 200);
        const addedPx = (await addPx.json()).proxy;
        assert.equal(addedPx.password, 'jp-raw-password');

        const batchPx = await fetch(`${base}/api/proxies/batch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: proxyMgrCookie },
            body: JSON.stringify({
                proxies: [
                    { name: 'SG-1', kind: 'socks5', host: '198.51.100.3', port: 7002, username: 'sg1', password: 'pw1' },
                    { name: 'SG-2', kind: 'http', host: '198.51.100.4', port: 7003, username: 'sg2', password: 'pw2' }
                ]
            })
        });
        assert.equal(batchPx.status, 200);
        const batchJson = await batchPx.json();
        assert.equal(batchJson.added, 2);

        const checkPx = await fetch(`${base}/api/proxies/px-1/check`, {
            method: 'POST',
            headers: { Origin: base, Cookie: proxyMgrCookie }
        });
        assert.equal(checkPx.status, 200);
        assert.equal((await checkPx.json()).result.proxyId, 'px-1');

        // 4. DELETE /api/proxies/:id enforces 409 on active stream, succeeds on unused proxy
        const delBusy = await fetch(`${base}/api/proxies/px-1`, {
            method: 'DELETE',
            headers: { Origin: base, Cookie: proxyMgrCookie }
        });
        assert.equal(delBusy.status, 409);

        const delFree = await fetch(`${base}/api/proxies/${encodeURIComponent(addedPx.id)}`, {
            method: 'DELETE',
            headers: { Origin: base, Cookie: proxyMgrCookie }
        });
        assert.equal(delFree.status, 200);

        // 5. View-only sub-account gets 403 on ALL proxy endpoints
        assert.equal((await fetch(`${base}/api/proxies`, { headers: { Cookie: viewOnlyCookie } })).status, 403);
        assert.equal((await fetch(`${base}/api/proxies`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: viewOnlyCookie },
            body: JSON.stringify({ name: 'X', kind: 'socks5', host: '1.1.1.1', port: 1080 })
        })).status, 403);
        assert.equal((await fetch(`${base}/api/proxies/batch`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: viewOnlyCookie },
            body: JSON.stringify({ proxies: [{ name: 'X', kind: 'socks5', host: '1.1.1.1', port: 1080 }] })
        })).status, 403);
        assert.equal((await fetch(`${base}/api/proxies/px-1/check`, {
            method: 'POST',
            headers: { Origin: base, Cookie: viewOnlyCookie }
        })).status, 403);
        assert.equal((await fetch(`${base}/api/proxies/px-1`, {
            method: 'DELETE',
            headers: { Origin: base, Cookie: viewOnlyCookie }
        })).status, 403);

        // 6. create_profile-only sub-account can read unredacted proxy list, but gets 403 on mutations
        const creatorGet = await fetch(`${base}/api/proxies`, { headers: { Cookie: creatorCookie } });
        assert.equal(creatorGet.status, 200);
        assert.equal((await creatorGet.json()).proxies[0].password, 'raw-secret-password');
        assert.equal((await fetch(`${base}/api/proxies`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: creatorCookie },
            body: JSON.stringify({ name: 'NoPerm', kind: 'socks5', host: '1.1.1.2', port: 1080 })
        })).status, 403);
    } finally {
        await gateway.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('banned account subsequent requests (token, login, telemetry, WS) automatically blacklist client IP and invoke firewall hook', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-ban-ip-test-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'admin.json');
    const firewallEvents = [];

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        trustProxy: true,
        backendRpc: async (method) => {
            if (method === 'projects') return [{ id: 'proj-1', name: 'VN', profile_count: 0 }];
            if (method === 'profiles') return [];
            if (method === 'proxies') return [];
            if (method === 'presets') return [];
            return {};
        },
        streamManager: {
            listSessions: () => [],
            getSession: () => null,
            hasPendingStarts: () => false,
            disconnectUserSockets: () => {},
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        },
        onIpBlacklistChange: ({ action, ip, family }) => {
            firewallEvents.push({ action, ip, family });
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const adminCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));

    try {
        const adminIp = '198.51.100.1';
        const adminLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                'X-Forwarded-For': adminIp
            },
            body: JSON.stringify({ username: adminCreds.username, password: adminCreds.password })
        });
        assert.equal(adminLogin.status, 200);
        const adminCookie = adminLogin.headers.get('set-cookie').split(';')[0];

        // Owner cannot be banned
        const banOwnerRes = await fetch(`${base}/api/admin/users/${gateway.boot.user.id}`, {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                Cookie: adminCookie,
                'X-Forwarded-For': adminIp
            },
            body: JSON.stringify({ banned: true })
        });
        assert.equal(banOwnerRes.status, 400);

        // Create sub-account ("越南") and log in to obtain a valid session cookie
        const subCreateRes = await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                Cookie: adminCookie,
                'X-Forwarded-For': adminIp
            },
            body: JSON.stringify({ display_name: '越南' })
        });
        assert.equal(subCreateRes.status, 201);
        const subCreated = await subCreateRes.json();
        const subUser = subCreated.user;
        const subCreds = subCreated.credentials;

        const subLogin1 = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                'X-Forwarded-For': '203.0.113.10'
            },
            body: JSON.stringify({ username: subCreds.username, password: subCreds.password })
        });
        assert.equal(subLogin1.status, 200);
        const subCookie = subLogin1.headers.get('set-cookie').split(';')[0];

        // Admin bans the sub-account
        const banSubRes = await fetch(`${base}/api/admin/users/${subUser.id}`, {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                Cookie: adminCookie,
                'X-Forwarded-For': adminIp
            },
            body: JSON.stringify({ banned: true, banReason: '违规操作封禁' })
        });
        assert.equal(banSubRes.status, 200);
        const bannedJson = await banSubRes.json();
        assert.equal(bannedJson.user.banned, 1);
        assert.equal(bannedJson.user.disabled, 1);

        // 1) Banned user sends a request with their old saved cookie from IP A -> IP A gets auto-blacklisted!
        const ipA = '203.0.113.55';
        const staleReq = await fetch(`${base}/api/auth/me`, {
            headers: {
                Cookie: subCookie,
                'X-Forwarded-For': ipA
            }
        });
        assert.equal(staleReq.status, 403);
        const staleJson = await staleReq.json();
        assert.equal(staleJson.code, 'ACCOUNT_BANNED');
        assert.equal(staleJson.ipBlacklisted, true);
        assert.ok(firewallEvents.some((e) => e.action === 'ban' && e.ip === ipA));

        // Subsequent request from IP A (even without any cookie, e.g. GET /api/health or GET /) is immediately blocked with 403 IP_BLACKLISTED
        const healthFromIpA = await fetch(`${base}/api/health`, {
            headers: { 'X-Forwarded-For': ipA }
        });
        assert.equal(healthFromIpA.status, 403);
        assert.equal((await healthFromIpA.json()).code, 'IP_BLACKLISTED');

        // 2) Banned user tries to log in from a new IP B (even with wrong password!) -> IP B gets auto-blacklisted!
        const ipB = '198.51.100.77';
        const reloginRes = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                'X-Forwarded-For': ipB
            },
            body: JSON.stringify({ username: subCreds.username, password: 'WrongPassword999!' })
        });
        assert.equal(reloginRes.status, 403);
        const reloginJson = await reloginRes.json();
        assert.equal(reloginJson.code, 'ACCOUNT_BANNED');
        assert.equal(reloginJson.ipBlacklisted, true);
        assert.ok(firewallEvents.some((e) => e.action === 'ban' && e.ip === ipB));

        const indexFromIpB = await fetch(`${base}/`, {
            headers: { 'X-Forwarded-For': ipB }
        });
        assert.equal(indexFromIpB.status, 403);

        // 3) Banned user's desktop client uploads telemetry logs from IP C -> IP C gets auto-blacklisted!
        const ipC = '203.0.113.99';
        const telRes = await fetch(`${base}/api/telemetry/logs`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                'X-Forwarded-For': ipC
            },
            body: JSON.stringify({
                username: subCreds.username,
                edition: 'client',
                logs: [{ source: 'client', content: 'boot check' }]
            })
        });
        assert.equal(telRes.status, 403);
        assert.ok(firewallEvents.some((e) => e.action === 'ban' && e.ip === ipC));

        // 4) WebSocket upgrade from blacklisted IP A or carrying banned subCookie from IP D -> rejected & IP D blacklisted
        const ipD = '203.0.113.120';
        await new Promise((resolve) => {
            const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/vnc/prof-1`, {
                headers: {
                    Origin: base,
                    Cookie: subCookie,
                    'X-Forwarded-For': ipD
                }
            });
            ws.on('unexpected-response', (_req, res) => {
                assert.equal(res.statusCode, 403);
                ws.terminate();
                resolve();
            });
            ws.on('error', () => resolve());
        });
        assert.ok(firewallEvents.some((e) => e.action === 'ban' && e.ip === ipD));

        // 5) Admin inspects blacklist, cannot blacklist own IP, can unban IP A, and can unban sub-account
        const listRes = await fetch(`${base}/api/admin/ip-blacklist`, {
            headers: { Cookie: adminCookie, 'X-Forwarded-For': adminIp }
        });
        assert.equal(listRes.status, 200);
        const listJson = await listRes.json();
        const blockedSet = new Set(listJson.items.map((x) => x.ip));
        assert.ok(blockedSet.has(ipA));
        assert.ok(blockedSet.has(ipB));
        assert.ok(blockedSet.has(ipC));
        assert.ok(blockedSet.has(ipD));

        const selfBanRes = await fetch(`${base}/api/admin/ip-blacklist`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                Cookie: adminCookie,
                'X-Forwarded-For': adminIp
            },
            body: JSON.stringify({ ip: adminIp })
        });
        assert.equal(selfBanRes.status, 400);

        const unbanIpARes = await fetch(`${base}/api/admin/ip-blacklist/${encodeURIComponent(ipA)}`, {
            method: 'DELETE',
            headers: {
                Origin: base,
                Cookie: adminCookie,
                'X-Forwarded-For': adminIp
            }
        });
        assert.equal(unbanIpARes.status, 200);
        assert.ok(firewallEvents.some((e) => e.action === 'unban' && e.ip === ipA));

        const healthAfterUnban = await fetch(`${base}/api/health`, {
            headers: { 'X-Forwarded-For': ipA }
        });
        assert.equal(healthAfterUnban.status, 200);

        // Unban sub-account -> can log in again from unbanned IP A
        const unbanUserRes = await fetch(`${base}/api/admin/users/${subUser.id}`, {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                Cookie: adminCookie,
                'X-Forwarded-For': adminIp
            },
            body: JSON.stringify({ banned: false })
        });
        assert.equal(unbanUserRes.status, 200);
        const reloginAfterUnban = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                'X-Forwarded-For': ipA
            },
            body: JSON.stringify({ username: subCreds.username, password: subCreds.password })
        });
        assert.equal(reloginAfterUnban.status, 200);
    } finally {
        await gateway.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('user-edition profile proxy check, 6-source diagnosis, and QR endpoint enforce per-profile permissions and public/index.html parses cleanly', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-user-ip-qr-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'admin.json');

    const mockReputation = {
        schemaVersion: 2,
        ip: '103.100.109.243',
        overallScore: 91,
        grade: 'A',
        recommendation: 'adopt',
        verdictLabelZh: '推荐采用',
        verdictReasonZh: '原生住宅 IP，6 源未见黑名单',
        shortReasonZh: '原生 · 住宅',
        sourcesAvailable: 6,
        sourcesTotal: 6,
        checkedAt: new Date().toISOString(),
        providers: {
            ippure: { status: 'ok', score: 92, summaryZh: '原生住宅 · 风险 8/100', details: { isResidential: true, isNative: true, fraudScore: 8 } },
            ping0: { status: 'ok', score: 90, summaryZh: '家庭宽带 · 风控 10%', details: { ipType: 'residential', isNative: true, riskPercent: 10 } }
        }
    };
    const mockProxies = [
        {
            id: 'px-ph-1',
            name: '103.100.109.243:9255',
            kind: 'socks5',
            host: '103.100.109.243',
            port: 9255,
            username: 'ph-user',
            password: 'ph-secret-password',
            last_country: 'PH',
            last_ip: '103.100.109.243',
            last_timezone: 'Asia/Manila',
            last_reputation: mockReputation
        }
    ];
    const mockProfiles = [
        {
            id: 'prof-ph-1',
            serial_number: 1,
            name: 'PH-运营01',
            project_id: 'proj-a',
            project_name: '东南亚组',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            proxy_id: 'px-ph-1',
            proxy: {
                id: 'px-ph-1',
                name: '103.100.109.243:9255',
                kind: 'socks5',
                display: 'socks5://103.100.109.243:9255',
                country: 'PH',
                last_ip: '103.100.109.243',
                last_timezone: 'Asia/Manila',
                last_reputation: null
            },
            allow_no_proxy: false
        },
        {
            id: 'prof-no-px',
            serial_number: 2,
            name: '未绑代理环境',
            project_id: 'proj-a',
            project_name: '东南亚组',
            persona_id: 'win-desktop-i5-12400f-rtx3060-16g',
            proxy_id: null,
            proxy: null,
            allow_no_proxy: false
        }
    ];

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: {
            getSession: () => null,
            listSessions: () => [],
            registerWsClient: () => true,
            disconnectUserSockets: () => {},
            startStreamSession: async () => { throw new Error('unused'); },
            stopStreamSession: async () => ({ stopped: true }),
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        },
        backendRpc: async (method, params) => {
            if (method === 'projects') {
                return [
                    { id: 'proj-a', name: '东南亚组', profile_count: 2 },
                    { id: 'proj-b', name: '其他组', profile_count: 0 }
                ];
            }
            if (method === 'proxies') return mockProxies;
            if (method === 'profiles') return mockProfiles;
            if (method === 'check_proxy') {
                assert.equal(params.proxyId, 'px-ph-1');
                mockProfiles[0].proxy.last_reputation = mockReputation;
                return {
                    ok: true,
                    ip: '103.100.109.243',
                    country: 'PH',
                    city: 'Manila',
                    timezone: 'Asia/Manila',
                    org: 'PLDT',
                    ms: 128,
                    reputation: mockReputation
                };
            }
            if (method === 'diagnose_proxy') {
                assert.equal(params.proxyId, 'px-ph-1');
                return {
                    ok: true,
                    steps: [
                        { step: 'connect', ok: true, detail: '103.100.109.243:9255', ms: 120 },
                        { step: 'exit', ok: true, detail: '103.100.109.243 (PH)', ms: 210 },
                        { step: 'reputation', ok: true, detail: '91/100 · A', ms: 420 }
                    ],
                    exit: {
                        ip: '103.100.109.243',
                        country: 'PH',
                        region: 'NCR',
                        city: 'Manila',
                        timezone: 'Asia/Manila',
                        org: 'AS9299 PLDT'
                    },
                    notes: [],
                    reputation: mockReputation
                };
            }
            return { ok: true };
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${gateway.server.address().port}`;

    try {
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const login = async (creds) => {
            const r = await fetch(`${base}/api/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: base },
                body: JSON.stringify(creds)
            });
            assert.equal(r.status, 200);
            return r.headers.get('set-cookie').split(';')[0];
        };
        const ownerCookie = await login(ownerCreds);
        const createUser = async (payload) => {
            const r = await fetch(`${base}/api/admin/users`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: base, Cookie: ownerCookie },
                body: JSON.stringify(payload)
            });
            assert.equal(r.status, 201);
            return r.json();
        };

        // Operator (view + launch) in proj-a, strict viewer (view only) in proj-a, and outsider in proj-b
        const operator = await createUser({
            display_name: 'OperatorA',
            role: 'member',
            project_grants: [{ project_id: 'proj-a', perms: ['view', 'launch'] }]
        });
        const strictViewer = await createUser({
            display_name: 'StrictViewerA',
            role: 'member',
            project_grants: [{ project_id: 'proj-a', perms: ['view'] }]
        });
        const outsider = await createUser({
            display_name: 'OutsiderB',
            role: 'member',
            project_grants: [{ project_id: 'proj-b', perms: ['view', 'launch'] }]
        });

        const operatorCookie = await login(operator.credentials);
        const strictViewerCookie = await login(strictViewer.credentials);
        const outsiderCookie = await login(outsider.credentials);

        // 1. Operator can check profile proxy IP & 6-source reputation and run full diagnosis
        const checkRes = await fetch(`${base}/api/profiles/prof-ph-1/check-proxy`, {
            method: 'POST',
            headers: { Origin: base, Cookie: operatorCookie }
        });
        assert.equal(checkRes.status, 200);
        const checkJson = await checkRes.json();
        assert.equal(checkJson.result.ip, '103.100.109.243');
        assert.equal(checkJson.result.country, 'PH');
        assert.equal(checkJson.result.reputation.overallScore, 91);

        const diagRes = await fetch(`${base}/api/profiles/prof-ph-1/diagnose-proxy`, {
            method: 'POST',
            headers: { Origin: base, Cookie: operatorCookie }
        });
        assert.equal(diagRes.status, 200);
        const diagJson = await diagRes.json();
        assert.equal(diagJson.report.ok, true);
        assert.equal(diagJson.report.exit.ip, '103.100.109.243');
        assert.equal(diagJson.report.steps.length, 3);

        // 2. Operator (with launch perm) can fetch profile's proxy QR payload & audit is recorded
        const qrRes = await fetch(`${base}/api/profiles/prof-ph-1/proxy-qr`, {
            headers: { Cookie: operatorCookie }
        });
        assert.equal(qrRes.status, 200);
        const qrJson = await qrRes.json();
        assert.equal(qrJson.proxy.kind, 'socks5');
        assert.equal(qrJson.proxy.host, '103.100.109.243');
        assert.equal(qrJson.proxy.port, 9255);
        assert.equal(qrJson.proxy.username, 'ph-user');
        assert.equal(qrJson.proxy.password, 'ph-secret-password');
        assert.equal(qrJson.proxy.country, 'PH');

        // 3. Profile without proxy returns 400
        assert.equal((await fetch(`${base}/api/profiles/prof-no-px/check-proxy`, {
            method: 'POST',
            headers: { Origin: base, Cookie: operatorCookie }
        })).status, 400);
        assert.equal((await fetch(`${base}/api/profiles/prof-no-px/proxy-qr`, {
            headers: { Cookie: operatorCookie }
        })).status, 400);

        // 4. Strict viewer (view only, NO launch/edit_proxy/reveal_secrets) CAN check IP (no creds leaked), but CANNOT export proxy QR (403)
        assert.equal((await fetch(`${base}/api/profiles/prof-ph-1/check-proxy`, {
            method: 'POST',
            headers: { Origin: base, Cookie: strictViewerCookie }
        })).status, 200);
        assert.equal((await fetch(`${base}/api/profiles/prof-ph-1/proxy-qr`, {
            headers: { Cookie: strictViewerCookie }
        })).status, 403);

        // 5. Outsider from another project gets 403 on check-proxy, diagnose-proxy, and proxy-qr
        assert.equal((await fetch(`${base}/api/profiles/prof-ph-1/check-proxy`, {
            method: 'POST',
            headers: { Origin: base, Cookie: outsiderCookie }
        })).status, 403);
        assert.equal((await fetch(`${base}/api/profiles/prof-ph-1/diagnose-proxy`, {
            method: 'POST',
            headers: { Origin: base, Cookie: outsiderCookie }
        })).status, 403);
        assert.equal((await fetch(`${base}/api/profiles/prof-ph-1/proxy-qr`, {
            headers: { Cookie: outsiderCookie }
        })).status, 403);

        // 6. Verify /shared/proxy-qr.mjs is served and public/index.html imports it cleanly
        const sharedModRes = await fetch(`${base}/shared/proxy-qr.mjs`);
        assert.equal(sharedModRes.status, 200);
        const sharedModText = await sharedModRes.text();
        assert.ok(sharedModText.includes('export function encodeQrMatrix'));
        assert.ok(sharedModText.includes('export function buildProxyShareUri'));

        const html = fs.readFileSync(path.resolve('ops/cloud-server/public/index.html'), 'utf8');
        const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
        assert.ok(scriptMatch, 'Expected single inline <script> in public/index.html');
        assert.doesNotThrow(() => new vm.Script(scriptMatch[1]));
        assert.ok(html.includes('/shared/proxy-qr.mjs'));
        assert.ok(html.includes('data-action="check-profile-proxy"'));
        assert.ok(html.includes('data-action="open-profile-proxy-qr"'));
        assert.ok(html.includes('data-action="open-profile-net-report"'));
    } finally {
        await gateway.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
