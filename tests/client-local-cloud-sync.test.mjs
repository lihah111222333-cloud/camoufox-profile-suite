import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import {
    extractCloudSessionCookieFromHeaders,
    requestCloudGatewayJson
} from '../fingerprint/desktop/cloud-bridge.mjs';
import {
    exportProfileSyncBundle,
    importProfileSyncBundle
} from '../fingerprint/desktop/profile-sync.mjs';
import { createLocalCloudSyncManager } from '../fingerprint/desktop/local-cloud-sync.mjs';
import { createZstdDuplexManager } from '../fingerprint/shared/zstd-duplex-dict.mjs';

function makeMockStreamManager(activeSessions = new Map()) {
    return {
        getSession: (pid) => activeSessions.get(pid) || null,
        listSessions: () => [...activeSessions.values()],
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async ({ profileId, user }) => {
            const sess = {
                profileId,
                userId: user.id,
                username: user.username,
                display: ':99',
                width: 1440,
                height: 900,
                wsClients: new Set(),
                startedAt: new Date().toISOString()
            };
            activeSessions.set(profileId, sess);
            return sess;
        },
        stopStreamSession: async (pid) => {
            activeSessions.delete(pid);
            return { stopped: true };
        },
        terminateUserSessions: async () => [],
        shutdownAll: async () => { activeSessions.clear(); }
    };
}

async function createTestCloudStack(tmpDir) {
    const serverStateDir = path.join(tmpDir, 'server-state');
    const serverProfilesRoot = path.join(serverStateDir, 'profiles');
    fs.mkdirSync(serverProfilesRoot, { recursive: true });

    const serverState = {
        projects: [{ id: 'proj-ops', name: '运营注册组' }],
        proxies: [
            {
                id: 'px-us-1',
                name: 'US-Resi-1',
                kind: 'socks5',
                host: '203.0.113.55',
                port: 1080,
                username: 'u-proxy',
                password: 'p-proxy-secret'
            }
        ],
        profiles: [
            {
                id: 'prof-reg-01',
                serial_number: 1,
                name: '注册环境01',
                project_id: 'proj-ops',
                proxy_id: 'px-us-1',
                persona_id: 'win11-desktop-rtx3060',
                fp_seed: 1234567,
                notes: '初始备注',
                status: 'ready',
                tags: ['gmail'],
                account_email: 'seed@example.com',
                account_password: 'ServerSecretPassword!99',
                account_totp: 'JBSWY3DPEHPK3PXP',
                allow_no_proxy: false,
                overrides: {},
                start_urls: ['https://accounts.google.com'],
                blocklists: [],
                network: null,
                created_at: '2026-12-08T10:00:00.000Z',
                updated_at: '2026-12-08T10:00:00.000Z'
            }
        ]
    };

    const initialDir = path.join(serverProfilesRoot, 'prof-reg-01');
    fs.mkdirSync(path.join(initialDir, 'storage'), { recursive: true });
    fs.writeFileSync(path.join(initialDir, 'cookies.sqlite'), 'INITIAL-COOKIE-PAYLOAD-'.repeat(200));
    fs.writeFileSync(path.join(initialDir, 'prefs.js'), 'user_pref("intl.locale.requested", "en-US");\n');

    const activeStreams = new Map();
    const resolveServerProfileDir = (p) => path.join(serverProfilesRoot, p.id);

    const gw = createCloudGateway({
        dbPath: path.join(tmpDir, 'cloud.sqlite'),
        credentialsFile: path.join(tmpDir, 'initial-admin.json'),
        dataDir: path.join(tmpDir, 'gw-data'),
        host: '127.0.0.1',
        port: 0,
        httpsEnabled: false,
        disableDirectEgress: true,
        streamManager: makeMockStreamManager(activeStreams),
        backendRpc: async (method, params) => {
            if (method === 'profiles') {
                return serverState.profiles.map((p) => ({
                    ...p,
                    proxy: serverState.proxies.find((px) => px.id === p.proxy_id) || null,
                    project_name: serverState.projects.find((pr) => pr.id === p.project_id)?.name || null
                }));
            }
            if (method === 'projects') return serverState.projects;
            if (method === 'proxies') return serverState.proxies;
            if (method === 'export_profile_sync_bundle') {
                return await exportProfileSyncBundle({
                    state: serverState,
                    profileId: params.profileId,
                    resolveProfileDir: resolveServerProfileDir,
                    isProfileRunning: (id) => activeStreams.has(id),
                    archiveCodec: 'tar.zst'
                });
            }
            if (method === 'import_profile_sync_bundle') {
                return await importProfileSyncBundle({
                    state: serverState,
                    saveState: () => {},
                    bundle: params.bundle,
                    resolveProfileDir: resolveServerProfileDir,
                    isProfileRunning: (id) => activeStreams.has(id),
                    mode: params.mode || 'upsert',
                    targetProjectId: params.targetProjectId ?? null
                });
            }
            throw new Error(`Unhandled mock RPC: ${method}`);
        }
    });

    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const port = gw.server.address().port;
    const serverUrl = `http://127.0.0.1:${port}`;
    const adminCreds = JSON.parse(fs.readFileSync(path.join(tmpDir, 'initial-admin.json'), 'utf8'));

    async function login(username, password) {
        const res = await requestCloudGatewayJson(serverUrl, {
            path: '/api/auth/login',
            method: 'POST',
            body: { username, password }
        });
        assert.equal(res.status, 200, `Login failed for ${username}: ${res.text}`);
        const cookie = extractCloudSessionCookieFromHeaders(res.headers);
        assert.ok(cookie, 'Expected session cookie');
        return cookie;
    }

    const adminCookie = await login(adminCreds.username, adminCreds.password);

    async function createSubUser(username, password, perms) {
        const uRes = await requestCloudGatewayJson(serverUrl, {
            path: '/api/admin/users',
            method: 'POST',
            cookie: adminCookie,
            body: { username, password, display_name: username, role: 'member' }
        });
        assert.equal(uRes.status, 201, uRes.text);
        const userId = uRes.json.user.id;
        if (perms && perms.length > 0) {
            const gRes = await requestCloudGatewayJson(serverUrl, {
                path: `/api/admin/users/${encodeURIComponent(userId)}/project-grants`,
                method: 'PUT',
                cookie: adminCookie,
                body: { project_id: 'proj-ops', perms }
            });
            assert.equal(gRes.status, 200, gRes.text);
        }
        return { userId, cookie: await login(username, password) };
    }

    return {
        gw,
        serverUrl,
        serverState,
        serverProfilesRoot,
        activeStreams,
        adminCookie,
        createSubUser,
        login
    };
}

test('sub-account local pull -> browser edit -> auto Zstd compressed push preserves RBAC & secrets, skips unchanged, and persists retry queue', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-client-local-sync-'));
    const stack = await createTestCloudStack(tmpDir);

    try {
        // 1. Sub-account with ONLY view+launch (no reveal_secrets, no edit_profile, no edit_proxy, no edit_fingerprint)
        const op1 = await stack.createSubUser('op_local_1', 'OpLocalPass!123', ['view', 'launch']);
        const op2 = await stack.createSubUser('op_local_2', 'OpLocalPass!456', ['view', 'launch']);
        const viewerOnly = await stack.createSubUser('op_view_only', 'OpViewOnly!123', ['view']);

        // Viewer without launch perm is rejected (403)
        const denyRes = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/pull-profile',
            method: 'POST',
            cookie: viewerOnly.cookie,
            body: { profileId: 'prof-reg-01' }
        });
        assert.equal(denyRes.status, 403);

        // Local client state & manager for op1
        const clientStateDir = path.join(tmpDir, 'client-state');
        const clientProfilesRoot = path.join(clientStateDir, 'profiles');
        fs.mkdirSync(clientProfilesRoot, { recursive: true });
        let clientStudioState = { projects: [], proxies: [], profiles: [] };
        let currentCookie = op1.cookie;
        const clientDuplex = createZstdDuplexManager({
            stateDir: path.join(clientStateDir, 'zstd-duplex'),
            role: 'client'
        });

        const buildManager = () => createLocalCloudSyncManager({
            stateDir: clientStateDir,
            getCloudConfig: () => ({ serverUrl: stack.serverUrl, tlsFingerprintSha256: '', knockToken: '' }),
            getSessionCookie: () => currentCookie,
            setSessionCookie: (_url, val) => { currentCookie = val; },
            loadStudioState: () => clientStudioState,
            saveStudioState: (next) => { clientStudioState = next; },
            resolveProfileDir: (profile) => path.join(clientProfilesRoot, profile.id),
            isProfileRunning: () => false,
            getSyncDuplex: () => clientDuplex,
            buildZstdAcceptHeaders: (d) => {
                const h = { 'Accept-Encoding': 'zstd-dict, zstd' };
                const rx = d?.getLatestRxDict?.();
                if (rx) h['X-Zstd-Accept-Dict-Sha256'] = rx.sha256;
                return h;
            },
            machineName: 'Client-MacBook-Pro',
            sleep: async () => {},
            lockWaitMaxMs: 50,
            sqliteSettleDelayMs: 0
        });

        const mgr = buildManager();

        // 2. Pull compressed profile via Zstd-LDM tar.zst + binary frame
        const pull1 = await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        assert.equal(pull1.ok, true);
        assert.equal(pull1.cacheHit, false);
        assert.equal(pull1.codec, 'tar.zst');
        assert.ok(pull1.rawBytes > pull1.wireBytes, `Expected compressed transfer (${pull1.rawBytes} -> ${pull1.wireBytes})`);
        assert.ok(pull1.savedPct > 0);

        // Secrets MUST be redacted on client side, while bound proxy & cookies ARE present locally
        const localProf = clientStudioState.profiles.find((p) => p.id === 'prof-reg-01');
        assert.ok(localProf);
        assert.equal(localProf.account_password, '');
        assert.equal(localProf.account_totp, '');
        assert.equal(clientStudioState.proxies[0].host, '203.0.113.55');
        assert.equal(clientStudioState.proxies[0].password, 'p-proxy-secret');
        const localCookiePath = path.join(clientProfilesRoot, 'prof-reg-01', 'cookies.sqlite');
        assert.ok(fs.readFileSync(localCookiePath, 'utf8').startsWith('INITIAL-COOKIE-PAYLOAD-'));

        // 3. Verify local_session lease is visible on GET /api/profiles & blocks op2 (409)
        const listRes = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/profiles',
            method: 'GET',
            cookie: op2.cookie
        });
        assert.equal(listRes.status, 200);
        assert.equal(listRes.json.profiles[0].local_session?.active, true);
        assert.equal(listRes.json.profiles[0].local_session?.username, 'op_local_1');
        assert.equal(listRes.json.profiles[0].local_session?.machine_name, 'Client-MacBook-Pro');

        const conflictPull = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/pull-profile',
            method: 'POST',
            cookie: op2.cookie,
            body: { profileId: 'prof-reg-01' }
        });
        assert.equal(conflictPull.status, 409);
        assert.equal(conflictPull.json.code, 'local_lease_conflict');

        const conflictCloudLaunch = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/profiles/prof-reg-01/launch',
            method: 'POST',
            cookie: op2.cookie,
            body: {}
        });
        assert.equal(conflictCloudLaunch.status, 409);

        // 4. Simulate local browser launch, zero changes, and close -> should skip upload & release lease!
        mgr.markSessionLaunched('prof-reg-01', { profileName: '注册环境01', autoSync: true });
        const closeUnchanged = await mgr.handleProfileSessionEnded('prof-reg-01');
        assert.equal(closeUnchanged.ok, true);
        assert.equal(closeUnchanged.unchanged, true);

        const afterRelease = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/profiles',
            method: 'GET',
            cookie: op1.cookie
        });
        assert.equal(afterRelease.json.profiles[0].local_session, null);

        // 5. Re-pulling immediately hits SHA-256 cache -> 0 archive bytes transferred!
        const pull2 = await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        assert.equal(pull2.ok, true);
        assert.equal(pull2.cacheHit, true);
        assert.equal(pull2.compressedBytes, 0);

        // 6. Simulate local Gmail registration writing new cookies + localStorage + attempting metadata tamper
        mgr.markSessionLaunched('prof-reg-01', { profileName: '注册环境01', autoSync: true });
        fs.writeFileSync(localCookiePath, 'REGISTERED-GMAIL-SESSION-SID=XYZ987654321;'.repeat(300));
        fs.writeFileSync(
            path.join(clientProfilesRoot, 'prof-reg-01', 'storage', 'gmail-account.json'),
            JSON.stringify({ email: 'fresh.user@gmail.com', registeredAt: '2026-12-09T00:35:00Z' })
        );
        // Tamper with protected fields in local state to prove server RBAC preserves authoritative values
        localProf.name = 'TAMPERED-NAME';
        localProf.fp_seed = 9999999;
        localProf.account_password = '';
        localProf.account_totp = '';

        // Closing browser triggers automatic Zstd-LDM compressed push to cloud!
        const autoPush = await mgr.handleProfileSessionEnded('prof-reg-01');
        assert.equal(autoPush.ok, true);
        assert.equal(autoPush.codec, 'tar.zst');
        assert.ok(autoPush.rawBytes > autoPush.wireBytes);
        assert.ok(autoPush.savedPct > 50, `Expected high Zstd compression savings, got ${autoPush.savedPct}%`);

        // Verify server profile dir received new cookies & storage!
        const serverCookieText = fs.readFileSync(
            path.join(stack.serverProfilesRoot, 'prof-reg-01', 'cookies.sqlite'),
            'utf8'
        );
        assert.ok(serverCookieText.startsWith('REGISTERED-GMAIL-SESSION-SID=XYZ987654321;'));
        assert.ok(fs.existsSync(path.join(stack.serverProfilesRoot, 'prof-reg-01', 'storage', 'gmail-account.json')));

        // Verify server protected metadata & secrets were NOT wiped or overwritten by non-admin!
        const serverProf = stack.serverState.profiles.find((p) => p.id === 'prof-reg-01');
        assert.equal(serverProf.name, '注册环境01');
        assert.equal(serverProf.fp_seed, 1234567);
        assert.equal(serverProf.account_password, 'ServerSecretPassword!99');
        assert.equal(serverProf.account_totp, 'JBSWY3DPEHPK3PXP');
        assert.equal(serverProf.proxy_id, 'px-us-1');

        // 7. Verify auth expiration queues pending sync on disk and auto-flushes after re-login
        await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        mgr.markSessionLaunched('prof-reg-01', { profileName: '注册环境01', autoSync: true });
        fs.writeFileSync(localCookiePath, 'POST-EXPIRE-SESSION-COOKIE='.repeat(250));
        currentCookie = ''; // simulate expired session

        await assert.rejects(
            () => mgr.handleProfileSessionEnded('prof-reg-01'),
            (err) => err?.status === 401
        );
        assert.equal(mgr.getStatus().pendingQueue.length, 1);
        assert.equal(mgr.getStatus().pendingQueue[0].authRequired, true);
        mgr.dispose();

        // Reload brand-new manager instance from disk (simulating app restart!) and restore cookie
        currentCookie = op1.cookie;
        const mgrReloaded = buildManager();
        assert.equal(mgrReloaded.getStatus().pendingQueue.length, 1);
        const retryRes = await mgrReloaded.retryPendingQueue();
        assert.equal(retryRes.ok, true);
        assert.equal(retryRes.remaining, 0);
        assert.equal(retryRes.results[0].ok, true);

        const serverCookieAfterRetry = fs.readFileSync(
            path.join(stack.serverProfilesRoot, 'prof-reg-01', 'cookies.sqlite'),
            'utf8'
        );
        assert.ok(serverCookieAfterRetry.startsWith('POST-EXPIRE-SESSION-COOKIE='));
        mgrReloaded.dispose();
    } finally {
        await stack.gw.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
