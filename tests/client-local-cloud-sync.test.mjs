import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
    computeBandwidthWatermarkPolicy,
    createCloudGateway
} from '../ops/cloud-server/gateway.mjs';
import {
    extractCloudSessionCookieFromHeaders,
    requestCloudGatewayBinary,
    requestCloudGatewayJson
} from '../fingerprint/desktop/cloud-bridge.mjs';
import {
    exportProfileSyncBundle,
    importProfileSyncBundle
} from '../fingerprint/desktop/profile-sync.mjs';
import {
    createLocalCloudSyncManager,
    hasFirefoxProfileLockAsync
} from '../fingerprint/desktop/local-cloud-sync.mjs';
import { ensureProfileStorage } from '../fingerprint/src/camoufox/client.js';
import {
    createZstdDuplexManager,
    decodeSyncBinaryFrame,
    encodeSyncBinaryFrame,
    SYNC_FRAME_CONTENT_TYPE,
    SYNC_FRAME_MAGIC
} from '../fingerprint/shared/zstd-duplex-dict.mjs';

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
                network: { engine: 'xfrpc-netd', dnsMode: 'doh' },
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
                    archiveCodec: 'tar.zst',
                    ...(params.clientContentDigest ? { clientContentDigest: params.clientContentDigest } : {}),
                    ...(params.metadataOnly ? { metadataOnly: true } : {})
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
                    targetProjectId: params.targetProjectId ?? null,
                    allowCreateProject: params.allowCreateProject !== false,
                    allowCreateProxy: params.allowCreateProxy !== false,
                    dataOnly: Boolean(params.dataOnly)
                });
            }
            if (method === 'delete_project') {
                serverState.projects = serverState.projects.filter((pr) => pr.id !== params.id);
                for (const p of serverState.profiles) {
                    if (p.project_id === params.id) p.project_id = null;
                }
                return { ok: true };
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
        const adminSummary = async () => {
            const res = await requestCloudGatewayJson(stack.serverUrl, {
                path: '/api/admin/sync/profiles', method: 'GET', cookie: stack.adminCookie
            });
            assert.equal(res.status, 200);
            return res.json.profiles.find(p => p.id === 'prof-reg-01');
        };
        const occupied = await adminSummary();
        assert.equal(occupied.local_session_active, true);
        assert.equal(occupied.running, false);
        assert.equal('local_session' in occupied, false);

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
        mgr.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: pull1.leaseToken,
            baseArchiveSha256: pull1.baseArchiveSha256,
            accountUser: pull1.accountUser
        });
        const closeUnchanged = await mgr.handleProfileSessionEnded('prof-reg-01');
        assert.equal(closeUnchanged.ok, true);
        assert.equal(closeUnchanged.unchanged, true);

        const afterRelease = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/profiles',
            method: 'GET',
            cookie: op1.cookie
        });
        assert.equal(afterRelease.json.profiles[0].local_session, null);
        assert.equal((await adminSummary()).local_session_active, false);

        // 5. Re-pulling immediately hits SHA-256 cache -> 0 archive bytes transferred!
        const pull2 = await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        assert.equal(pull2.ok, true);
        assert.equal(pull2.cacheHit, true);
        assert.equal(pull2.compressedBytes, 0);

        // 6. Simulate local Gmail registration writing new cookies + localStorage + attempting metadata tamper
        mgr.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: pull2.leaseToken,
            baseArchiveSha256: pull2.baseArchiveSha256,
            accountUser: pull2.accountUser
        });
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

        // Verify server protected metadata, network config & secrets were NOT wiped or overwritten by non-admin!
        const serverProf = stack.serverState.profiles.find((p) => p.id === 'prof-reg-01');
        assert.equal(serverProf.name, '注册环境01');
        assert.equal(serverProf.fp_seed, 1234567);
        assert.equal(serverProf.account_password, 'ServerSecretPassword!99');
        assert.equal(serverProf.account_totp, 'JBSWY3DPEHPK3PXP');
        assert.equal(serverProf.proxy_id, 'px-us-1');
        assert.deepEqual(serverProf.network, { engine: 'xfrpc-netd', dnsMode: 'doh' });

        // 7. Verify auth expiration queues pending sync on disk and auto-flushes after re-login
        const pull3 = await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        mgr.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: pull3.leaseToken,
            baseArchiveSha256: pull3.baseArchiveSha256,
            accountUser: pull3.accountUser
        });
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
        // Pulling while local edits are pending MUST allow immediate reopen via metadataOnly
        // while preserving local edits untouched (never clobbering with old cloud archive)!
        const reopenRes = await mgrReloaded.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        assert.equal(reopenRes.ok, true);
        assert.equal(reopenRes.reusedLocalPending, true);
        assert.equal(reopenRes.cacheHit, true);
        assert.equal(reopenRes.compressedBytes, 0);
        const localStillIntact = fs.readFileSync(
            path.join(clientProfilesRoot, 'prof-reg-01', 'cookies.sqlite'),
            'utf8'
        );
        assert.ok(localStillIntact.startsWith('POST-EXPIRE-SESSION-COOKIE='), 'Reopening with pending local changes must preserve local files');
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

test('sync security hardening: CFXS frame validation, RBAC secret/proxy guards, lease fencing, crash journal, lock refusal & project/kick cleanup', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-client-sync-hardening-'));
    const stack = await createTestCloudStack(tmpDir);

    try {
        // 1. Reject invalid CFXS binary frame flag combinations
        const badDictFlagsBuf = Buffer.alloc(15);
        SYNC_FRAME_MAGIC.copy(badDictFlagsBuf, 0);
        badDictFlagsBuf.writeUInt8(0x02, 4); // META_ZSTD_DICT without META_ZSTD
        badDictFlagsBuf.writeUInt32LE(2, 5);
        Buffer.from('{}').copy(badDictFlagsBuf, 9);
        badDictFlagsBuf.writeUInt32LE(0, 11);
        assert.throws(
            () => decodeSyncBinaryFrame(badDictFlagsBuf),
            /dictionary bit requires Zstd metadata bit/i
        );

        const badArchiveLenBuf = Buffer.alloc(15);
        SYNC_FRAME_MAGIC.copy(badArchiveLenBuf, 0);
        badArchiveLenBuf.writeUInt8(0x04, 4); // HAS_ARCHIVE with archiveLen=0
        badArchiveLenBuf.writeUInt32LE(2, 5);
        Buffer.from('{}').copy(badArchiveLenBuf, 9);
        badArchiveLenBuf.writeUInt32LE(0, 11);
        assert.throws(
            () => decodeSyncBinaryFrame(badArchiveLenBuf),
            /archive flag mismatch/i
        );

        // 2. Non-admin with reveal_secrets + launch (NO edit_profile) cannot overwrite secrets,
        //    and non-admin with create_profile cannot inject arbitrary private proxy via sync push
        const opReveal = await stack.createSubUser('op_reveal', 'OpReveal!123', ['view', 'launch', 'reveal_secrets', 'create_profile']);

        const pullRes = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/pull-profile',
            method: 'POST',
            cookie: opReveal.cookie,
            body: { profileId: 'prof-reg-01', machineName: 'Device-A' }
        });
        assert.equal(pullRes.status, 200);
        const leaseTokenA = pullRes.json.lease?.leaseToken;
        const baseSha = pullRes.json.bundle?.dataArchiveSha256;
        assert.ok(leaseTokenA, 'Expected leaseToken on pull');

        // Same user on a DIFFERENT device (Device-B) is blocked by cross-device lease conflict!
        const crossDevPull = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/pull-profile',
            method: 'POST',
            cookie: opReveal.cookie,
            body: { profileId: 'prof-reg-01', machineName: 'Device-B' }
        });
        assert.equal(crossDevPull.status, 409);
        assert.equal(crossDevPull.json.code, 'local_lease_conflict');

        // Pushing with wrong leaseToken is rejected (409 local_lease_mismatch)
        const badLeasePush = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/push-profile',
            method: 'POST',
            cookie: opReveal.cookie,
            body: {
                bundle: pullRes.json.bundle,
                leaseToken: 'wrong-lease-token',
                baseArchiveSha256: baseSha
            }
        });
        assert.equal(badLeasePush.status, 409);
        assert.equal(badLeasePush.json.code, 'local_lease_mismatch');

        // Pushing with dual archive (both binary archive + bundle.dataArchiveBase64) is rejected (400)
        const dualFrame = encodeSyncBinaryFrame({
            meta: {
                leaseToken: leaseTokenA,
                baseArchiveSha256: baseSha,
                bundle: { ...pullRes.json.bundle, dataArchiveBase64: Buffer.from('dup').toString('base64') }
            },
            archiveBuffer: Buffer.from('fake-bin'),
            useZstdMeta: false
        }).frame;
        const dualRes = await fetch(`${stack.serverUrl}/api/sync/push-profile`, {
            method: 'POST',
            headers: {
                'Content-Type': SYNC_FRAME_CONTENT_TYPE,
                Cookie: opReveal.cookie,
                Origin: stack.serverUrl
            },
            body: dualFrame
        });
        assert.equal(dualRes.status, 400);

        // Attempting to overwrite secrets without edit_profile leaves server secrets intact!
        const tamperedBundle = structuredClone(pullRes.json.bundle);
        tamperedBundle.profile.account_password = 'HIJACKED-PASSWORD';
        tamperedBundle.profile.account_totp = 'HIJACKED-TOTP';
        const pushRes = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/push-profile',
            method: 'POST',
            cookie: opReveal.cookie,
            body: {
                bundle: tamperedBundle,
                leaseToken: leaseTokenA,
                baseArchiveSha256: baseSha,
                releaseLease: true
            }
        });
        assert.equal(pushRes.status, 200, pushRes.text);
        const srvProf = stack.serverState.profiles.find((p) => p.id === 'prof-reg-01');
        assert.equal(srvProf.account_password, 'ServerSecretPassword!99');
        assert.equal(srvProf.account_totp, 'JBSWY3DPEHPK3PXP');

        // Non-admin create_profile with arbitrary private proxy object is rejected (cannot bypass save_proxy SSRF)
        const fakeCreateBundle = structuredClone(pullRes.json.bundle);
        fakeCreateBundle.profile.id = 'prof-new-smuggle';
        fakeCreateBundle.profile.name = 'SmuggleProxy';
        fakeCreateBundle.profile.proxy_id = 'px-evil-127';
        fakeCreateBundle.proxy = {
            id: 'px-evil-127',
            name: 'EvilLoopback',
            kind: 'socks5',
            host: '127.0.0.1',
            port: 9999
        };
        const smuggleRes = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/push-profile',
            method: 'POST',
            cookie: opReveal.cookie,
            body: {
                bundle: fakeCreateBundle,
                targetProjectId: 'proj-ops'
            }
        });
        assert.equal(smuggleRes.status, 400, `Expected 400 rejecting unknown proxy_id on create, got ${smuggleRes.status}: ${smuggleRes.text}`);

        // 3. Kick clears active local leases immediately; DELETE /api/projects/:id purges project grants & leases
        const pullBeforeKick = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/pull-profile',
            method: 'POST',
            cookie: opReveal.cookie,
            body: { profileId: 'prof-reg-01', machineName: 'Device-Kick' }
        });
        assert.equal(pullBeforeKick.status, 200);
        const kickRes = await requestCloudGatewayJson(stack.serverUrl, {
            path: `/api/admin/users/${encodeURIComponent(opReveal.userId)}/kick`,
            method: 'POST',
            cookie: stack.adminCookie,
            body: {}
        });
        assert.equal(kickRes.status, 200);
        const afterKickList = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/profiles',
            method: 'GET',
            cookie: stack.adminCookie
        });
        assert.equal(afterKickList.json.profiles[0].local_session, null, 'Expected kick to clear local lease');

        // 4. Write-ahead crash journal + parent.lock refusal + manual sync mode
        const opCrash = await stack.createSubUser('op_crash', 'OpCrash!123', ['view', 'launch']);
        const clientStateDir = path.join(tmpDir, 'crash-client');
        const clientProfilesRoot = path.join(clientStateDir, 'profiles');
        fs.mkdirSync(clientProfilesRoot, { recursive: true });
        let clientStudioState = { projects: [], proxies: [], profiles: [] };

        const makeCrashMgr = () => createLocalCloudSyncManager({
            stateDir: clientStateDir,
            getCloudConfig: () => ({ serverUrl: stack.serverUrl, tlsFingerprintSha256: '', knockToken: '' }),
            getSessionCookie: () => opCrash.cookie,
            loadStudioState: () => clientStudioState,
            saveStudioState: (next) => { clientStudioState = next; },
            resolveProfileDir: (profile) => path.join(clientProfilesRoot, profile.id),
            isProfileRunning: () => false,
            machineName: 'Crash-Mac',
            sleep: async () => {},
            lockWaitMaxMs: 20,
            sqliteSettleDelayMs: 0
        });

        const mgr1 = makeCrashMgr();
        const pulled = await mgr1.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        mgr1.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: pulled.leaseToken,
            baseArchiveSha256: pulled.baseArchiveSha256,
            accountUser: pulled.accountUser
        });
        const localDir = path.join(clientProfilesRoot, 'prof-reg-01');
        fs.writeFileSync(path.join(localDir, 'cookies.sqlite'), 'CRASH-SURVIVED-COOKIE='.repeat(200));
        // Simulate SIGKILL (dispose without handleProfileSessionEnded!)
        mgr1.dispose();

        // Reload manager: activeSessionJournal MUST auto-recover into pendingQueue!
        const mgr2 = makeCrashMgr();
        assert.equal(mgr2.getStatus().pendingQueue.length, 1, 'Expected crash journal to recover into pendingQueue');

        // Stale macOS/Linux 0-byte .parentlock left after Firefox clean exit MUST NOT block sync!
        const dotParentLock = path.join(localDir, '.parentlock');
        fs.writeFileSync(dotParentLock, '');
        assert.equal(
            await hasFirefoxProfileLockAsync(localDir),
            false,
            'Stale unlocked .parentlock left after browser exit must not report as locked'
        );

        // Stale Unix symlink `lock` pointing to a dead PID MUST NOT block sync!
        const unixLockLink = path.join(localDir, 'lock');
        fs.symlinkSync('127.0.1.1:+2147483000', unixLockLink);
        assert.equal(
            await hasFirefoxProfileLockAsync(localDir),
            false,
            'Stale lock symlink for dead PID must not report as locked'
        );
        fs.unlinkSync(unixLockLink);

        // Active Unix symlink `lock` pointing to a LIVE PID -> pushProfileToCloud MUST refuse while locked!
        fs.symlinkSync(`127.0.1.1:+${process.pid}`, unixLockLink);
        assert.equal(await hasFirefoxProfileLockAsync(localDir), true);
        await assert.rejects(
            () => mgr2.pushProfileToCloud('prof-reg-01', { forcePush: true }),
            (err) => err?.status === 409 && err?.code === 'profile_locked'
        );
        assert.equal(mgr2.getStatus().pendingQueue.length, 1, 'Pending item must stay queued when profile is locked');

        // Remove live `lock` symlink (leaving stale `.parentlock` on disk!) -> retryPendingQueue MUST succeed!
        fs.unlinkSync(unixLockLink);
        if (process.platform === 'linux') {
            // Also verify active POSIX flock/fcntl lock on `.parentlock` IS detected via /proc/locks
            const holder = spawn('flock', ['-x', dotParentLock, 'sleep', '3'], { stdio: 'ignore' });
            try {
                let detectedLock = false;
                for (let i = 0; i < 30; i += 1) {
                    if (await hasFirefoxProfileLockAsync(localDir)) {
                        detectedLock = true;
                        break;
                    }
                    await new Promise((r) => setTimeout(r, 50));
                }
                assert.equal(detectedLock, true, 'Active POSIX lock on .parentlock must be detected via /proc/locks');
            } finally {
                holder.kill('SIGTERM');
                await new Promise((r) => holder.once('exit', r));
            }
            assert.equal(
                await hasFirefoxProfileLockAsync(localDir),
                false,
                'Released .parentlock still on disk must no longer report as locked'
            );
        }

        const recoveredRetry = await mgr2.retryPendingQueue();
        assert.equal(recoveredRetry.ok, true);
        assert.equal(recoveredRetry.remaining, 0);
        const srvAfterCrash = fs.readFileSync(path.join(stack.serverProfilesRoot, 'prof-reg-01', 'cookies.sqlite'), 'utf8');
        assert.ok(srvAfterCrash.startsWith('CRASH-SURVIVED-COOKIE='));

        // Verify autoSyncOnClose=false marks manualSyncableIds on normal close, while forceSync=true still pushes!
        mgr2.setPrefs({ autoSyncOnClose: false });
        const pulledManual = await mgr2.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        mgr2.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: pulledManual.leaseToken,
            baseArchiveSha256: pulledManual.baseArchiveSha256,
            accountUser: pulledManual.accountUser
        });
        fs.writeFileSync(path.join(localDir, 'cookies.sqlite'), 'MANUAL-MODE-COOKIE='.repeat(200));
        const closedNoAuto = await mgr2.handleProfileSessionEnded('prof-reg-01');
        assert.equal(closedNoAuto.skippedAutoSync, true);
        assert.ok(mgr2.getStatus().manualSyncableIds.includes('prof-reg-01'));

        // Explicit forceSync ("关闭并同步") overrides autoSyncOnClose=false!
        const pulledForce = await mgr2.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        mgr2.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: pulledForce.leaseToken,
            baseArchiveSha256: pulledForce.baseArchiveSha256,
            accountUser: pulledForce.accountUser
        });
        fs.writeFileSync(path.join(localDir, 'cookies.sqlite'), 'FORCE-SYNC-COOKIE='.repeat(200));
        const closedForced = await mgr2.handleProfileSessionEnded('prof-reg-01', { forceSync: true });
        assert.equal(closedForced.ok, true);
        assert.equal(closedForced.skippedAutoSync, undefined);
        const srvAfterForce = fs.readFileSync(path.join(stack.serverProfilesRoot, 'prof-reg-01', 'cookies.sqlite'), 'utf8');
        assert.ok(srvAfterForce.startsWith('FORCE-SYNC-COOKIE='));

        // Verify DELETE /api/projects/:id purges project grants for sub-user
        const delProjRes = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/projects/proj-ops',
            method: 'DELETE',
            cookie: stack.adminCookie
        });
        assert.equal(delProjRes.status, 200);
        const usersAfterDel = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/admin/users',
            method: 'GET',
            cookie: stack.adminCookie
        });
        const opCrashRec = usersAfterDel.json.users.find((u) => u.id === opCrash.userId);
        assert.equal((opCrashRec?.project_grants || []).length, 0, 'Expected DELETE project to purge project_grants');

        mgr2.dispose();
    } finally {
        await stack.gw.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('v1.1.16 telemetry fixes: content-digest 0-byte cache hit after push, dataOnly preserves server proxy edits, and ensureProfileStorage handles missing profile.json', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-v1116-fixes-'));
    const stack = await createTestCloudStack(tmpDir);

    try {
        // Add a second proxy on server so we can simulate user editing proxy in Cloud Console while local browser is open
        stack.serverState.proxies.push({
            id: 'px-jp-2',
            name: 'JP-New-Proxy',
            kind: 'socks5',
            host: '198.51.100.88',
            port: 35333,
            username: 'jp-user',
            password: 'jp-secret'
        });

        // Sub-user WITH edit_proxy + edit_profile permissions
        const opEditor = await stack.createSubUser('op_proxy_editor', 'OpEditor!123', ['view', 'launch', 'edit_profile', 'edit_proxy']);

        const clientStateDir = path.join(tmpDir, 'client-v1116');
        const clientProfilesRoot = path.join(clientStateDir, 'profiles');
        fs.mkdirSync(clientProfilesRoot, { recursive: true });
        let clientStudioState = { projects: [], proxies: [], profiles: [] };

        const mgr = createLocalCloudSyncManager({
            stateDir: clientStateDir,
            getCloudConfig: () => ({ serverUrl: stack.serverUrl, tlsFingerprintSha256: '', knockToken: '' }),
            getSessionCookie: () => opEditor.cookie,
            loadStudioState: () => clientStudioState,
            saveStudioState: (next) => { clientStudioState = next; },
            resolveProfileDir: (profile) => path.join(clientProfilesRoot, profile.id),
            isProfileRunning: () => false,
            machineName: 'MacBook-v1116',
            sleep: async () => {},
            lockWaitMaxMs: 20,
            sqliteSettleDelayMs: 0
        });

        // 1. Pull while server is bound to px-us-1
        const pull1 = await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        assert.equal(pull1.ok, true);
        assert.equal(clientStudioState.profiles[0].proxy_id, 'px-us-1');

        mgr.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: pull1.leaseToken,
            baseArchiveSha256: pull1.baseArchiveSha256,
            accountUser: pull1.accountUser
        });

        // 2. While local browser is running, user switches server profile to px-jp-2 & renames it in Cloud Console!
        const serverProf = stack.serverState.profiles.find((p) => p.id === 'prof-reg-01');
        serverProf.proxy_id = 'px-jp-2';
        serverProf.name = '云端已换日本代理';

        // Local browser writes new cookies and closes -> auto-sync pushes with dataOnly: true
        const localCookiePath = path.join(clientProfilesRoot, 'prof-reg-01', 'cookies.sqlite');
        fs.writeFileSync(localCookiePath, 'NEW-SESSION-AFTER-PROXY-SWITCH='.repeat(200));

        const pushRes = await mgr.handleProfileSessionEnded('prof-reg-01');
        assert.equal(pushRes.ok, true);

        // Server MUST have new cookies AND MUST KEEP px-jp-2 & new name (NOT reverted to px-us-1!)
        assert.equal(serverProf.proxy_id, 'px-jp-2', 'dataOnly push must NOT revert server proxy_id');
        assert.equal(serverProf.name, '云端已换日本代理', 'dataOnly push must NOT revert server profile name');
        const srvCookies = fs.readFileSync(path.join(stack.serverProfilesRoot, 'prof-reg-01', 'cookies.sqlite'), 'utf8');
        assert.ok(srvCookies.startsWith('NEW-SESSION-AFTER-PROXY-SWITCH='));

        // 3. Re-opening immediately after push MUST hit 0-byte content-digest cache even across tar.zst differences
        //    AND pick up the updated server proxy px-jp-2 locally!
        const pull2 = await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '云端已换日本代理' });
        assert.equal(pull2.ok, true);
        assert.equal(pull2.cacheHit, true, 'Expected deterministic dataContentDigest 0-byte cache hit right after push');
        assert.equal(pull2.compressedBytes, 0);
        assert.equal(pull2.codec, 'unchanged');
        assert.equal(clientStudioState.profiles.find((p) => p.id === 'prof-reg-01')?.proxy_id, 'px-jp-2');
        mgr.dispose();

        // 4. ensureProfileStorage on an existing empty profile dir without profile.json must initialize cleanly (no ENOENT!)
        const testProfilesDir = path.join(tmpDir, 'storage-init-profiles');
        const bareProfileDir = path.join(testProfilesDir, 'camoufox-bare-01');
        fs.mkdirSync(bareProfileDir, { recursive: true });
        const storage = ensureProfileStorage('camoufox-bare-01', testProfilesDir);
        assert.ok(storage && storage.trafficDir, 'Expected ensureProfileStorage to succeed without ENOENT');
        assert.ok(fs.existsSync(path.join(bareProfileDir, 'profile.json')), 'Expected profile.json to be created');
    } finally {
        await stack.gw.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('v1.1.18 non-blocking reopen, server load-aware async upload, cross-device conflict guard, and admin-only cloud UI', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-v1118-'));
    const stack = await createTestCloudStack(tmpDir);
    try {
        const op = await stack.createSubUser('op_async', 'OpAsync!123', ['view', 'launch']);
        const clientStateDir = path.join(tmpDir, 'client-state');
        const clientProfilesRoot = path.join(tmpDir, 'client-profiles');
        let clientStudioState = { profiles: [], projects: [], proxies: [] };

        // 1. Verify GET /api/sync/load returns live server load snapshot
        const loadRes = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/load',
            method: 'GET',
            cookie: op.cookie
        });
        assert.equal(loadRes.status, 200);
        assert.equal(loadRes.json?.ok, true);
        assert.equal(loadRes.json?.level, 'idle');
        assert.equal(loadRes.json?.busy, false);

        // 2. Simulate busy vpn1 server -> async close queues without blocking, and immediate reopen succeeds!
        let simulatedBusy = true;
        const mgr = createLocalCloudSyncManager({
            stateDir: clientStateDir,
            getCloudConfig: () => ({ serverUrl: stack.serverUrl, tlsFingerprintSha256: '', knockToken: '' }),
            getSessionCookie: () => op.cookie,
            loadStudioState: () => clientStudioState,
            saveStudioState: (next) => { clientStudioState = next; },
            resolveProfileDir: (profile) => path.join(clientProfilesRoot, profile.id),
            isProfileRunning: () => false,
            machineName: 'Async-Mac',
            sleep: async () => {},
            lockWaitMaxMs: 50,
            sqliteSettleDelayMs: 0,
            busyBaseDelayMs: 5000,
            serverLoadProber: async () => (simulatedBusy
                ? { level: 'busy', busy: true, rttMs: 2200, recommendedDelayMs: 8000 }
                : { level: 'idle', busy: false, rttMs: 60, recommendedDelayMs: 0 })
        });

        const pull1 = await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        assert.equal(pull1.ok, true);
        mgr.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: pull1.leaseToken,
            baseArchiveSha256: pull1.baseArchiveSha256,
            accountUser: pull1.accountUser
        });

        // Edit local data and close asynchronously
        const localCookiePath = path.join(clientProfilesRoot, 'prof-reg-01', 'cookies.sqlite');
        fs.writeFileSync(localCookiePath, 'SESSION-1-PENDING-EDIT='.repeat(150));

        const closeAsync = await mgr.handleProfileSessionEnded('prof-reg-01', { asyncUpload: true });
        assert.equal(closeAsync.ok, true);
        assert.equal(closeAsync.queuedAsync, true);

        // Drain runs while server is busy -> defers politely instead of uploading or throwing
        await mgr.drainBackgroundUploads();
        const stBusy = mgr.getStatus();
        assert.equal(stBusy.pendingQueue.length, 1);
        assert.equal(stBusy.pendingQueue[0].deferred, true);
        assert.equal(stBusy.pendingQueue[0].serverBusy, true);

        // Immediate second open MUST succeed with 0 archive bytes and preserve SESSION-1-PENDING-EDIT!
        const reopen2 = await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        assert.equal(reopen2.ok, true);
        assert.equal(reopen2.reusedLocalPending, true);
        assert.equal(reopen2.cacheHit, true);
        assert.equal(reopen2.compressedBytes, 0);
        assert.ok(fs.readFileSync(localCookiePath, 'utf8').startsWith('SESSION-1-PENDING-EDIT='));

        mgr.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: reopen2.leaseToken,
            baseArchiveSha256: reopen2.baseArchiveSha256,
            accountUser: reopen2.accountUser,
            reusedLocalPending: true
        });
        assert.equal(mgr.getStatus().pendingQueue.length, 0, 'Pending ownership transfers to activeSessionJournal while running');

        // Make second edit and close async again
        fs.writeFileSync(localCookiePath, 'SESSION-2-COMBINED-EDIT='.repeat(150));
        await mgr.handleProfileSessionEnded('prof-reg-01', { asyncUpload: true });

        // Server becomes idle -> background drain uploads automatically!
        simulatedBusy = false;
        mgr.resumePendingSync('prof-reg-01');
        const drainDone = await mgr.drainBackgroundUploads();
        assert.equal(drainDone.ok, true);
        assert.equal(mgr.getStatus().pendingQueue.length, 0);
        const srvAfterDrain = fs.readFileSync(path.join(stack.serverProfilesRoot, 'prof-reg-01', 'cookies.sqlite'), 'utf8');
        assert.ok(srvAfterDrain.startsWith('SESSION-2-COMBINED-EDIT='));

        // 3. Verify cross-device conflict guard when another device diverges cloud while local edits are pending
        const pull3 = await mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' });
        mgr.markSessionLaunched('prof-reg-01', {
            profileName: '注册环境01',
            autoSync: true,
            leaseToken: pull3.leaseToken,
            baseArchiveSha256: pull3.baseArchiveSha256,
            accountUser: pull3.accountUser
        });
        fs.writeFileSync(localCookiePath, 'LOCAL-UNUPLOADED-CONFLICT='.repeat(120));
        simulatedBusy = true;
        await mgr.handleProfileSessionEnded('prof-reg-01', { asyncUpload: true });
        await mgr.drainBackgroundUploads();

        // Simulate another device modifying cloud profile data
        fs.writeFileSync(
            path.join(stack.serverProfilesRoot, 'prof-reg-01', 'cookies.sqlite'),
            'OTHER-DEVICE-REMOTE-EDIT='.repeat(120)
        );
        await assert.rejects(
            () => mgr.pullAndPrepareProfile({ profileId: 'prof-reg-01', profileName: '注册环境01' }),
            (err) => err?.status === 409 && err?.code === 'sync_version_conflict'
        );

        // 4. Verify admin download-to-local without acquiring lease (`acquireLease: false`)
        const adminStateDir = path.join(tmpDir, 'admin-state');
        const adminProfilesRoot = path.join(tmpDir, 'admin-profiles');
        let adminStudioState = { profiles: [], projects: [], proxies: [] };
        const adminMgr = createLocalCloudSyncManager({
            stateDir: adminStateDir,
            getCloudConfig: () => ({ serverUrl: stack.serverUrl, tlsFingerprintSha256: '', knockToken: '' }),
            getSessionCookie: () => stack.adminCookie,
            loadStudioState: () => adminStudioState,
            saveStudioState: (next) => { adminStudioState = next; },
            resolveProfileDir: (profile) => path.join(adminProfilesRoot, profile.id),
            isProfileRunning: () => false,
            machineName: 'Admin-Mac',
            sleep: async () => {}
        });
        const adminDownload = await adminMgr.pullAndPrepareProfile({
            profileId: 'prof-reg-01',
            profileName: '注册环境01',
            acquireLease: false,
            forceTakeover: true
        });
        assert.equal(adminDownload.ok, true);
        assert.ok(
            fs.readFileSync(path.join(adminProfilesRoot, 'prof-reg-01', 'cookies.sqlite'), 'utf8')
                .startsWith('OTHER-DEVICE-REMOTE-EDIT=')
        );
        adminMgr.dispose();
        mgr.dispose();

        // 5. Verify Cloud Console HTML gates `pull-local-profile` to admins and authorized launch users,
        //    and hides `launch-profile` from non-admins ONLY when local runner is ready
        //    (non-admins on cloud-only clients or web browsers must still get the cloud launch button).
        const html = fs.readFileSync(path.resolve('ops/cloud-server/public/index.html'), 'utf8');
        assert.ok(
            html.includes("const canShowAdminLocalPull = Boolean(state.isAdmin || perms.has('launch'));") ||
            html.includes('const canShowAdminLocalPull = Boolean(state.isAdmin);')
        );
        assert.ok(
            html.includes(
                'const canShowCloudLaunch = Boolean(state.isAdmin) || !localReady || Boolean(cs?.active && cs.user_id === state.me?.id);'
            )
        );
        assert.ok(html.includes('canShowAdminLocalPull && localReady && !isRunningLocallyHere'));
        assert.ok(html.includes('canShowCloudLaunch && canLaunch && !isRunningLocallyHere'));
        assert.ok(html.includes('data-action="pull-local-profile"'));
    } finally {
        await stack.gw.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('v1.1.19 12Mbps watermark bandwidth policy & real byte-level pacing on server + client', async () => {
    // 1. Pure 4-tier watermark policy verification on 12 Mbps up/down link (1,500,000 B/s)
    const pIdle = computeBandwidthWatermarkPolicy({ upMbps: 12, downMbps: 12, rxBps: 100_000, txBps: 50_000 });
    assert.equal(pIdle.level, 'idle');
    assert.equal(pIdle.busy, false);
    assert.equal(pIdle.recommendedUploadBps, 975_000);
    assert.equal(pIdle.recommendedDownloadBps, 1_125_000);

    const pMod = computeBandwidthWatermarkPolicy({ upMbps: 12, downMbps: 12, rxBps: 750_000, txBps: 100_000 });
    assert.equal(pMod.level, 'moderate');
    assert.equal(pMod.busy, false);
    assert.equal(pMod.recommendedUploadBps, 630_000);
    assert.equal(pMod.highWatermarkPct, 80);

    // 72% watermark stays moderate (non-busy) under the 80% high watermark threshold
    const pUnderHigh = computeBandwidthWatermarkPolicy({ upMbps: 12, downMbps: 12, rxBps: 1_080_000, txBps: 100_000 });
    assert.equal(pUnderHigh.level, 'moderate');
    assert.equal(pUnderHigh.busy, false);

    // 82% watermark triggers high (busy)
    const pHigh = computeBandwidthWatermarkPolicy({ upMbps: 12, downMbps: 12, rxBps: 1_230_000, txBps: 100_000 });
    assert.equal(pHigh.level, 'high');
    assert.equal(pHigh.busy, true);
    assert.equal(pHigh.recommendedUploadBps, 330_000);
    assert.ok(pHigh.recommendedDelayMs >= 4500);

    // 94% watermark triggers critical (busy)
    const pCrit = computeBandwidthWatermarkPolicy({ upMbps: 12, downMbps: 12, rxBps: 1_410_000, txBps: 1_410_000, activeUploads: 2 });
    assert.equal(pCrit.level, 'critical');
    assert.equal(pCrit.busy, true);
    assert.ok(pCrit.recommendedUploadBps <= 180_000);
    assert.ok(pCrit.recommendedDownloadBps <= 300_000);

    // 2. Live gateway /api/sync/load bandwidth telemetry + real client paced upload timing
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-v1119-'));
    const stack = await createTestCloudStack(tmpDir);
    try {
        const loadRes = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/load',
            method: 'GET',
            cookie: stack.adminCookie
        });
        assert.equal(loadRes.status, 200);
        assert.equal(loadRes.json?.bandwidth?.upMbps, 12);
        assert.equal(loadRes.json?.bandwidth?.downMbps, 12);
        assert.equal(loadRes.json?.bandwidth?.highWatermarkPct, 80);
        assert.ok(loadRes.json?.recommendedUploadBps > 0);
        assert.ok(loadRes.json?.recommendedDownloadBps > 0);

        // Verify real client-side byte pacing in requestCloudGatewayBinary (128 KB @ 256 KB/s -> >= 250ms)
        const payload = Buffer.alloc(128 * 1024, 0x41);
        const t0 = Date.now();
        await requestCloudGatewayBinary(stack.serverUrl, {
            path: '/api/sync/push-profile',
            method: 'POST',
            cookie: stack.adminCookie,
            contentType: 'application/octet-stream',
            body: payload,
            maxBytesPerSec: 256 * 1024,
            timeoutMs: 10_000
        }).catch(() => {});
        const elapsedMs = Date.now() - t0;
        assert.ok(elapsedMs >= 250, `Expected paced 128KB @ 256KB/s upload to take >=250ms, got ${elapsedMs}ms`);
    } finally {
        await stack.gw.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
