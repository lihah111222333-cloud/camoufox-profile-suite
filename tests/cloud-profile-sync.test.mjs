import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';
import zlib from 'node:zlib';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import {
    extractCloudSessionCookieFromHeaders,
    proxyCloudHttpRequest,
    requestCloudGatewayBinary,
    requestCloudGatewayJson
} from '../fingerprint/desktop/cloud-bridge.mjs';
import {
    SYNC_FRAME_CONTENT_TYPE,
    createZstdDuplexManager,
    decodeSyncBinaryFrame,
    encodeSyncBinaryFrame
} from '../fingerprint/shared/zstd-duplex-dict.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function makeMockStreamManager(activeSessions = new Map()) {
    return {
        getSession: (pid) => activeSessions.get(pid) || null,
        listSessions: () => [...activeSessions.values()],
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async () => { throw new Error('unused'); },
        stopStreamSession: async () => ({ stopped: true }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => { activeSessions.clear(); }
    };
}

function makeSampleBundle(overrides = {}) {
    return {
        format: 'camoufox-profile-sync-v1',
        exportedAt: '2026-12-08T12:00:00.000Z',
        profile: {
            id: 'camoufox-local-001',
            name: '本地运营环境01',
            project_id: 'proj-local-1',
            notes: '测试备注',
            status: 'ready',
            tags: ['us', 'gmail'],
            account_email: 'local01@example.com',
            account_password: 'secret-password',
            account_totp: 'JBSWY3DPEHPK3PXP'
        },
        project: { id: 'proj-local-1', name: '本地组A' },
        proxy: {
            id: 'px-local-1',
            name: 'US-Resi-01',
            kind: 'socks5',
            host: '198.51.100.10',
            port: 1080,
            username: 'u1',
            password: 'p1'
        },
        dataArchiveBase64: Buffer.from('fake-gzip-tarball-payload').toString('base64'),
        dataArchiveSha256: '0'.repeat(64),
        dataArchiveBytes: 25,
        ...overrides
    };
}

test('admin-only profile sync endpoints enforce 401/403, forward RPCs with 120s timeout, invalidate cache, and log audit', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-sync-gw-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'initial-admin.json');

    const rpcCalls = [];
    const mockProjects = [
        { id: 'proj-1', name: '云端组A', profile_count: 2 },
        { id: 'proj-2', name: '云端组B', profile_count: 0 }
    ];
    const mockProxies = [
        {
            id: 'px-1',
            name: 'US-01',
            kind: 'socks5',
            host: '203.0.113.10',
            port: 1080,
            username: 'proxyuser',
            password: 'super-secret-proxy-pass'
        },
        {
            id: 'px-2',
            name: 'JP-01',
            kind: 'http',
            host: '203.0.113.20',
            port: 8080
        }
    ];
    const mockProfiles = [
        {
            id: 'prof-1',
            name: '云端环境01',
            serial_number: 9,
            account_password: 'not-for-list',
            account_totp: 'not-for-list',
            project_id: 'proj-1',
            proxy_id: 'px-1',
            status: 'active',
            tags: ['vip', 'us'],
            notes: '主号',
            updated_at: '2026-12-08T11:30:00.000Z',
            running: false,
            account_email: 'cloud01@example.com'
        },
        {
            id: 'prof-2',
            name: '云端环境02',
            project_id: 'proj-1',
            project_name: '云端组A',
            proxy_id: 'px-2',
            status: '',
            tags: [],
            notes: '',
            last_opened_at: '2026-12-08T10:00:00.000Z',
            running: false,
            account_email: ''
        }
    ];

    const activeSessions = new Map([
        ['prof-2', { profileId: 'prof-2', userId: 'someone', username: 'op', wsClients: new Set(), startedAt: new Date().toISOString() }]
    ]);

    const exportedBundle = {
        format: 'camoufox-profile-sync-v1',
        exportedAt: '2026-12-08T13:00:00.000Z',
        profile: {
            id: 'prof-1',
            name: '云端环境01',
            account_email: 'cloud01@example.com'
        },
        project: { id: 'proj-1', name: '云端组A' },
        proxy: mockProxies[0],
        dataArchiveBase64: Buffer.from('exported-archive-bytes').toString('base64'),
        dataArchiveSha256: 'a'.repeat(64),
        dataArchiveBytes: 4096
    };

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: makeMockStreamManager(activeSessions),
        backendRpc: async (method, params, options) => {
            rpcCalls.push({ method, params, options });
            if (method === 'profiles') return mockProfiles;
            if (method === 'projects') return mockProjects;
            if (method === 'proxies') return mockProxies;
            if (method === 'import_profile_sync_bundle') {
                const isClone = params.mode === 'clone';
                return {
                    ok: true,
                    action: isClone ? 'cloned' : 'updated',
                    profileId: isClone ? 'camoufox-cloned-999' : (params.bundle.profile.id || 'camoufox-new-001'),
                    profileName: params.bundle.profile.name,
                    proxyId: 'px-1',
                    projectId: params.targetProjectId || 'proj-1',
                    dataBytes: params.bundle.dataArchiveBytes || 0
                };
            }
            if (method === 'export_profile_sync_bundle') {
                if (params.profileId === 'prof-busy') {
                    const err = new Error('请先关闭该浏览器环境再同步');
                    err.status = 409;
                    throw err;
                }
                if (params.profileId !== 'prof-1') {
                    const err = new Error('Profile not found');
                    err.status = 404;
                    throw err;
                }
                return exportedBundle;
            }
            return { ok: true };
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;
    const wsBase = `ws://127.0.0.1:${port}`;

    try {
        // 1. Unauthenticated requests -> 401 on all 3 endpoints
        const unauthList = await fetch(`${base}/api/admin/sync/profiles`);
        assert.equal(unauthList.status, 401);

        const unauthPush = await fetch(`${base}/api/admin/sync/push-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ bundle: makeSampleBundle() })
        });
        assert.equal(unauthPush.status, 401);

        const unauthPull = await fetch(`${base}/api/admin/sync/pull-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ profileId: 'prof-1' })
        });
        assert.equal(unauthPull.status, 401);
        assert.equal(rpcCalls.length, 0);

        // 2. Login as owner admin & create non-admin sub-account (member) with broad project grants
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const adminLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(adminLogin.status, 200);
        const adminCookie = adminLogin.headers.get('set-cookie').split(';')[0];

        const memberCreate = await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({
                display_name: '子账号操作员',
                role: 'member',
                project_grants: [{
                    project_id: 'proj-1',
                    perms: ['view', 'launch', 'edit_profile', 'reveal_secrets', 'export_cookies']
                }]
            })
        });
        assert.equal(memberCreate.status, 201);
        const memberData = await memberCreate.json();

        const memberLogin = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(memberData.credentials)
        });
        assert.equal(memberLogin.status, 200);
        const memberCookie = memberLogin.headers.get('set-cookie').split(';')[0];

        // 3. Non-admin member -> 403 on all 3 endpoints, zero backend sync RPCs invoked
        const memberList = await fetch(`${base}/api/admin/sync/profiles`, {
            headers: { Cookie: memberCookie }
        });
        assert.equal(memberList.status, 403);

        const memberPush = await fetch(`${base}/api/admin/sync/push-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
            body: JSON.stringify({ bundle: makeSampleBundle() })
        });
        assert.equal(memberPush.status, 403);

        const memberPull = await fetch(`${base}/api/admin/sync/pull-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: memberCookie },
            body: JSON.stringify({ profileId: 'prof-1' })
        });
        assert.equal(memberPull.status, 403);
        assert.equal(rpcCalls.length, 0);

        // 4. Admin GET /api/admin/sync/profiles -> 200 with full metadata & proxy_label
        const listRes = await fetch(`${base}/api/admin/sync/profiles`, {
            headers: { Cookie: adminCookie }
        });
        assert.equal(listRes.status, 200);
        const listBody = await listRes.json();
        assert.equal(listBody.ok, true);
        assert.equal(listBody.profiles.length, 2);
        assert.equal(listBody.projects.length, 2);
        assert.equal(listBody.proxies.length, 2);

        const p1 = listBody.profiles.find((p) => p.id === 'prof-1');
        assert.deepEqual(p1, {
            id: 'prof-1',
            name: '云端环境01',
            serial_number: 9,
            project_id: 'proj-1',
            project_name: '云端组A',
            proxy_id: 'px-1',
            proxy_label: 'socks5://203.0.113.10:1080',
            status: 'active',
            tags: ['vip', 'us'],
            notes: '主号',
            updated_at: '2026-12-08T11:30:00.000Z',
            last_opened_at: null,
            running: false,
            local_session_active: false,
            account_email: 'cloud01@example.com'
        });

        const p2 = listBody.profiles.find((p) => p.id === 'prof-2');
        assert.equal(p2.proxy_label, 'http://203.0.113.20:8080');
        assert.equal(p2.running, true); // active cloud stream session marks running=true
        assert.equal(p2.updated_at, '2026-12-08T10:00:00.000Z');
        assert.equal(p2.last_opened_at, p2.updated_at);
        assert.equal(p2.account_email, null);

        // Proxy list includes label without leaking password
        const px1 = listBody.proxies.find((px) => px.id === 'px-1');
        assert.equal(px1.label, 'socks5://203.0.113.10:1080');
        assert.equal('password' in px1, false);

        // 5. Validation errors on push-profile & pull-profile -> 400
        const badFormat = await fetch(`${base}/api/admin/sync/push-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ bundle: { format: 'wrong-v0', profile: { name: 'x' } } })
        });
        assert.equal(badFormat.status, 400);

        const missingName = await fetch(`${base}/api/admin/sync/push-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ bundle: { format: 'camoufox-profile-sync-v1', profile: { id: 'x', name: '   ' } } })
        });
        assert.equal(missingName.status, 400);

        const badMode = await fetch(`${base}/api/admin/sync/push-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ bundle: makeSampleBundle(), mode: 'overwrite_all' })
        });
        assert.equal(badMode.status, 400);

        const missingPullId = await fetch(`${base}/api/admin/sync/pull-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ profileId: '' })
        });
        assert.equal(missingPullId.status, 400);

        // 6. Verify profile cache is currently warm (GET /api/admin/sync/profiles populated it)
        const profilesCallsBeforeWs = rpcCalls.filter((c) => c.method === 'profiles').length;
        // Attempt WS upgrade for prof-1 (no active stream -> 409, but exercises getProfileMeta cache hit!)
        await new Promise((resolve) => {
            const ws = new WebSocket(`${wsBase}/ws/vnc/prof-1`, {
                headers: { Cookie: adminCookie, Origin: base }
            });
            ws.on('unexpected-response', (_req, res) => {
                assert.equal(res.statusCode, 409);
                resolve();
            });
            ws.on('error', () => resolve());
        });
        assert.equal(
            rpcCalls.filter((c) => c.method === 'profiles').length,
            profilesCallsBeforeWs,
            'profileMetaCache should serve cached profile without calling backend profiles RPC'
        );

        // 7. Admin POST /api/admin/sync/push-profile with > 2 MB payload (proving 192 MB body cap works)
        const largeArchive = Buffer.alloc(3 * 1024 * 1024, 0x41); // 3 MB -> ~4 MB base64 (> default 2 MB JSON cap)
        const pushBundle = makeSampleBundle({
            dataArchiveBase64: largeArchive.toString('base64'),
            dataArchiveBytes: largeArchive.length
        });
        const pushRes = await fetch(`${base}/api/admin/sync/push-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({
                bundle: pushBundle,
                mode: 'clone',
                targetProjectId: 'proj-2'
            })
        });
        assert.equal(pushRes.status, 200);
        const pushBody = await pushRes.json();
        assert.equal(pushBody.ok, true);
        assert.equal(pushBody.action, 'cloned');
        assert.equal(pushBody.profileId, 'camoufox-cloned-999');
        assert.equal(pushBody.projectId, 'proj-2');
        assert.equal(pushBody.dataBytes, largeArchive.length);

        const pushRpc = rpcCalls.find((c) => c.method === 'import_profile_sync_bundle');
        assert.ok(pushRpc);
        assert.equal(pushRpc.params.mode, 'clone');
        assert.equal(pushRpc.params.targetProjectId, 'proj-2');
        assert.equal(pushRpc.params.bundle.format, 'camoufox-profile-sync-v1');
        assert.equal(pushRpc.options?.timeoutMs, 120_000);

        // 8. Verify push-profile invalidated profileMetaCache -> next WS upgrade MUST re-fetch profiles RPC
        await new Promise((resolve) => {
            const ws = new WebSocket(`${wsBase}/ws/vnc/prof-1`, {
                headers: { Cookie: adminCookie, Origin: base }
            });
            ws.on('unexpected-response', (_req, res) => {
                assert.equal(res.statusCode, 409);
                resolve();
            });
            ws.on('error', () => resolve());
        });
        assert.equal(
            rpcCalls.filter((c) => c.method === 'profiles').length,
            profilesCallsBeforeWs + 1,
            'push-profile must call invalidateProfileCache() so next getProfileMeta refreshes from backend'
        );

        // 9. Admin POST /api/admin/sync/push-profile default mode='upsert' & targetProjectId=null
        const defaultPushRes = await fetch(`${base}/api/admin/sync/push-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ bundle: makeSampleBundle() })
        });
        assert.equal(defaultPushRes.status, 200);
        const lastPushRpc = rpcCalls.filter((c) => c.method === 'import_profile_sync_bundle').at(-1);
        assert.equal(lastPushRpc.params.mode, 'upsert');
        assert.equal(lastPushRpc.params.targetProjectId, null);
        assert.equal(lastPushRpc.options?.timeoutMs, 120_000);

        // 10. Admin POST /api/admin/sync/pull-profile -> 200 with bundle & 120s timeout
        const pullRes = await fetch(`${base}/api/admin/sync/pull-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ profileId: 'prof-1' })
        });
        assert.equal(pullRes.status, 200);
        const pullBody = await pullRes.json();
        assert.equal(pullBody.ok, true);
        assert.deepEqual(pullBody.bundle, exportedBundle);

        const pullRpc = rpcCalls.find((c) => c.method === 'export_profile_sync_bundle');
        assert.ok(pullRpc);
        assert.deepEqual(pullRpc.params, { profileId: 'prof-1' });
        assert.equal(pullRpc.options?.timeoutMs, 120_000);

        // 11. Backend 409/404 errors propagate cleanly on pull-profile
        const busyPull = await fetch(`${base}/api/admin/sync/pull-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ profileId: 'prof-busy' })
        });
        assert.equal(busyPull.status, 409);

        // 12. Verify audit log entries for sync.push_profile and sync.pull_profile
        const auditRes = await fetch(`${base}/api/admin/audit?limit=50`, {
            headers: { Cookie: adminCookie }
        });
        assert.equal(auditRes.status, 200);
        const auditLogs = (await auditRes.json()).logs;

        const pushAudit = auditLogs.find((l) => l.action === 'sync.push_profile' && l.target === 'camoufox-cloned-999');
        assert.ok(pushAudit, 'Expected sync.push_profile audit log');
        const pushDetail = typeof pushAudit.detail === 'string' ? JSON.parse(pushAudit.detail) : pushAudit.detail;
        assert.deepEqual(pushDetail, {
            profileId: 'camoufox-cloned-999',
            profileName: '本地运营环境01',
            mode: 'clone',
            dataBytes: largeArchive.length
        });

        const pullAudit = auditLogs.find((l) => l.action === 'sync.pull_profile' && l.target === 'prof-1');
        assert.ok(pullAudit, 'Expected sync.pull_profile audit log');
        const pullDetail = typeof pullAudit.detail === 'string' ? JSON.parse(pullAudit.detail) : pullAudit.detail;
        assert.deepEqual(pullDetail, {
            profileId: 'prof-1',
            profileName: '云端环境01',
            dataBytes: 4096
        });
    } finally {
        await gateway.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('cloud gateway forwards sync RPCs over real HTTP backendUrl with internal token', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-sync-http-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'initial-admin.json');
    const internalToken = 'test-internal-secret-token';
    const receivedRequests = [];

    const mockBackend = http.createServer((req, res) => {
        if (req.url === '/rpc' && req.method === 'POST') {
            const chunks = [];
            req.on('data', (c) => chunks.push(c));
            req.on('end', () => {
                const payload = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                receivedRequests.push({
                    token: req.headers['x-camoufox-internal-token'],
                    method: payload.method,
                    params: payload.params
                });
                let result = { ok: true };
                if (payload.method === 'export_profile_sync_bundle') {
                    result = makeSampleBundle({ profile: { id: payload.params.profileId, name: 'HTTP远端环境' } });
                } else if (payload.method === 'import_profile_sync_bundle') {
                    result = {
                        ok: true,
                        action: 'created',
                        profileId: payload.params.bundle.profile.id,
                        profileName: payload.params.bundle.profile.name,
                        dataBytes: payload.params.bundle.dataArchiveBytes
                    };
                }
                const body = JSON.stringify({ result });
                res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(body)) });
                res.end(body);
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
        internalToken,
        useTls: false,
        disableDirectEgress: true,
        streamManager: makeMockStreamManager()
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const gwPort = gateway.server.address().port;
    const base = `http://127.0.0.1:${gwPort}`;

    try {
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const loginRes = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(loginRes.status, 200);
        const adminCookie = loginRes.headers.get('set-cookie').split(';')[0];

        const pushRes = await fetch(`${base}/api/admin/sync/push-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ bundle: makeSampleBundle(), mode: 'upsert' })
        });
        assert.equal(pushRes.status, 200);
        assert.equal((await pushRes.json()).action, 'created');

        const pullRes = await fetch(`${base}/api/admin/sync/pull-profile`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
            body: JSON.stringify({ profileId: 'prof-http-1' })
        });
        assert.equal(pullRes.status, 200);
        const pullBody = await pullRes.json();
        assert.equal(pullBody.ok, true);
        assert.equal(pullBody.bundle.profile.name, 'HTTP远端环境');

        assert.equal(receivedRequests.length, 2);
        assert.equal(receivedRequests[0].token, internalToken);
        assert.equal(receivedRequests[0].method, 'import_profile_sync_bundle');
        assert.equal(receivedRequests[1].token, internalToken);
        assert.equal(receivedRequests[1].method, 'export_profile_sync_bundle');
    } finally {
        await gateway.close();
        await new Promise((resolve) => mockBackend.close(() => resolve()));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

function getUnusedPort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.listen(0, '127.0.0.1', () => {
            const { port } = srv.address();
            srv.close((err) => (err ? reject(err) : resolve(port)));
        });
        srv.on('error', reject);
    });
}

async function waitForHealth(baseUrl, timeoutMs = 15_000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            const res = await fetch(`${baseUrl}/api/health`);
            if (res.ok) return await res.json();
        } catch {}
        await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`Timed out waiting for ${baseUrl}/api/health`);
}

test('cloud-bridge requestCloudGatewayJson and proxyCloudHttpRequest capture & clear session cookie', async () => {
    const seen = [];
    const upstream = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            seen.push({
                method: req.method,
                url: req.url,
                origin: req.headers.origin,
                cookie: req.headers.cookie || '',
                body: Buffer.concat(chunks).toString('utf8')
            });
            if (req.url === '/api/auth/login' && req.method === 'POST') {
                res.writeHead(200, {
                    'Content-Type': 'application/json',
                    'Set-Cookie': 'cfx_cloud_token=tok-admin-123; Path=/; HttpOnly; SameSite=Lax'
                });
                res.end(JSON.stringify({ ok: true }));
                return;
            }
            if (req.url === '/api/auth/logout' && req.method === 'POST') {
                res.writeHead(200, {
                    'Content-Type': 'application/json',
                    'Set-Cookie': 'cfx_cloud_token=; Path=/; Max-Age=0; HttpOnly'
                });
                res.end(JSON.stringify({ ok: true }));
                return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, echoCookie: req.headers.cookie || '' }));
        });
    });
    await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
    const upstreamUrl = `http://127.0.0.1:${upstream.address().port}`;

    const capturedCookies = [];
    const proxyServer = http.createServer((req, res) => {
        proxyCloudHttpRequest(req, res, {
            serverUrl: upstreamUrl,
            proxyPrefix: '/cloud-proxy',
            onCloudSessionCookie: (cookiePair) => capturedCookies.push(cookiePair)
        });
    });
    await new Promise((r) => proxyServer.listen(0, '127.0.0.1', r));
    const proxyUrl = `http://127.0.0.1:${proxyServer.address().port}`;

    try {
        // Direct JSON helper sets Origin, Content-Type, Cookie and returns parsed json
        const jsonRes = await requestCloudGatewayJson(upstreamUrl, {
            path: '/api/echo',
            method: 'POST',
            cookie: 'cfx_cloud_token=abc',
            body: { hello: 'world' }
        });
        assert.equal(jsonRes.status, 200);
        assert.equal(jsonRes.json.echoCookie, 'cfx_cloud_token=abc');
        assert.equal(seen[0].origin, upstreamUrl);

        // Login via proxy captures cfx_cloud_token=tok-admin-123
        const loginRes = await fetch(`${proxyUrl}/cloud-proxy/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'admin', password: 'pw' })
        });
        assert.equal(loginRes.status, 200);
        assert.equal(capturedCookies.at(-1), 'cfx_cloud_token=tok-admin-123');

        // Logout via proxy clears session cookie with empty string
        const logoutRes = await fetch(`${proxyUrl}/cloud-proxy/api/auth/logout`, { method: 'POST' });
        assert.equal(logoutRes.status, 200);
        assert.equal(capturedCookies.at(-1), '');

        assert.equal(
            extractCloudSessionCookieFromHeaders({ 'set-cookie': ['other=1; Path=/', 'cfx_cloud_token=xyz999; HttpOnly'] }),
            'cfx_cloud_token=xyz999'
        );
        assert.equal(
            extractCloudSessionCookieFromHeaders({ 'set-cookie': 'cfx_cloud_token=dead; Max-Age=0; Path=/' }),
            ''
        );
    } finally {
        await new Promise((r) => proxyServer.close(() => r()));
        await new Promise((r) => upstream.close(() => r()));
    }
});

test('end-to-end bidirectional Local Studio <-> Cloud Gateway <-> Cloud Studio profile sync', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-e2e-sync-'));
    const localHome = path.join(tmpRoot, 'local-home');
    const cloudHome = path.join(tmpRoot, 'cloud-home');
    const gwDir = path.join(tmpRoot, 'gw');
    fs.mkdirSync(localHome, { recursive: true });
    fs.mkdirSync(cloudHome, { recursive: true });
    fs.mkdirSync(gwDir, { recursive: true });

    const localPort = await getUnusedPort();
    const cloudBackendPort = await getUnusedPort();
    const internalToken = 'e2e-internal-token-12345';
    const serverScript = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs');

    const cloudBackendProc = spawn(process.execPath, [serverScript], {
        cwd: REPO_ROOT,
        env: {
            ...process.env,
            HOME: cloudHome,
            XDG_STATE_HOME: path.join(cloudHome, '.local', 'state'),
            CAMOUFOX_UI_PORT: String(cloudBackendPort),
            CAMOUFOX_CLOUD_MODE: '1',
            CAMOUFOX_DISABLE_DIRECT_EGRESS: '1',
            STUDIO_INTERNAL_TOKEN: internalToken,
            CAMOUFOX_DISABLE_AUTO_RELOAD: '1'
        },
        stdio: 'pipe'
    });

    const localStudioProc = spawn(process.execPath, [serverScript], {
        cwd: REPO_ROOT,
        env: {
            ...process.env,
            HOME: localHome,
            XDG_STATE_HOME: path.join(localHome, '.local', 'state'),
            CAMOUFOX_UI_PORT: String(localPort),
            CAMOUFOX_DISABLE_AUTO_RELOAD: '1'
        },
        stdio: 'pipe'
    });

    const dbPath = path.join(gwDir, 'cloud.sqlite');
    const credsPath = path.join(gwDir, 'initial-admin.json');
    let gateway = null;

    const localBase = `http://127.0.0.1:${localPort}`;
    const cloudBackendBase = `http://127.0.0.1:${cloudBackendPort}`;

    async function localRpc(method, params = {}) {
        const res = await fetch(`${localBase}/rpc`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ method, params })
        });
        const data = await res.json();
        return { status: res.status, ...data };
    }

    try {
        await Promise.all([
            waitForHealth(localBase),
            waitForHealth(cloudBackendBase)
        ]);

        gateway = createCloudGateway({
            dbPath,
            credentialsFile: credsPath,
            backendUrl: cloudBackendBase,
            internalToken,
            useTls: false,
            disableDirectEgress: true,
            streamManager: makeMockStreamManager()
        });
        await new Promise((r) => gateway.server.listen(0, '127.0.0.1', r));
        const gwBase = `http://127.0.0.1:${gateway.server.address().port}`;
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));

        // Verify CLOUD_MODE backend refuses desktop-only cloud_sync_status RPC
        const cloudModeRefusal = await fetch(`${cloudBackendBase}/rpc`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Camoufox-Internal-Token': internalToken
            },
            body: JSON.stringify({ method: 'cloud_sync_status', params: {} })
        });
        assert.equal(cloudModeRefusal.status, 403);

        // Configure local studio to point at our test Cloud Gateway
        const saveCfg = await localRpc('cloud_save_config', {
            serverUrl: gwBase,
            knockToken: '',
            tlsFingerprintSha256: ''
        });
        assert.equal(saveCfg.status, 200);

        // Before login: connected=true, loggedIn=false
        const stBefore = await localRpc('cloud_sync_status');
        assert.equal(stBefore.status, 200);
        assert.equal(stBefore.result.connected, true);
        assert.equal(stBefore.result.loggedIn, false);
        assert.equal(stBefore.result.isAdmin, false);

        // Log in through /cloud-proxy (simulating embedded Cloud Console iframe login)
        const proxyLogin = await fetch(`${localBase}/cloud-proxy/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(proxyLogin.status, 200);

        // cloud_sync_status MUST automatically reuse captured admin cookie without double login!
        const stAfterProxy = await localRpc('cloud_sync_status');
        assert.equal(stAfterProxy.status, 200);
        assert.equal(stAfterProxy.result.connected, true);
        assert.equal(stAfterProxy.result.loggedIn, true);
        assert.equal(stAfterProxy.result.isAdmin, true);
        assert.equal(stAfterProxy.result.username, ownerCreds.username);

        // Create a local project, proxy, and profile with real browser-data files
        const projRes = await localRpc('create_project', { name: 'E2E同步组' });
        assert.equal(projRes.status, 200);
        const proxyRes = await localRpc('save_proxy', {
            proxy: {
                name: 'US-E2E-Proxy',
                kind: 'socks5',
                host: '198.51.100.77',
                port: 1080,
                username: 'u-e2e',
                password: 'p-e2e'
            }
        });
        assert.equal(proxyRes.status, 200);
        const profRes = await localRpc('save_profile', {
            profile: {
                name: 'E2E双向同步环境',
                project_id: projRes.result.id,
                proxy_id: proxyRes.result.id,
                account_email: 'sync-e2e@example.com',
                notes: 'round-trip test',
                tags: ['sync', 'e2e']
            }
        });
        assert.equal(profRes.status, 200);
        const localProfileId = profRes.result.id;

        // Write cookies.sqlite into the exact browser-data dir used by local server.mjs
        const localBrowserDataDir = process.platform === 'darwin'
            ? path.join(localHome, 'Library', 'Caches', 'CamoufoxStudio', 'profiles', localProfileId, 'browser-data')
            : path.join(localHome, '.local', 'state', 'gmail-account-creator', 'profiles', localProfileId, 'browser-data');
        fs.mkdirSync(localBrowserDataDir, { recursive: true });
        fs.writeFileSync(path.join(localBrowserDataDir, 'cookies.sqlite'), 'LOCAL_COOKIE_V1');

        // Push local -> cloud
        const pushRes = await localRpc('cloud_sync_push', {
            profileIds: [localProfileId],
            mode: 'upsert',
            targetProjectId: null
        });
        assert.equal(pushRes.status, 200);
        assert.equal(pushRes.result.ok, true);
        assert.equal(pushRes.result.results.length, 1);
        assert.equal(pushRes.result.results[0].ok, true);
        assert.equal(pushRes.result.results[0].action, 'created');
        assert.equal(pushRes.result.results[0].codec, 'tar.zst');
        assert.ok(pushRes.result.results[0].dataBytes > 0);
        assert.ok(pushRes.result.results[0].rawBytes > 0);
        assert.ok(pushRes.result.results[0].wireBytes > 0);
        assert.equal(typeof pushRes.result.results[0].savedPct, 'number');

        // List cloud profiles -> should show our pushed profile with proxy & project
        const listCloud = await localRpc('cloud_sync_list_cloud');
        assert.equal(listCloud.status, 200);
        const syncedCloudProf = listCloud.result.profiles.find((p) => p.id === localProfileId);
        assert.ok(syncedCloudProf, 'Pushed profile must exist in cloud list');
        assert.equal(syncedCloudProf.name, 'E2E双向同步环境');
        assert.equal(syncedCloudProf.project_name, 'E2E同步组');
        assert.equal(syncedCloudProf.proxy_label, 'socks5://198.51.100.77:1080');

        // A member creates a second environment from a different client. The admin must see
        // its summary immediately, even though nothing was pulled to this desktop.
        const post = (route, body, cookie) => fetch(gwBase + route, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...(cookie && { Cookie: cookie }) },
            body: JSON.stringify(body)
        });
        const member = await post('/api/admin/users', {
            display_name: 'Profile creator', role: 'member',
            project_grants: [{ project_id: syncedCloudProf.project_id, perms: ['view', 'create_profile'] }]
        }, proxyLogin.headers.get('set-cookie').split(';')[0]);
        assert.equal(member.status, 201);
        const login = await post('/api/auth/login', (await member.json()).credentials);
        assert.equal(login.status, 200);
        const memberCookie = login.headers.get('set-cookie').split(';')[0];
        const create = await post('/api/profiles', {
            name: 'Member profile', project_id: syncedCloudProf.project_id, proxy_id: syncedCloudProf.proxy_id,
            notes: 'Created in User Mode'
        }, memberCookie);
        assert.equal(create.status, 201);
        const { profile: { id } } = await create.json();
        const memberList = await fetch(gwBase + '/api/profiles', { headers: { Cookie: memberCookie } });
        assert.equal(memberList.status, 200);
        const profile = (await memberList.json()).profiles.find(p => p.id === id);
        assert.ok(profile.serial_number > 0);
        const refreshed = await localRpc('cloud_sync_list_cloud');
        assert.equal(refreshed.status, 200);
        const summary = refreshed.result.profiles.find(p => p.id === profile.id);
        assert.equal(summary.name, 'Member profile');
        assert.equal(summary.serial_number, profile.serial_number);
        assert.equal(summary.notes, 'Created in User Mode');
        assert.equal('account_password' in summary, false);
        assert.equal('account_totp' in summary, false);
        assert.equal((await localRpc('profiles')).result.some(p => p.id === profile.id), false);

        // Verify cookies.sqlite arrived intact on cloud server disk, then mutate it to verify pull
        const cloudBrowserDataDir = process.platform === 'darwin'
            ? path.join(cloudHome, 'Library', 'Caches', 'CamoufoxStudio', 'profiles', localProfileId, 'browser-data')
            : path.join(cloudHome, '.local', 'state', 'gmail-account-creator', 'profiles', localProfileId, 'browser-data');
        assert.equal(fs.readFileSync(path.join(cloudBrowserDataDir, 'cookies.sqlite'), 'utf8'), 'LOCAL_COOKIE_V1');
        fs.writeFileSync(path.join(cloudBrowserDataDir, 'cookies.sqlite'), 'CLOUD_COOKIE_V2');

        // Pull cloud -> local in clone mode
        const pullRes = await localRpc('cloud_sync_pull', {
            profileIds: [localProfileId],
            mode: 'clone',
            targetProjectId: null
        });
        assert.equal(pullRes.status, 200);
        assert.equal(pullRes.result.ok, true);
        assert.equal(pullRes.result.results[0].ok, true);
        assert.equal(pullRes.result.results[0].action, 'cloned');
        assert.equal(pullRes.result.results[0].codec, 'tar.zst');
        assert.ok(pullRes.result.results[0].rawBytes > 0);
        assert.ok(pullRes.result.results[0].wireBytes > 0);
        assert.equal(typeof pullRes.result.results[0].savedPct, 'number');
        const clonedId = pullRes.result.results[0].profileId;
        assert.notEqual(clonedId, localProfileId);

        const clonedBrowserDataDir = process.platform === 'darwin'
            ? path.join(localHome, 'Library', 'Caches', 'CamoufoxStudio', 'profiles', clonedId, 'browser-data')
            : path.join(localHome, '.local', 'state', 'gmail-account-creator', 'profiles', clonedId, 'browser-data');
        assert.equal(fs.readFileSync(path.join(clonedBrowserDataDir, 'cookies.sqlite'), 'utf8'), 'CLOUD_COOKIE_V2');
    } finally {
        if (gateway) await gateway.close();
        try { localStudioProc.kill('SIGTERM'); } catch {}
        try { cloudBackendProc.kill('SIGTERM'); } catch {}
        await new Promise((r) => setTimeout(r, 250));
        try { localStudioProc.kill('SIGKILL'); } catch {}
        try { cloudBackendProc.kill('SIGKILL'); } catch {}
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('gateway CFXS binary frame push/pull with xfrpc zstd-duplex-dict, 428 dict handshake, zstd list compression, and JSON zstd fallback', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-sync-cfxs-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'initial-admin.json');

    const rawTarBytes = Buffer.from('FAKE-TAR-PAYLOAD-'.repeat(400), 'utf8');
    const zstArchiveBuf = zlib.zstdCompressSync(rawTarBytes);
    const receivedBundles = [];

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: makeMockStreamManager(),
        telemetryDuplexOptions: { minSampleBytes: 512, refreshMs: 0 },
        backendRpc: async (method, params) => {
            if (method === 'profiles') {
                return Array.from({ length: 12 }, (_, i) => ({
                    id: `prof-${i}`,
                    name: `Cloud Profile ${i}`,
                    project_id: 'proj-1',
                    proxy_id: 'px-1',
                    status: 'active',
                    tags: ['us', 'gmail'],
                    notes: 'repeated profile metadata for zstd compression'
                }));
            }
            if (method === 'projects') return [{ id: 'proj-1', name: 'Cloud Group A' }];
            if (method === 'proxies') return [{ id: 'px-1', name: 'US-01', kind: 'socks5', host: '203.0.113.10', port: 1080 }];
            if (method === 'import_profile_sync_bundle') {
                receivedBundles.push(params);
                const decodedBuf = params.bundle?.dataArchiveBase64
                    ? Buffer.from(params.bundle.dataArchiveBase64, 'base64')
                    : Buffer.alloc(0);
                return {
                    ok: true,
                    action: 'updated',
                    profileId: params.bundle.profile.id,
                    profileName: params.bundle.profile.name,
                    codec: 'tar.zst',
                    rawBytes: params.bundle.dataArchiveRawBytes || rawTarBytes.length,
                    dataBytes: decodedBuf.length
                };
            }
            if (method === 'export_profile_sync_bundle') {
                return makeSampleBundle({
                    profile: { id: params.profileId, name: 'Binary Pull Profile', account_email: 'pull@example.com' },
                    dataArchiveCodec: 'tar.zst',
                    dataArchiveRawBytes: rawTarBytes.length,
                    dataArchiveBytes: zstArchiveBuf.length,
                    dataArchiveBase64: zstArchiveBuf.toString('base64')
                });
            }
            return { ok: true };
        }
    });

    await new Promise((r) => gateway.server.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${gateway.server.address().port}`;

    try {
        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const loginRes = await requestCloudGatewayJson(base, {
            path: '/api/auth/login',
            method: 'POST',
            body: ownerCreds
        });
        assert.equal(loginRes.status, 200);
        const adminCookie = extractCloudSessionCookieFromHeaders(loginRes.headers);
        assert.ok(adminCookie);

        // 1. GET /api/admin/sync/profiles honors Accept-Encoding: zstd
        const listRes = await requestCloudGatewayBinary(base, {
            path: '/api/admin/sync/profiles',
            method: 'GET',
            cookie: adminCookie,
            accept: 'application/json',
            headers: { 'Accept-Encoding': 'zstd' }
        });
        assert.equal(listRes.status, 200);
        assert.equal(listRes.headers['content-encoding'], 'zstd');
        assert.equal(listRes.json.ok, true);
        assert.equal(listRes.json.profiles.length, 12);
        assert.ok(listRes.wireBytes < listRes.body.length);

        // 2. Train client TX dict & send CFXS binary frame -> 428 dict_missing -> register dict -> 200 OK
        const clientDuplex = createZstdDuplexManager({ role: 'client', minSampleBytes: 512, refreshMs: 0 });
        const metaBundle = makeSampleBundle({
            dataArchiveCodec: 'tar.zst',
            dataArchiveRawBytes: rawTarBytes.length,
            dataArchiveBytes: zstArchiveBuf.length,
            dataArchiveBase64: null
        });
        const metaPayload = { mode: 'upsert', targetProjectId: null, bundle: metaBundle };
        const metaSample = Buffer.from(JSON.stringify(metaPayload), 'utf8');
        for (let i = 0; i < 6; i += 1) clientDuplex.feedSample(metaSample);
        const txDict = clientDuplex.forceTrain({ bypassNovelty: true });
        assert.ok(txDict);

        const encoded = encodeSyncBinaryFrame({
            meta: metaPayload,
            archiveBuffer: zstArchiveBuf,
            duplex: clientDuplex,
            feedToTrainer: false
        });
        assert.equal(encoded.metaEncoding, 'zstd-dict');

        // Before uploading dict -> gateway returns 428 dict_missing
        const missRes = await requestCloudGatewayBinary(base, {
            path: '/api/admin/sync/push-profile',
            method: 'POST',
            cookie: adminCookie,
            contentType: SYNC_FRAME_CONTENT_TYPE,
            accept: 'application/json',
            body: encoded.frame,
            duplex: clientDuplex
        });
        assert.equal(missRes.status, 428);
        assert.equal(missRes.json?.error, 'dict_missing');
        assert.equal(missRes.json?.dictSha256, txDict.sha256);

        // Upload client TX dict via /api/telemetry/dict
        const dictUpload = await requestCloudGatewayBinary(base, {
            path: '/api/telemetry/dict',
            method: 'POST',
            contentType: 'application/octet-stream',
            accept: 'application/json',
            headers: {
                'X-Zstd-Dict-Sha256': txDict.sha256,
                'X-Zstd-Dict-Gen': String(txDict.gen),
                'X-Zstd-Dict-Trainer': txDict.trainer
            },
            body: txDict.dict
        });
        assert.equal(dictUpload.status, 200);

        // Retry CFXS binary push -> 200 OK with codec, rawBytes, dataBytes, wireBytes
        const pushRes = await requestCloudGatewayBinary(base, {
            path: '/api/admin/sync/push-profile',
            method: 'POST',
            cookie: adminCookie,
            contentType: SYNC_FRAME_CONTENT_TYPE,
            accept: 'application/json',
            headers: { 'Accept-Encoding': 'zstd' },
            body: encoded.frame,
            duplex: clientDuplex
        });
        assert.equal(pushRes.status, 200);
        assert.equal(pushRes.json.ok, true);
        assert.equal(pushRes.json.codec, 'tar.zst');
        assert.equal(pushRes.json.rawBytes, rawTarBytes.length);
        assert.equal(pushRes.json.dataBytes, zstArchiveBuf.length);
        assert.equal(pushRes.json.wireBytes, encoded.wireBytes);
        assert.equal(receivedBundles.length, 1);
        assert.ok(Buffer.from(receivedBundles[0].bundle.dataArchiveBase64, 'base64').equals(zstArchiveBuf));

        // 3. Content-Encoding: zstd JSON push also works cleanly
        const zstdJsonRaw = Buffer.from(JSON.stringify({
            bundle: makeSampleBundle({
                dataArchiveCodec: 'tar.zst',
                dataArchiveRawBytes: rawTarBytes.length,
                dataArchiveBytes: zstArchiveBuf.length,
                dataArchiveBase64: zstArchiveBuf.toString('base64')
            }),
            mode: 'upsert'
        }), 'utf8');
        const zstdJsonCompressed = zlib.zstdCompressSync(zstdJsonRaw);
        const zstdPushRes = await requestCloudGatewayBinary(base, {
            path: '/api/admin/sync/push-profile',
            method: 'POST',
            cookie: adminCookie,
            contentType: 'application/json; charset=utf-8',
            accept: 'application/json',
            headers: { 'Content-Encoding': 'zstd' },
            body: zstdJsonCompressed
        });
        assert.equal(zstdPushRes.status, 200);
        assert.equal(zstdPushRes.json.ok, true);

        // 4. POST /api/admin/sync/pull-profile with Accept: application/x-camoufox-sync returns CFXS binary frame (zero base64!)
        const pullBinaryRes = await requestCloudGatewayBinary(base, {
            path: '/api/admin/sync/pull-profile',
            method: 'POST',
            cookie: adminCookie,
            contentType: 'application/json; charset=utf-8',
            accept: `${SYNC_FRAME_CONTENT_TYPE}, application/json`,
            body: Buffer.from(JSON.stringify({ profileId: 'prof-zst-pull' }), 'utf8'),
            duplex: clientDuplex
        });
        assert.equal(pullBinaryRes.status, 200);
        assert.ok(pullBinaryRes.contentType.includes(SYNC_FRAME_CONTENT_TYPE));
        assert.equal(pullBinaryRes.headers['x-sync-codec'], 'tar.zst');
        assert.equal(Number(pullBinaryRes.headers['x-sync-raw-bytes']), rawTarBytes.length);
        assert.equal(Number(pullBinaryRes.headers['x-sync-wire-bytes']), pullBinaryRes.wireBytes);

        const decodedPull = decodeSyncBinaryFrame(pullBinaryRes.rawBody, { duplex: clientDuplex });
        assert.equal(decodedPull.meta.ok, true);
        assert.equal(decodedPull.meta.bundle.profile.id, 'prof-zst-pull');
        assert.equal(decodedPull.meta.bundle.dataArchiveBase64, null);
        assert.ok(decodedPull.archiveBuffer.equals(zstArchiveBuf));
    } finally {
        await gateway.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
