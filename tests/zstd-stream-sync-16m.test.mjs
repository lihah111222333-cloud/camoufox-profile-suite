import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { Readable, pipeline } from 'node:stream';

import {
    SYNC_LARGE_DICT_TARGET_BYTES,
    SYNC_LDM_WINDOW_LOG,
    SYNC_STREAM_CONTENT_TYPE,
    createSyncDictCatalog,
    createSyncEnvelopeReadStream,
    createSyncZstdCompressStream,
    createSyncZstdDecompressStream,
    encodeSyncStreamHeader,
    readSyncStreamHeader,
    readZstdDictHeaderInfo
} from '../fingerprint/shared/zstd-stream-sync.mjs';
import {
    exportProfileSyncStream,
    importProfileSyncStream
} from '../fingerprint/desktop/profile-sync.mjs';
import { streamCloudGatewayRequest, requestCloudGatewayJson } from '../fingerprint/desktop/cloud-bridge.mjs';
import { createLocalCloudSyncManager } from '../fingerprint/desktop/local-cloud-sync.mjs';
import { createDesktopTelemetry } from '../fingerprint/desktop/telemetry.mjs';
import { trainAndPublishSyncDictionary } from '../ops/scripts/train-sync-dict.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';

function makeTarHeader512({ name, size = 0, typeflag = '0', linkname = '' }) {
    const buf = Buffer.alloc(512, 0);
    buf.write(name, 0, Math.min(100, Buffer.byteLength(name)), 'utf8');
    buf.write('0000644\0', 100, 8, 'ascii');
    buf.write('0001000\0', 108, 8, 'ascii');
    buf.write('0001000\0', 116, 8, 'ascii');
    buf.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
    buf.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 12, 'ascii');
    buf.fill(0x20, 148, 156);
    buf.write(typeflag, 156, 1, 'ascii');
    if (linkname) {
        buf.write(linkname, 157, Math.min(100, Buffer.byteLength(linkname)), 'utf8');
    }
    buf.write('ustar\0', 257, 6, 'ascii');
    buf.write('00', 263, 2, 'ascii');
    let sum = 0;
    for (let i = 0; i < 512; i += 1) sum += buf[i];
    buf.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
    return buf;
}

function createSyntheticProfileTree(rootDir, { secretToken, sharedSchemaBlock, profileIdx }) {
    const bDir = path.join(rootDir, `prof-train-${profileIdx}`, 'browser-data');
    fs.mkdirSync(path.join(bDir, 'extensions'), { recursive: true });
    fs.mkdirSync(path.join(bDir, 'storage', 'default', 'https+++accounts.google.com'), { recursive: true });

    // Non-secret structural files (eligible for shared dictionary training)
    fs.writeFileSync(
        path.join(bDir, 'extensions.json'),
        JSON.stringify({
            schemaVersion: 36,
            addons: Array.from({ length: 12 }, (_, idx) => ({
                id: `addon-${idx}@mozilla.org`,
                location: 'app-builtin',
                version: '1.4.0',
                sharedBlock: sharedSchemaBlock
            }))
        }, null, 2)
    );
    fs.writeFileSync(
        path.join(bDir, 'prefs.js'),
        [
            'user_pref("browser.startup.homepage_override.mstone", "135.0");',
            'user_pref("dom.ipc.processCount", 8);',
            `user_pref("network.proxy.socks", "10.99.88.${profileIdx}");`,
            `user_pref("services.sync.username", "${secretToken}@gmail.com");`,
            `// shared-pref-block:${sharedSchemaBlock}`
        ].join('\n')
    );
    fs.writeFileSync(
        path.join(bDir, 'permissions.sqlite'),
        Buffer.concat([
            Buffer.from('SQLite format 3\0', 'binary'),
            Buffer.from(sharedSchemaBlock.repeat(8), 'utf8')
        ])
    );

    // Sensitive / PII files (MUST NEVER enter the shared 16 MiB dictionary!)
    fs.writeFileSync(path.join(bDir, 'cookies.sqlite'), `SECRET_COOKIE_${secretToken}_SID=ultra_private_value`);
    fs.writeFileSync(path.join(bDir, 'key4.db'), `PRIVATE_NSS_KEY4_${secretToken}`);
    fs.writeFileSync(path.join(bDir, 'logins.json'), JSON.stringify({ password: `PASS_${secretToken}` }));
    fs.writeFileSync(path.join(bDir, 'storage-state.json'), JSON.stringify({ cookies: [{ value: `TOK_${secretToken}` }] }));
    fs.writeFileSync(path.join(bDir, 'sessionstore.jsonlz4'), `SESSION_SECRET_${secretToken}`);
    fs.writeFileSync(
        path.join(bDir, 'storage', 'default', 'https+++accounts.google.com', 'idb.sqlite'),
        `ORIGIN_IDB_SECRET_${secretToken}`
    );
    return bDir;
}

test('16 MiB server-trained Zstd dictionary + windowLog=25 LDM excludes all secrets and achieves massive streaming compression', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-16m-dict-train-'));
    try {
        const corpusProfilesDir = path.join(tmpDir, 'profiles');
        const outDictDir = path.join(tmpDir, 'sync-dicts');
        const secretMarker = 'TOP_SECRET_AUTH_SENTINEL_9948271';
        const sharedSchemaBlock = 'CREATE TABLE moz_perms (id INTEGER PRIMARY KEY, origin TEXT, type TEXT, permission INTEGER, expireType INTEGER);';

        for (let i = 1; i <= 3; i += 1) {
            createSyntheticProfileTree(corpusProfilesDir, {
                secretToken: `${secretMarker}_${i}`,
                sharedSchemaBlock,
                profileIdx: i
            });
        }

        const trained = await trainAndPublishSyncDictionary({
            profilesDirs: [corpusProfilesDir],
            outDir: outDictDir,
            dictBytes: SYNC_LARGE_DICT_TARGET_BYTES, // Exact 16 MiB (16,777,216 bytes)
            level: 5
        });

        assert.equal(trained.ok, true);
        assert.equal(trained.dictBytes, 16 * 1024 * 1024, 'Dictionary must be exact 16 MiB (16,777,216 bytes)');
        assert.equal(trained.windowLog, SYNC_LDM_WINDOW_LOG);
        assert.equal(trained.windowLog, 25, 'LDM windowLog must be 25 (32 MiB > 16 MiB dict)');

        const catalog = createSyncDictCatalog({ dir: outDictDir });
        const cur = catalog.getCurrent();
        assert.ok(cur && cur.dict.length === 16 * 1024 * 1024);
        assert.equal(cur.sha256, trained.dictSha256);

        const hdr = readZstdDictHeaderInfo(cur.dict);
        assert.equal(hdr.valid, true);
        assert.equal(hdr.formatted, true, 'Expected ZDICT_finalizeDictionary formatted 0xEC30A437 header');
        assert.ok(hdr.dictId > 0);

        // Zero secret leakage verification across all 16,777,216 bytes
        assert.equal(
            cur.dict.includes(Buffer.from(secretMarker, 'utf8')),
            false,
            'Trained 16 MiB dictionary MUST NEVER contain cookies/key4/storage-state/prefs secrets!'
        );
        assert.equal(
            cur.dict.includes(Buffer.from('10.99.88.', 'utf8')),
            false,
            'Trained 16 MiB dictionary MUST strip proxy IP lines from prefs.js!'
        );

        // Verify long-distance matching across >16 MiB distance (20 MiB apart identical blocks!)
        const repeatedChunk = crypto.randomBytes(64 * 1024);
        const filler = Buffer.alloc(18 * 1024 * 1024, 0x41);
        const longDistancePayload = Buffer.concat([repeatedChunk, filler, repeatedChunk]);

        const compStream = createSyncZstdCompressStream({
            dict: cur.dict,
            level: 3,
            windowLog: SYNC_LDM_WINDOW_LOG,
            ldm: true
        });
        const decompStream = createSyncZstdDecompressStream({
            dict: cur.dict,
            windowLogMax: SYNC_LDM_WINDOW_LOG
        });

        let compressedWireBytes = 0;
        const outHash = crypto.createHash('sha256');
        const expectedHash = crypto.createHash('sha256').update(longDistancePayload).digest('hex');

        compStream.on('data', (c) => { compressedWireBytes += c.length; });
        decompStream.on('data', (c) => { outHash.update(c); });

        await new Promise((resolve, reject) => {
            pipeline(Readable.from([longDistancePayload]), compStream, decompStream, (err) => {
                if (err) reject(err);
                else resolve();
            });
        });

        assert.equal(outHash.digest('hex'), expectedHash, '32 MiB window + 16 MiB dict + LDM round-trip must be bit-exact');
        // Second 64 KiB random chunk at +18 MiB offset is matched via LDM, so total compressed size < 70 KiB (instead of >128 KiB)!
        assert.ok(
            compressedWireBytes < 75 * 1024,
            `Expected LDM across 18 MiB gap to collapse duplicate 64 KiB random block (got ${compressedWireBytes} bytes)`
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('inline streaming tar security audit blocks symlinks, hardlinks, and path traversal before extraction', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-stream-tar-sec-'));
    try {
        const liveProfileDir = path.join(tmpDir, 'live-prof');
        fs.mkdirSync(liveProfileDir, { recursive: true });
        fs.writeFileSync(path.join(liveProfileDir, 'cookies.sqlite'), 'SAFE_ORIGINAL_DATA');

        let studioState = {
            projects: [],
            proxies: [],
            profiles: [{ id: 'p-sec', name: 'SecProfile' }]
        };

        const maliciousCases = [
            {
                label: 'symlink escape',
                header: makeTarHeader512({ name: 'escape-link', typeflag: '2', linkname: '/etc/passwd' })
            },
            {
                label: 'hardlink escape',
                header: makeTarHeader512({ name: 'escape-hard', typeflag: '1', linkname: '/etc/shadow' })
            },
            {
                label: 'dot-dot traversal',
                header: makeTarHeader512({ name: '../pwned.txt', size: 0, typeflag: '0' })
            }
        ];

        for (const tc of maliciousCases) {
            const rawTar = Buffer.concat([tc.header, Buffer.alloc(1024, 0)]);
            const zstStream = createSyncZstdCompressStream({ ldm: true });
            Readable.from([rawTar]).pipe(zstStream);

            await assert.rejects(
                () => importProfileSyncStream({
                    state: studioState,
                    saveState: (next) => { studioState = next; },
                    bundle: {
                        format: 'camoufox-profile-sync-v1',
                        profile: { id: 'p-sec', name: 'SecProfile' }
                    },
                    compressedStream: zstStream,
                    resolveProfileDir: () => liveProfileDir,
                    isProfileRunning: () => false,
                    mode: 'upsert'
                }),
                (err) => err instanceof Error,
                `Expected ${tc.label} to be rejected mid-stream`
            );

            // Live profile MUST remain untouched
            assert.equal(fs.readFileSync(path.join(liveProfileDir, 'cookies.sqlite'), 'utf8'), 'SAFE_ORIGINAL_DATA');
        }
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('end-to-end CFX2 streaming sync with 16 MiB dictionary covers User local-cloud sync, Admin push/pull, and Account Vault pull/push', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-e2e-stream-16m-'));
    let mockBackendServer = null;
    let gw = null;
    try {
        const internalToken = 'internal-stream-secret-token-2026';
        const backendProfilesRoot = path.join(tmpDir, 'backend-profiles');
        const backendDictDir = path.join(tmpDir, 'backend-sync-dicts');
        fs.mkdirSync(path.join(backendProfilesRoot, 'prof-stream-1'), { recursive: true });
        fs.writeFileSync(
            path.join(backendProfilesRoot, 'prof-stream-1', 'cookies.sqlite'),
            'INITIAL_CLOUD_DYNAMIC_SQLITE_DATA_'.repeat(600)
        );
        fs.writeFileSync(
            path.join(backendProfilesRoot, 'prof-stream-1', 'prefs.js'),
            'user_pref("browser.cache.disk.enable", false);\n'.repeat(200)
        );

        const backendDictCatalog = createSyncDictCatalog({ dir: backendDictDir });
        let backendStudioState = {
            projects: [{ id: 'proj-1', name: '流式测试组' }],
            proxies: [{ id: 'px-1', name: 'US-SOCKS5', kind: 'socks5', host: '203.0.113.10', port: 1080 }],
            profiles: [{
                id: 'prof-stream-1',
                name: '动态流式环境01',
                project_id: 'proj-1',
                proxy_id: 'px-1',
                persona_id: 'win11-chrome',
                fp_seed: 123456
            }]
        };

        let exportStreamHits = 0;
        let importStreamHits = 0;
        let legacyRpcExportHits = 0;
        let legacyRpcImportHits = 0;

        // Real HTTP loopback backend implementing /internal/sync/{dict,export-stream,import-stream} + metadata /rpc
        mockBackendServer = http.createServer(async (req, res) => {
            if (req.headers['x-camoufox-internal-token'] !== internalToken) {
                res.writeHead(401, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'bad internal token' }));
                return;
            }
            const u = new URL(req.url || '/', 'http://127.0.0.1');

            const dictMatch = u.pathname.match(/^\/internal\/sync\/dict\/([0-9a-f]{64})$/);
            if (dictMatch && (req.method === 'HEAD' || req.method === 'PUT')) {
                const sha = dictMatch[1];
                if (req.method === 'HEAD') {
                    res.writeHead(backendDictCatalog.getDict(sha) ? 200 : 404);
                    res.end();
                    return;
                }
                const stored = await backendDictCatalog.storeClientFetchedDictStream(sha, req);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, sha256: stored.sha256, size: stored.size }));
                return;
            }

            if (u.pathname === '/internal/sync/export-stream' && req.method === 'POST') {
                exportStreamHits += 1;
                const chunks = [];
                for await (const c of req) chunks.push(c);
                const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                const dictEntry = body.dictSha256 ? backendDictCatalog.getDict(body.dictSha256) : null;
                if (body.dictSha256 && !dictEntry) {
                    res.writeHead(428, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'dict_missing', dictSha256: body.dictSha256 }));
                    return;
                }
                const exported = await exportProfileSyncStream({
                    state: backendStudioState,
                    profileId: body.profileId,
                    resolveProfileDir: (p) => path.join(backendProfilesRoot, p.id),
                    isProfileRunning: () => false,
                    clientContentDigest: body.clientContentDigest || '',
                    metadataOnly: Boolean(body.metadataOnly),
                    dict: dictEntry?.dict || null,
                    dictSha256: dictEntry?.sha256 || null,
                    ldm: true
                });
                const { headerBuf } = encodeSyncStreamHeader({
                    meta: { bundle: exported.bundle, archiveUnchanged: exported.archiveUnchanged },
                    hasPayloadStream: Boolean(exported.stream),
                    dictSha256: exported.stream ? exported.dictSha256 : null,
                    ldm: exported.ldm
                });
                res.writeHead(200, {
                    'Content-Type': SYNC_STREAM_CONTENT_TYPE,
                    'Transfer-Encoding': 'chunked'
                });
                pipeline(
                    createSyncEnvelopeReadStream({ headerBuf, payloadStream: exported.stream }),
                    res,
                    () => {}
                );
                return;
            }

            if (u.pathname === '/internal/sync/import-stream' && req.method === 'POST') {
                importStreamHits += 1;
                const parsedHdr = await readSyncStreamHeader(req);
                const meta = parsedHdr.meta || {};
                const dictEntry = parsedHdr.dictSha256 ? backendDictCatalog.getDict(parsedHdr.dictSha256) : null;
                if (parsedHdr.hasPayloadStream && parsedHdr.dictSha256 && !dictEntry) {
                    res.writeHead(428, { 'Content-Type': 'application/json', Connection: 'close' });
                    res.end(JSON.stringify({ ok: false, error: 'dict_missing', dictSha256: parsedHdr.dictSha256 }));
                    return;
                }
                const result = await importProfileSyncStream({
                    state: backendStudioState,
                    saveState: (next) => { backendStudioState = next; },
                    bundle: meta.bundle,
                    compressedStream: parsedHdr.hasPayloadStream ? parsedHdr.payloadStream : null,
                    dict: dictEntry?.dict || null,
                    dictSha256: dictEntry?.sha256 || null,
                    resolveProfileDir: (p) => path.join(backendProfilesRoot, p.id),
                    isProfileRunning: () => false,
                    mode: meta.mode || 'upsert',
                    targetProjectId: meta.targetProjectId ?? null,
                    allowCreateProject: meta.allowCreateProject !== false,
                    allowCreateProxy: meta.allowCreateProxy !== false,
                    dataOnly: Boolean(meta.dataOnly)
                });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, result }));
                return;
            }

            if (u.pathname === '/api/health') {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, strictNoDirectEgress: true }));
                return;
            }

            if (u.pathname === '/rpc' && req.method === 'POST') {
                const chunks = [];
                for await (const c of req) chunks.push(c);
                const { method } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                if (method === 'export_profile_sync_bundle') legacyRpcExportHits += 1;
                if (method === 'import_profile_sync_bundle') legacyRpcImportHits += 1;
                if (method === 'profiles') {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: true, result: backendStudioState.profiles }));
                    return;
                }
                if (method === 'projects') {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: true, result: backendStudioState.projects }));
                    return;
                }
                if (method === 'proxies') {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: true, result: backendStudioState.proxies }));
                    return;
                }
                res.writeHead(404, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: `unexpected rpc ${method}` }));
                return;
            }

            res.writeHead(404);
            res.end();
        });
        await new Promise((r) => mockBackendServer.listen(0, '127.0.0.1', r));
        const backendUrl = `http://127.0.0.1:${mockBackendServer.address().port}`;

        // Mock Account Vault Store for /api/workspaces/accounts/:id/local/{pull,push}
        let vaultStorageState = {
            cookies: [{ name: 'SID', value: 'VAULT_INIT_COOKIE_'.repeat(80), domain: '.google.com', path: '/' }],
            origins: []
        };
        let vaultRevision = 1;
        const mockVaultStore = {
            checkUserAccountGrant: async () => ({
                allowed: true,
                grant: { id: 'g-1', permissions: ['launch_cloud'] },
                account: {
                    id: 'acc-1',
                    email: 'stream.vault@gmail.com',
                    primaryDeviceId: 'dev-stream-01',
                    exitCountry: 'US'
                }
            }),
            getAccount: async () => ({
                id: 'acc-1',
                email: 'stream.vault@gmail.com',
                primaryDeviceId: 'dev-stream-01',
                exitCountry: 'US'
            }),
            getGrantProxyOverrideDecrypted: async () => null,
            pullDeviceBundle: async () => ({
                accountId: 'acc-1',
                email: 'stream.vault@gmail.com',
                deviceId: 'dev-stream-01',
                revision: vaultRevision,
                identitySha256: 'a'.repeat(64),
                profileSpec: { os: 'macos', proxy: { kind: 'socks5', host: '203.0.113.10', port: 1080 } },
                storageState: vaultStorageState,
                goodStorageState: vaultStorageState,
                loginCookieCount: 1,
                goodCookieCount: 1
            }),
            acquireLease: async ({ machineId }) => ({
                leaseToken: 'vault-lease-1',
                fencingToken: 7,
                expiresAt: new Date(Date.now() + 180_000).toISOString(),
                machineId
            }),
            releaseLease: async () => ({ released: true }),
            pushDeviceBundle: async ({ storageState }) => {
                vaultStorageState = storageState;
                vaultRevision += 1;
                return {
                    ok: true,
                    revision: vaultRevision,
                    deduplicated: false,
                    loginCookieCount: storageState?.cookies?.length || 0,
                    goodSnapshotUpdated: true
                };
            }
        };

        const gwDataDir = path.join(tmpDir, 'gw-data');
        fs.mkdirSync(gwDataDir, { recursive: true });
        gw = createCloudGateway({
            dataDir: gwDataDir,
            dbPath: path.join(gwDataDir, 'cloud.sqlite'),
            credentialsFile: path.join(gwDataDir, 'initial-admin.json'),
            backendUrl,
            internalToken,
            useTls: false,
            disableDirectEgress: true,
            accountVaultStore: mockVaultStore
        });
        await new Promise((r) => gw.server.listen(0, '127.0.0.1', r));
        const serverUrl = `http://127.0.0.1:${gw.server.address().port}`;
        const initCreds = JSON.parse(fs.readFileSync(path.join(gwDataDir, 'initial-admin.json'), 'utf8'));

        const adminLogin = await requestCloudGatewayJson(serverUrl, {
            path: '/api/auth/login',
            method: 'POST',
            body: { username: initCreds.username, password: initCreds.password }
        });
        assert.equal(adminLogin.status, 200);
        const adminCookie = String(adminLogin.headers['set-cookie']?.[0] || '').split(';')[0];

        // Create regular sub-user with view + launch permissions on proj-1
        const createUserRes = await requestCloudGatewayJson(serverUrl, {
            path: '/api/admin/users',
            method: 'POST',
            cookie: adminCookie,
            body: {
                username: 'sub_stream_user',
                password: 'StreamUser!2026',
                role: 'member'
            }
        });
        assert.equal(createUserRes.status, 201);
        const subUserId = createUserRes.json.user.id;
        const grantRes = await requestCloudGatewayJson(serverUrl, {
            path: `/api/admin/users/${encodeURIComponent(subUserId)}/project-grants`,
            method: 'PUT',
            cookie: adminCookie,
            body: {
                project_id: 'proj-1',
                perms: ['view', 'launch']
            }
        });
        assert.equal(grantRes.status, 200);

        const userLogin = await requestCloudGatewayJson(serverUrl, {
            path: '/api/auth/login',
            method: 'POST',
            body: { username: 'sub_stream_user', password: 'StreamUser!2026' }
        });
        assert.equal(userLogin.status, 200);
        const userCookie = String(userLogin.headers['set-cookie']?.[0] || '').split(';')[0];

        // 1. Sub-user cannot trigger dictionary training (403); Admin triggers 16 MiB dictionary training (200)
        const forbiddenTrain = await requestCloudGatewayJson(serverUrl, {
            path: '/api/admin/sync/dict/train',
            method: 'POST',
            cookie: userCookie,
            body: { profilesDirs: [backendProfilesRoot] }
        });
        assert.equal(forbiddenTrain.status, 403);

        const adminTrain = await requestCloudGatewayJson(serverUrl, {
            path: '/api/admin/sync/dict/train',
            method: 'POST',
            cookie: adminCookie,
            body: {
                profilesDirs: [backendProfilesRoot],
                dictBytes: SYNC_LARGE_DICT_TARGET_BYTES // 16 MiB!
            }
        });
        assert.equal(adminTrain.status, 200);
        assert.equal(adminTrain.json?.ok, true);
        assert.equal(adminTrain.json?.trained?.dictBytes, 16 * 1024 * 1024);
        const trainedDictSha = adminTrain.json.trained.dictSha256;

        // 2. User Local-Cloud Sync Manager pulls & pushes dynamically mutated profile using 16 MiB dict + CFX2 stream
        const userClientStateDir = path.join(tmpDir, 'user-client-state');
        const userClientProfilesDir = path.join(tmpDir, 'user-client-profiles');
        let userStudioState = { projects: [], proxies: [], profiles: [] };

        const userSyncMgr = createLocalCloudSyncManager({
            stateDir: userClientStateDir,
            getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: '', knockToken: '' }),
            getSessionCookie: () => userCookie,
            loadStudioState: () => userStudioState,
            saveStudioState: (next) => { userStudioState = next; },
            resolveProfileDir: (p) => path.join(userClientProfilesDir, p.id),
            isProfileRunning: () => false,
            machineName: 'User-Stream-Mac',
            sleep: async () => {},
            lockWaitMaxMs: 20,
            sqliteSettleDelayMs: 0
        });

        const userPull1 = await userSyncMgr.pullAndPrepareProfile({ profileId: 'prof-stream-1' });
        assert.equal(userPull1.ok, true);
        assert.equal(userPull1.cacheHit, false);
        assert.equal(exportStreamHits, 1, 'User pull MUST use /internal/sync/export-stream (0 buffered RPC)');
        assert.equal(legacyRpcExportHits, 0, 'Whole-package export_profile_sync_bundle RPC must NOT be called');
        assert.ok(
            fs.existsSync(path.join(userClientStateDir, 'sync-dicts', 'objects', `${trainedDictSha}.zdict`)),
            'User client must auto-download and cache the 16 MiB dictionary'
        );
        assert.ok(
            backendDictCatalog.getDict(trainedDictSha),
            'Gateway must auto-sync 16 MiB dictionary to Studio Backend via /internal/sync/dict/:sha256'
        );

        // Mutate dynamic browser data locally and push back via streaming CFX2 + 16 MiB dict + LDM
        userSyncMgr.markSessionLaunched('prof-stream-1', {
            profileName: '动态流式环境01',
            autoSync: true,
            leaseToken: userPull1.leaseToken,
            baseArchiveSha256: userPull1.baseArchiveSha256,
            accountUser: userPull1.accountUser
        });
        const mutatedUserCookies = 'USER_DYNAMIC_MUTATION_STREAMED_'.repeat(900);
        fs.writeFileSync(path.join(userClientProfilesDir, 'prof-stream-1', 'cookies.sqlite'), mutatedUserCookies);

        const userPush1 = await userSyncMgr.handleProfileSessionEnded('prof-stream-1');
        assert.equal(userPush1.ok, true);
        assert.equal(importStreamHits, 1, 'User push MUST stream directly into /internal/sync/import-stream');
        assert.equal(legacyRpcImportHits, 0, 'Whole-package import_profile_sync_bundle RPC must NOT be called');
        assert.equal(
            fs.readFileSync(path.join(backendProfilesRoot, 'prof-stream-1', 'cookies.sqlite'), 'utf8'),
            mutatedUserCookies
        );

        // Immediate second pull hits 0-byte deterministic content-digest cache
        const userPull2 = await userSyncMgr.pullAndPrepareProfile({ profileId: 'prof-stream-1', acquireLease: false });
        assert.equal(userPull2.ok, true);
        assert.equal(userPull2.cacheHit, true);
        userSyncMgr.dispose();

        // 3. Admin Streaming Push & Pull (/api/admin/sync/push-profile & /api/admin/sync/pull-profile) with 16 MiB Dict
        const dictEntry = backendDictCatalog.getDict(trainedDictSha);
        const adminLocalDir = path.join(tmpDir, 'admin-local-prof');
        fs.mkdirSync(adminLocalDir, { recursive: true });
        const adminMutatedCookies = 'ADMIN_BIDIRECTIONAL_16M_STREAM_'.repeat(1000);
        fs.writeFileSync(path.join(adminLocalDir, 'cookies.sqlite'), adminMutatedCookies);

        const adminState = {
            projects: backendStudioState.projects,
            proxies: backendStudioState.proxies,
            profiles: backendStudioState.profiles
        };
        const adminExported = await exportProfileSyncStream({
            state: adminState,
            profileId: 'prof-stream-1',
            resolveProfileDir: () => adminLocalDir,
            isProfileRunning: () => false,
            dict: dictEntry.dict,
            dictSha256: dictEntry.sha256,
            ldm: true
        });
        const { headerBuf: adminPushHdr } = encodeSyncStreamHeader({
            meta: { bundle: adminExported.bundle, mode: 'upsert', targetProjectId: 'proj-1' },
            hasPayloadStream: true,
            dictSha256: dictEntry.sha256,
            ldm: true
        });
        const adminPushRes = await streamCloudGatewayRequest(serverUrl, {
            path: '/api/admin/sync/push-profile',
            method: 'POST',
            cookie: adminCookie,
            contentType: SYNC_STREAM_CONTENT_TYPE,
            accept: 'application/json',
            bodyStream: createSyncEnvelopeReadStream({
                headerBuf: adminPushHdr,
                payloadStream: adminExported.stream
            })
        });
        assert.equal(adminPushRes.status, 200);
        assert.equal(adminPushRes.json?.ok, true);
        assert.equal(importStreamHits, 2);
        assert.equal(
            fs.readFileSync(path.join(backendProfilesRoot, 'prof-stream-1', 'cookies.sqlite'), 'utf8'),
            adminMutatedCookies
        );

        const adminPullRes = await streamCloudGatewayRequest(serverUrl, {
            path: '/api/admin/sync/pull-profile',
            method: 'POST',
            cookie: adminCookie,
            contentType: 'application/json',
            accept: SYNC_STREAM_CONTENT_TYPE,
            headers: { 'X-Sync-Accept-Dict-Sha256': dictEntry.sha256 },
            body: { profileId: 'prof-stream-1' },
            streamResponse: true
        });
        assert.equal(adminPullRes.status, 200);
        assert.ok(adminPullRes.contentType.includes(SYNC_STREAM_CONTENT_TYPE));
        assert.equal(adminPullRes.headers['x-sync-payload-dict-sha256'], dictEntry.sha256);

        const parsedAdminPull = await readSyncStreamHeader(adminPullRes.stream);
        assert.equal(parsedAdminPull.dictSha256, dictEntry.sha256);
        assert.equal(parsedAdminPull.ldm, true);
        const adminPullDestDir = path.join(tmpDir, 'admin-pulled-prof');
        let pulledAdminState = { projects: [], proxies: [], profiles: [] };
        await importProfileSyncStream({
            state: pulledAdminState,
            saveState: (next) => { pulledAdminState = next; },
            bundle: parsedAdminPull.meta.bundle,
            compressedStream: parsedAdminPull.payloadStream,
            dict: dictEntry.dict,
            dictSha256: dictEntry.sha256,
            resolveProfileDir: () => adminPullDestDir,
            isProfileRunning: () => false,
            mode: 'upsert'
        });
        assert.equal(
            fs.readFileSync(path.join(adminPullDestDir, 'cookies.sqlite'), 'utf8'),
            adminMutatedCookies
        );
        assert.equal(legacyRpcExportHits, 0);
        assert.equal(legacyRpcImportHits, 0);

        // 4. Account Vault Workspace Local Pull & Push via CFX2 Streaming + 16 MiB Dict + LDM
        const vaultPullRes = await streamCloudGatewayRequest(serverUrl, {
            path: '/api/workspaces/accounts/acc-1/local/pull',
            method: 'POST',
            cookie: userCookie,
            contentType: 'application/json',
            accept: SYNC_STREAM_CONTENT_TYPE,
            headers: { 'X-Sync-Accept-Dict-Sha256': dictEntry.sha256 },
            body: { acquireLease: true, machineId: 'cfx-vault-mac', hostname: 'mac', pid: process.pid },
            streamResponse: true
        });
        assert.equal(vaultPullRes.status, 200);
        assert.ok(vaultPullRes.contentType.includes(SYNC_STREAM_CONTENT_TYPE));
        const vaultPullHdr = await readSyncStreamHeader(vaultPullRes.stream);
        assert.equal(vaultPullHdr.dictSha256, dictEntry.sha256);
        const vaultDecomp = createSyncZstdDecompressStream({ dict: dictEntry.dict });
        const vaultChunks = [];
        await new Promise((resolve, reject) => {
            pipeline(vaultPullHdr.payloadStream, vaultDecomp, (err) => (err ? reject(err) : resolve()));
            vaultDecomp.on('data', (c) => vaultChunks.push(c));
        });
        const pulledVaultDynamic = JSON.parse(Buffer.concat(vaultChunks).toString('utf8'));
        assert.equal(pulledVaultDynamic.storageState.cookies[0].value, 'VAULT_INIT_COOKIE_'.repeat(80));

        const updatedVaultState = {
            cookies: [{ name: 'SID', value: 'VAULT_UPDATED_VIA_16M_STREAM_'.repeat(90), domain: '.google.com', path: '/' }],
            origins: []
        };
        const vaultComp = createSyncZstdCompressStream({ dict: dictEntry.dict, ldm: true });
        Readable.from([Buffer.from(JSON.stringify(updatedVaultState), 'utf8')]).pipe(vaultComp);
        const { headerBuf: vaultPushHdr } = encodeSyncStreamHeader({
            meta: {
                deviceId: 'dev-stream-01',
                leaseToken: 'vault-lease-1',
                fencingToken: 7,
                machineId: 'cfx-vault-mac',
                releaseLease: true,
                baseRevision: 1
            },
            hasPayloadStream: true,
            dictSha256: dictEntry.sha256,
            ldm: true
        });
        const vaultPushRes = await streamCloudGatewayRequest(serverUrl, {
            path: '/api/workspaces/accounts/acc-1/local/push',
            method: 'POST',
            cookie: userCookie,
            contentType: SYNC_STREAM_CONTENT_TYPE,
            accept: 'application/json',
            bodyStream: createSyncEnvelopeReadStream({ headerBuf: vaultPushHdr, payloadStream: vaultComp })
        });
        assert.equal(vaultPushRes.status, 200);
        assert.equal(vaultPushRes.json?.ok, true);
        assert.equal(vaultStorageState.cookies[0].value, 'VAULT_UPDATED_VIA_16M_STREAM_'.repeat(90));

        // 5. Desktop Telemetry (logs + events) uploads via 16 MiB dictionary + windowLog=25 LDM chunked stream!
        // 5a. Telemetry sharing userClientStateDir reuses the already-cached 16 MiB sync-dicts immediately on batch #1
        const sharedTelemetry = createDesktopTelemetry({
            edition: 'client',
            appVersion: '1.1.78',
            stateDir: userClientStateDir,
            getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: '', knockToken: '' }),
            flushIntervalMs: 60_000,
            logFlushIntervalMs: 60_000
        });
        sharedTelemetry.captureLogs({
            source: 'console',
            filename: 'camoufox-studio.log',
            lineCount: 40,
            content: '[Camoufox Studio] Local HTTP Server & RPC Bridge listening on http://127.0.0.1:5274\n'.repeat(80)
        });
        const sharedLogFlush = await sharedTelemetry.flushLogs();
        assert.equal(sharedLogFlush.ok, true);
        assert.equal(sharedLogFlush.requestEncoding, 'zstd-16m-ldm', 'Expected telemetry to stream-upload with 16M dict + LDM immediately when sync-dicts is cached');
        assert.equal(sharedLogFlush.response?.codec, 'zstd-16m-ldm');
        assert.ok(sharedLogFlush.response.rawBytes > sharedLogFlush.response.compressedBytes * 5);
        sharedTelemetry.dispose();

        // 5b. Brand-new unauthenticated telemetry client auto-fetches 16 MiB dict via /api/telemetry/sync-dict/objects/:sha256
        const freshTelStateDir = path.join(tmpDir, 'fresh-telemetry-state');
        const freshTelemetry = createDesktopTelemetry({
            edition: 'admin',
            appVersion: '1.1.78',
            stateDir: freshTelStateDir,
            getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: '', knockToken: '' }),
            flushIntervalMs: 60_000,
            logFlushIntervalMs: 60_000
        });
        freshTelemetry.capture({
            level: 'info',
            category: 'boot',
            message: 'Initial boot telemetry packet before 16M dict cached'
        });
        const bootFlush = await freshTelemetry.flush();
        assert.equal(bootFlush.ok, true);
        await freshTelemetry.waitForPendingDictSync();
        assert.ok(
            freshTelemetry.getLargeSyncDictCatalog().getDict(dictEntry.sha256),
            'Fresh telemetry client must auto-download 16 MiB dictionary from X-Sync-Dict-Sha256 header'
        );

        freshTelemetry.capture({
            level: 'warn',
            category: 'rpc-warn',
            message: 'Subsequent event streamed via 16 MiB Zstd-LDM '.repeat(30)
        });
        const secondEvFlush = await freshTelemetry.flush();
        assert.equal(secondEvFlush.ok, true);
        assert.equal(secondEvFlush.requestEncoding, 'zstd-16m-ldm');

        freshTelemetry.captureLogs({
            source: 'netd',
            filename: 'netd-runtime.log',
            lineCount: 50,
            content: '[netd] tunnel proxy relay healthy on 127.0.0.1:1080\n'.repeat(90)
        });
        const secondLogFlush = await freshTelemetry.flushLogs();
        assert.equal(secondLogFlush.ok, true);
        assert.equal(secondLogFlush.requestEncoding, 'zstd-16m-ldm');
        assert.equal(secondLogFlush.response?.codec, 'zstd-16m-ldm');
        freshTelemetry.dispose();

        const compStatsRes = await requestCloudGatewayJson(serverUrl, {
            path: '/api/admin/telemetry/compression',
            method: 'GET',
            cookie: adminCookie
        });
        assert.equal(compStatsRes.status, 200);
        assert.ok(compStatsRes.json?.largeSyncDict?.stats?.rxLargeDictHits >= 3);
        assert.ok(
            compStatsRes.json.largeSyncDict.stats.rxRawBytes >
            compStatsRes.json.largeSyncDict.stats.rxCompressedBytes * 5
        );
    } finally {
        if (gw) await gw.close();
        if (mockBackendServer) await new Promise((r) => mockBackendServer.close(r));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
