import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { createCloudGateway, computeBandwidthWatermarkPolicy } from '../ops/cloud-server/gateway.mjs';
import { createLocalCloudSyncManager } from '../fingerprint/desktop/local-cloud-sync.mjs';
import {
    exportProfileSyncBundle,
    exportProfileSyncStream,
    importProfileSyncBundle,
    importProfileSyncStream
} from '../fingerprint/desktop/profile-sync.mjs';
import {
    SYNC_STREAM_CONTENT_TYPE,
    encodeSyncStreamHeader,
    readSyncStreamHeader
} from '../fingerprint/shared/zstd-stream-sync.mjs';
import {
    extractCloudSessionCookieFromHeaders,
    requestCloudGatewayJson
} from '../fingerprint/src/transport/cloud-bridge.mjs';

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitUntil(predicate, { timeoutMs = 8_000, intervalMs = 50, label = 'condition' } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (await predicate()) return;
        await sleep(intervalMs);
    }
    throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms`);
}

function makeTempProfileState(rootDir, profiles) {
    const profilesRoot = path.join(rootDir, 'profiles');
    fs.mkdirSync(profilesRoot, { recursive: true });
    const state = {
        profiles: [],
        projects: [{ id: 'proj-1', name: 'Group 1' }],
        proxies: [{ id: 'px-1', name: 'US Proxy', kind: 'socks5', host: '1.2.3.4', port: 1080 }]
    };
    const dirs = new Map();
    for (const spec of profiles) {
        const dir = path.join(profilesRoot, spec.id);
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'cookies.sqlite'), spec.cookiePayload || `cookie-${spec.id}-v1`);
        if (spec.extraBytes) {
            fs.writeFileSync(path.join(dir, 'session.bin'), crypto.randomBytes(spec.extraBytes));
        }
        state.profiles.push({
            id: spec.id,
            name: spec.name || spec.id,
            project_id: 'proj-1',
            proxy_id: 'px-1',
            fp_seed: 123456,
            allow_no_proxy: false
        });
        dirs.set(spec.id, dir);
    }
    return {
        state,
        dirs,
        resolveProfileDir: (p) => dirs.get(p.id) || path.join(profilesRoot, p.id)
    };
}

test('Root Cause 1: streaming import drains trailing tar padding + Zstd checksum without resetting HTTP socket', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-stream-eof-'));
    const srcDir = path.join(tmpDir, 'src');
    const dstDir = path.join(tmpDir, 'dst');
    fs.mkdirSync(srcDir, { recursive: true });
    fs.mkdirSync(dstDir, { recursive: true });

    const src = makeTempProfileState(srcDir, [
        { id: 'prof-eof-1', name: 'EOF Profile', cookiePayload: 'initial-cookie-data-for-eof-test', extraBytes: 128 * 1024 }
    ]);
    const dst = makeTempProfileState(dstDir, [
        { id: 'prof-eof-1', name: 'EOF Profile', cookiePayload: 'old-server-cookie' }
    ]);

    // Export a real CFX2 Zstd-LDM compressed stream and buffer it so we can drip-feed the final tail bytes
    const exported = await exportProfileSyncStream({
        state: src.state,
        profileId: 'prof-eof-1',
        resolveProfileDir: src.resolveProfileDir,
        isProfileRunning: () => false
    });
    const payloadChunks = [];
    for await (const chunk of exported.stream) {
        payloadChunks.push(chunk);
    }
    const fullZstdPayload = Buffer.concat(payloadChunks);
    const expectedCompressedSha = crypto.createHash('sha256').update(fullZstdPayload).digest('hex');
    assert.ok(fullZstdPayload.length > 64, 'expected non-trivial Zstd payload');

    const server = http.createServer(async (req, res) => {
        try {
            const parsed = await readSyncStreamHeader(req);
            const result = await importProfileSyncStream({
                state: dst.state,
                saveState: () => {},
                bundle: parsed.meta.bundle,
                compressedStream: parsed.payloadStream,
                resolveProfileDir: dst.resolveProfileDir,
                isProfileRunning: () => false,
                mode: 'update',
                dataOnly: true
            });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, result }));
        } catch (err) {
            if (!res.headersSent) {
                res.writeHead(err?.status || 500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: err?.message || String(err), code: err?.code || null }));
            } else {
                res.destroy(err);
            }
        }
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    try {
        // 1A. Send everything except the final 12 bytes (Zstd checksum + trailing zero-block compression tail),
        // wait 350ms so GNU tar finishes extracting and exits 0 BEFORE the tail arrives, then send the tail.
        // Previously this deterministically triggered req.destroy() -> client "socket hang up" (HTTP 500)!
        const { headerBuf } = encodeSyncStreamHeader({
            meta: { bundle: exported.bundle },
            hasPayloadStream: true,
            ldm: true
        });
        const splitAt = fullZstdPayload.length - 12;
        const headPayload = fullZstdPayload.subarray(0, splitAt);
        const tailPayload = fullZstdPayload.subarray(splitAt);

        const okRes = await new Promise((resolve, reject) => {
            const req = http.request({
                host: '127.0.0.1',
                port,
                path: '/import',
                method: 'POST',
                headers: {
                    'Content-Type': SYNC_STREAM_CONTENT_TYPE,
                    'Transfer-Encoding': 'chunked'
                }
            }, (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => {
                    const text = Buffer.concat(chunks).toString('utf8');
                    resolve({ status: res.statusCode, json: JSON.parse(text) });
                });
                res.on('error', reject);
            });
            req.on('error', reject);
            req.write(headerBuf);
            req.write(headPayload);
            setTimeout(() => {
                if (!req.destroyed) {
                    req.end(tailPayload);
                }
            }, 350);
        });

        assert.equal(okRes.status, 200, `Delayed Zstd tail must return 200 OK without socket hang up, got: ${JSON.stringify(okRes)}`);
        assert.equal(okRes.json.ok, true);
        assert.equal(okRes.json.result.archiveSha256, expectedCompressedSha, 'compressedSha256 must match full Zstd stream');
        assert.equal(
            fs.readFileSync(path.join(dst.dirs.get('prof-eof-1'), 'cookies.sqlite'), 'utf8'),
            'initial-cookie-data-for-eof-test'
        );

        // 1B. Corrupting Frame 1's trailing 4-byte Zstd content checksum MUST be detected and rejected (400)!
        // Note: Node zlib.createZstdCompress may append a 13-byte empty trailing Zstd frame (magic 28 b5 2f fd),
        // so locate the checksum byte at the end of Frame 1 right before any trailing empty frame.
        const zstdMagic = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);
        const secondFrameIdx = fullZstdPayload.indexOf(zstdMagic, 4);
        const frame1ChecksumByteIdx = secondFrameIdx > 4 ? secondFrameIdx - 1 : fullZstdPayload.length - 1;
        const corruptZstd = Buffer.from(fullZstdPayload);
        corruptZstd[frame1ChecksumByteIdx] ^= 0xff;
        const corruptSplitAt = Math.max(16, frame1ChecksumByteIdx - 4);
        const corruptRes = await new Promise((resolve, reject) => {
            const req = http.request({
                host: '127.0.0.1',
                port,
                path: '/import',
                method: 'POST',
                headers: {
                    'Content-Type': SYNC_STREAM_CONTENT_TYPE,
                    'Transfer-Encoding': 'chunked'
                }
            }, (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => {
                    const text = Buffer.concat(chunks).toString('utf8');
                    resolve({ status: res.statusCode, json: JSON.parse(text) });
                });
                res.on('error', reject);
            });
            req.on('error', reject);
            req.write(headerBuf);
            req.write(corruptZstd.subarray(0, corruptSplitAt));
            setTimeout(() => {
                if (!req.destroyed) {
                    req.end(corruptZstd.subarray(corruptSplitAt));
                }
            }, 200);
        });

        assert.equal(corruptRes.status, 400, 'Corrupted trailing Zstd checksum must be rejected with 400');
        assert.equal(corruptRes.json.code, 'archive_corrupt');
    } finally {
        await new Promise((resolve) => server.close(resolve));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('Root Causes 2, 3, 4: retryPendingQueue auto-reschedules on transient failure, no head-of-line blocking, reopen preserves peer uploads, auth + watchdog recovery', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-queue-recovery-'));
    const stateDir = path.join(tmpDir, 'state');
    fs.mkdirSync(stateDir, { recursive: true });
    const local = makeTempProfileState(tmpDir, [
        { id: 'prof-a', name: 'Profile A', cookiePayload: 'a-v1' },
        { id: 'prof-b', name: 'Profile B', cookiePayload: 'b-v1' }
    ]);

    const serverUrl = 'https://sync-test.local:8443';
    let sessionCookie = 'cfx_session=tok-1';
    const pushBehavior = new Map(); // profileId -> fn | 'ok' | '500' | '401' | '409' | '404'
    const pushedIds = [];

    const mockGateway = async (_url, opts) => {
        if (opts.path === '/api/sync/load') {
            return {
                status: 200,
                headers: {},
                json: { ok: true, level: 'idle', busy: false, recommendedUploadBps: 900_000, recommendedDelayMs: 0 }
            };
        }
        if (opts.path === '/api/sync/pull-profile') {
            const reqJson = JSON.parse(opts.body.toString('utf8'));
            const prof = local.state.profiles.find((p) => p.id === reqJson.profileId);
            return {
                status: 200,
                contentType: 'application/json',
                headers: {},
                json: {
                    ok: true,
                    archiveUnchanged: true,
                    bundle: {
                        format: 'camoufox-profile-sync-v1',
                        profile: prof,
                        project: local.state.projects[0],
                        proxy: local.state.proxies[0],
                        archiveUnchanged: true
                    },
                    lease: { leaseToken: `lease-${reqJson.profileId}` }
                }
            };
        }
        if (opts.path === '/api/sync/release-lease') {
            return { status: 200, headers: {}, json: { ok: true } };
        }
        if (opts.path === '/api/sync/push-profile') {
            // Decode binary frame or JSON body to extract profileId
            let profileId = '';
            try {
                const rawStr = opts.body.toString('utf8');
                const m = rawStr.match(/"id"\s*:\s*"(prof-[a-z0-9-]+)"/);
                if (m) profileId = m[1];
            } catch {}
            if (!profileId) {
                // Binary CFXS frame: inspect decompressed bundle by checking export order
                const { decodeSyncBinaryFrame } = await import('../fingerprint/shared/zstd-duplex-dict.mjs');
                const dec = decodeSyncBinaryFrame(opts.body);
                profileId = dec?.meta?.bundle?.profile?.id || '';
            }
            const behavior = pushBehavior.get(profileId) || 'ok';
            const mode = typeof behavior === 'function' ? behavior(profileId) : behavior;
            if (mode === '500') {
                return { status: 500, headers: {}, json: { error: 'socket hang up' } };
            }
            if (mode === '401') {
                return { status: 401, headers: {}, json: { error: 'unauthorized' } };
            }
            if (mode === '409') {
                return { status: 409, headers: {}, json: { error: 'version conflict', code: 'sync_version_conflict' } };
            }
            if (mode === '404') {
                return { status: 404, headers: {}, json: { error: 'deleted on cloud', code: 'profile_not_found' } };
            }
            pushedIds.push(profileId);
            return {
                status: 200,
                headers: {},
                json: {
                    ok: true,
                    profileId,
                    profileName: profileId,
                    action: 'updated',
                    dataArchiveSha256: crypto.createHash('sha256').update(`${profileId}-${Date.now()}`).digest('hex')
                }
            };
        }
        return { status: 404, headers: {}, json: { error: 'not found' } };
    };

    const mgr = createLocalCloudSyncManager({
        stateDir,
        getCloudConfig: () => ({ serverUrl }),
        getSessionCookie: () => sessionCookie,
        setSessionCookie: (_u, next) => { sessionCookie = next; },
        loadStudioState: () => local.state,
        saveStudioState: () => {},
        resolveProfileDir: local.resolveProfileDir,
        isProfileRunning: () => false,
        requestGatewayBinary: mockGateway,
        exportBundleFn: exportProfileSyncBundle,
        importBundleFn: importProfileSyncBundle,
        sqliteSettleDelayMs: 0,
        lockWaitMaxMs: 200,
        retryBackoffMs: [180, 260, 400],
        watchdogIntervalMs: 0 // Test watchdog separately below
    });

    try {
        // 2. Root Cause 2: transient failure inside retryPendingQueue() (auto: false) MUST still set nextRetryAt & auto-retry!
        pushBehavior.set('prof-a', '500');
        await assert.rejects(() => mgr.pushProfileToCloud('prof-a', { auto: false, forcePush: true }), /socket hang up/);
        const queuedAfterFail = mgr.getStatus().pendingQueue.find((x) => x.profileId === 'prof-a');
        assert.ok(queuedAfterFail, 'prof-a must remain in pendingQueue after 500');
        assert.ok(queuedAfterFail.nextRetryAt, 'retryPendingQueue/auto=false transient 500 MUST schedule nextRetryAt instead of freezing');

        // Also test retryPendingQueue() itself hitting 500 -> still sets nextRetryAt and auto-recovers on timer!
        let aCalls = 0;
        pushBehavior.set('prof-a', () => {
            aCalls += 1;
            return aCalls <= 1 ? '500' : 'ok';
        });
        const retryRes = await mgr.retryPendingQueue();
        assert.equal(retryRes.remaining, 1);
        const queuedAfterRetry = mgr.getStatus().pendingQueue.find((x) => x.profileId === 'prof-a');
        assert.ok(queuedAfterRetry?.nextRetryAt, 'failed retryPendingQueue() must keep auto-retry timer armed');
        // Wait for the real 5s first backoff retry timer to fire and drain prof-a automatically!
        await waitUntil(() => mgr.getStatus().pendingQueue.length === 0, {
            timeoutMs: 7_500,
            label: 'auto-retry timer to drain prof-a after retryPendingQueue 500'
        });
        assert.ok(pushedIds.includes('prof-a'));

        // 3A. Root Cause 3: No head-of-line blocking — prof-a fails (409 permanent), prof-b behind it STILL uploads in same drain!
        pushBehavior.set('prof-a', '409');
        pushBehavior.set('prof-b', '500');
        await assert.rejects(() => mgr.pushProfileToCloud('prof-a', { auto: true, forcePush: true }));
        await assert.rejects(() => mgr.pushProfileToCloud('prof-b', { auto: true, forcePush: true }));
        assert.equal(mgr.getStatus().pendingQueue.length, 2);

        pushBehavior.set('prof-b', 'ok');
        mgr.resumePendingSync('prof-b');
        await waitUntil(
            () => !mgr.getStatus().pendingQueue.some((x) => x.profileId === 'prof-b'),
            { timeoutMs: 3_000, label: 'prof-b to drain past permanently failed prof-a' }
        );
        assert.equal(mgr.getStatus().pendingQueue.length, 1);
        assert.equal(mgr.getStatus().pendingQueue[0].profileId, 'prof-a');
        assert.equal(mgr.getStatus().pendingQueue[0].permanentFailure, true);

        // Clean prof-a by forcing 404 profile_not_found -> must auto-prune from pendingQueue!
        pushBehavior.set('prof-a', '404');
        await assert.rejects(
            () => mgr.pushProfileToCloud('prof-a', { auto: true, forcePush: true }),
            (err) => err?.status === 404 && err?.code === 'profile_not_found'
        );
        assert.equal(mgr.getStatus().pendingQueue.length, 0, '404 profile_not_found must prune zombie entry from pendingQueue');

        // 3B. Reopening prof-a while prof-b is queued must NOT strand prof-b!
        pushBehavior.set('prof-a', '500');
        pushBehavior.set('prof-b', '500');
        await assert.rejects(() => mgr.pushProfileToCloud('prof-a', { auto: true, forcePush: true }));
        await assert.rejects(() => mgr.pushProfileToCloud('prof-b', { auto: true, forcePush: true }));
        // Make prof-b ready & healthy, then reopen prof-a (cancels prof-a's retry timer!)
        fs.writeFileSync(path.join(local.dirs.get('prof-b'), 'cookies.sqlite'), 'b-v2');
        pushBehavior.set('prof-b', 'ok');
        // Clear prof-b's nextRetryAt via disk/state so it is immediately eligible when abortBackgroundUploadForProfile schedules drain
        mgr.resumePendingSync('prof-b');
        await mgr.pullAndPrepareProfile({ profileId: 'prof-a', forceDiscardLocal: false });
        await waitUntil(
            () => !mgr.getStatus().pendingQueue.some((x) => x.profileId === 'prof-b'),
            { timeoutMs: 3_000, label: 'prof-b to drain after prof-a reopened' }
        );
        // Clean prof-a session
        pushBehavior.set('prof-a', 'ok');
        fs.writeFileSync(path.join(local.dirs.get('prof-a'), 'cookies.sqlite'), 'a-v2');
        await mgr.handleProfileSessionEnded('prof-a', { forceSync: true });
        assert.equal(mgr.getStatus().pendingQueue.length, 0);

        // 4A. Root Cause 4: 401 marks authRequired=true; notifyAuthCookieUpdated (even with SAME cookie!) clears authRequired & drains!
        pushBehavior.set('prof-a', '401');
        fs.writeFileSync(path.join(local.dirs.get('prof-a'), 'cookies.sqlite'), 'a-v3');
        await assert.rejects(() => mgr.pushProfileToCloud('prof-a', { auto: true, forcePush: true }));
        assert.equal(mgr.getStatus().pendingQueue[0].authRequired, true);
        assert.equal(sessionCookie, '');

        // Re-login with the exact same cookie string 'cfx_session=tok-1' -> must NOT be skipped by dedup!
        sessionCookie = 'cfx_session=tok-1';
        pushBehavior.set('prof-a', 'ok');
        mgr.notifyAuthCookieUpdated(serverUrl, sessionCookie);
        await waitUntil(() => mgr.getStatus().pendingQueue.length === 0, {
            timeoutMs: 3_000,
            label: 'notifyAuthCookieUpdated to clear authRequired and drain prof-a'
        });

        // 4B. Watchdog recovery: create fresh manager from persisted state with authRequired=true + valid cookie (NO notifyAuthCookieUpdated call!)
        pushBehavior.set('prof-b', '401');
        fs.writeFileSync(path.join(local.dirs.get('prof-b'), 'cookies.sqlite'), 'b-v3');
        await assert.rejects(() => mgr.pushProfileToCloud('prof-b', { auto: true, forcePush: true }));
        assert.equal(mgr.getStatus().pendingQueue[0].authRequired, true);
    } finally {
        mgr.dispose();
    }

    // Boot a brand-new manager with watchdogIntervalMs=120 and a valid cookie already present
    sessionCookie = 'cfx_session=tok-restored';
    pushBehavior.set('prof-b', 'ok');
    const mgr2 = createLocalCloudSyncManager({
        stateDir,
        getCloudConfig: () => ({ serverUrl }),
        getSessionCookie: () => sessionCookie,
        setSessionCookie: (_u, next) => { sessionCookie = next; },
        loadStudioState: () => local.state,
        saveStudioState: () => {},
        resolveProfileDir: local.resolveProfileDir,
        isProfileRunning: () => false,
        requestGatewayBinary: mockGateway,
        exportBundleFn: exportProfileSyncBundle,
        importBundleFn: importProfileSyncBundle,
        sqliteSettleDelayMs: 0,
        lockWaitMaxMs: 200,
        watchdogIntervalMs: 120
    });
    try {
        await waitUntil(() => mgr2.getStatus().pendingQueue.length === 0, {
            timeoutMs: 3_000,
            label: 'watchdog timer to recover persisted authRequired pendingQueue item automatically'
        });
    } finally {
        mgr2.dispose();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('Root Cause 5: gateway dataOnly push never resurrects a deleted cloud profile, and ewmaUploadMs does not falsely throttle idle 12Mbps link', async () => {
    // 5A. Verify computeBandwidthWatermarkPolicy does NOT escalate idle/low-watermark link due to normal 65s upload duration
    const pIdleSlowEwma = computeBandwidthWatermarkPolicy({
        upMbps: 12,
        downMbps: 12,
        rxBps: 100_000,
        txBps: 50_000,
        activeUploads: 0,
        ewmaUploadMs: 65_000
    });
    assert.equal(pIdleSlowEwma.level, 'idle', 'Idle link with 65s ewmaUploadMs must remain idle');
    assert.equal(pIdleSlowEwma.busy, false);
    assert.equal(pIdleSlowEwma.recommendedUploadBps, 975_000);

    const pSingleUploadSlowEwma = computeBandwidthWatermarkPolicy({
        upMbps: 12,
        downMbps: 12,
        rxBps: 250_000,
        txBps: 50_000,
        activeUploads: 1,
        ewmaUploadMs: 65_000
    });
    assert.equal(pSingleUploadSlowEwma.level, 'moderate', 'Single upload on low-watermark link with 65s ewma must stay moderate, not high');
    assert.equal(pSingleUploadSlowEwma.busy, false);

    const pTrulyCongested = computeBandwidthWatermarkPolicy({
        upMbps: 12,
        downMbps: 12,
        rxBps: 850_000,
        txBps: 50_000,
        activeUploads: 1,
        ewmaUploadMs: 135_000
    });
    assert.equal(pTrulyCongested.level, 'high', 'Genuinely congested (>50% watermark + >120s ewma) still escalates to high');
    assert.equal(pTrulyCongested.busy, true);

    // 5B. Live gateway test: deleting a cloud profile while open locally + closing browser (dataOnly=true) returns 404 profile_not_found
    // and does NOT resurrect the deleted profile on cloud, while pruning it from client pendingQueue.
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-dataonly-404-'));
    const cloudDir = path.join(tmpDir, 'cloud');
    const clientDir = path.join(tmpDir, 'client');
    const dbPath = path.join(tmpDir, 'gw.sqlite');
    const credentialsFile = path.join(tmpDir, 'initial-admin.json');
    const dataDir = path.join(tmpDir, 'gw-data');
    fs.mkdirSync(cloudDir, { recursive: true });
    fs.mkdirSync(clientDir, { recursive: true });

    const cloud = makeTempProfileState(cloudDir, [
        { id: 'prof-del-1', name: 'To Be Deleted', cookiePayload: 'cloud-v1' }
    ]);
    const local = makeTempProfileState(clientDir, []);

    const gw = createCloudGateway({
        port: 0,
        host: '127.0.0.1',
        httpsEnabled: false,
        dbPath,
        credentialsFile,
        dataDir,
        disableDirectEgress: false,
        streamManager: {
            getSession: () => null,
            listSessions: () => [],
            closeSession: async () => {},
            closeAll: async () => {},
            shutdownAll: async () => {}
        },
        backendRpc: async (method, params) => {
            if (method === 'profiles') return cloud.state.profiles;
            if (method === 'projects') return cloud.state.projects;
            if (method === 'proxies') return cloud.state.proxies;
            if (method === 'export_profile_sync_bundle') {
                return await exportProfileSyncBundle({
                    state: cloud.state,
                    profileId: params.profileId,
                    resolveProfileDir: cloud.resolveProfileDir,
                    isProfileRunning: () => false,
                    returnBinaryBuffer: false,
                    clientContentDigest: params.clientContentDigest || '',
                    metadataOnly: Boolean(params.metadataOnly)
                });
            }
            if (method === 'import_profile_sync_bundle') {
                return await importProfileSyncBundle({
                    state: cloud.state,
                    saveState: () => {},
                    bundle: params.bundle,
                    resolveProfileDir: cloud.resolveProfileDir,
                    isProfileRunning: () => false,
                    mode: params.mode || 'upsert',
                    targetProjectId: params.targetProjectId ?? null,
                    allowCreateProject: params.allowCreateProject !== false,
                    allowCreateProxy: params.allowCreateProxy !== false,
                    dataOnly: Boolean(params.dataOnly)
                });
            }
            return { ok: true };
        }
    });

    let cookie = '';
    let mgr = null;
    try {
        await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
        const gwServerUrl = `http://127.0.0.1:${gw.server.address().port}`;
        const adminCreds = JSON.parse(fs.readFileSync(credentialsFile, 'utf8'));

        mgr = createLocalCloudSyncManager({
            stateDir: path.join(clientDir, 'sync-state'),
            getCloudConfig: () => ({ serverUrl: gwServerUrl }),
            getSessionCookie: () => cookie,
            setSessionCookie: (_u, next) => { cookie = next; },
            loadStudioState: () => local.state,
            saveStudioState: () => {},
            resolveProfileDir: local.resolveProfileDir,
            isProfileRunning: () => false,
            sqliteSettleDelayMs: 0,
            lockWaitMaxMs: 200,
            watchdogIntervalMs: 0
        });

        const loginRes = await requestCloudGatewayJson(gwServerUrl, {
            path: '/api/auth/login',
            method: 'POST',
            body: { username: adminCreds.username, password: adminCreds.password }
        });
        assert.equal(loginRes.status, 200, loginRes.text);
        cookie = extractCloudSessionCookieFromHeaders(loginRes.headers);
        assert.ok(cookie, 'Expected cloud session cookie from /api/auth/login');

        // Pull prof-del-1 locally
        const pullRes = await mgr.pullAndPrepareProfile({ profileId: 'prof-del-1', profileName: 'To Be Deleted' });
        assert.equal(pullRes.ok, true);
        mgr.markSessionLaunched('prof-del-1', {
            profileName: 'To Be Deleted',
            leaseToken: pullRes.leaseToken,
            baseArchiveSha256: pullRes.baseArchiveSha256
        });

        // Simulate user modifying cookies locally while admin deletes prof-del-1 on cloud!
        const localProfDir = local.resolveProfileDir({ id: 'prof-del-1' });
        fs.writeFileSync(path.join(localProfDir, 'cookies.sqlite'), 'local-modified-after-delete');
        cloud.state.profiles = cloud.state.profiles.filter((p) => p.id !== 'prof-del-1');

        // Closing browser triggers dataOnly auto-sync -> gateway MUST reject 404 profile_not_found,
        // MUST NOT resurrect prof-del-1 on cloud, and client MUST auto-clean pendingQueue!
        await assert.rejects(
            () => mgr.handleProfileSessionEnded('prof-del-1', { forceSync: true }),
            (err) => err?.status === 404 && err?.code === 'profile_not_found'
        );
        assert.equal(
            cloud.state.profiles.some((p) => p.id === 'prof-del-1'),
            false,
            'dataOnly push must NEVER resurrect a deleted cloud profile'
        );
        assert.equal(
            mgr.getStatus().pendingQueue.length,
            0,
            'client must prune 404 profile_not_found from pendingQueue so it does not linger forever'
        );
    } finally {
        if (mgr) mgr.dispose();
        await gw.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
