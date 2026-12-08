import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

import {
    AUTO_DICT_META_BYTES,
    AUTO_DICT_META_MAGIC,
    autoDictIsIncompressible,
    createZstdDuplexManager,
    decodeXfrpcAutoDictMeta,
    encodeXfrpcAutoDictMeta,
    loadXfrpcAutoDict,
    persistXfrpcAutoDict,
    trainAutoDict
} from '../fingerprint/shared/zstd-duplex-dict.mjs';
import { buildDefaultLogWatchDirs, createDesktopLogCollector } from '../fingerprint/desktop/log-collector.mjs';
import { createDesktopTelemetry } from '../fingerprint/desktop/telemetry.mjs';
import { createCloudDb } from '../ops/cloud-server/auth-db.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import http from 'node:http';

function makeNoopStreamManager() {
    return {
        getSession: () => null,
        listSessions: () => [],
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async () => { throw new Error('unused'); },
        stopStreamSession: async () => ({ stopped: true }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => {}
    };
}

function generateRealisticLogBatch(seedOffset = 0, lines = 45) {
    const out = [];
    const components = ['netd-bridge', 'camoufox-launcher', 'cloud-bridge', 'proxy-relay', 'app-updater'];
    const events = [
        'socks5_handshake_ok',
        'xmux_stripe_ready',
        'zstd_auto_dict_sync',
        'profile_launch_started',
        'rpc_dispatch_completed',
        'cloud_knock_verified'
    ];
    for (let i = 0; i < lines; i += 1) {
        const idx = seedOffset + i;
        const comp = components[idx % components.length];
        const ev = events[idx % events.length];
        const ts = new Date(Date.UTC(2026, 11, 8, 13, Math.floor(idx / 60) % 60, idx % 60, (idx * 37) % 1000)).toISOString();
        out.push(
            `[${ts}] [INFO] component=${comp} event=${ev} profile_id=prof-us-east-${String(idx % 12).padStart(3, '0')} ` +
            `upstream=socks5://ops-user:rawPass#${idx % 100}@198.51.100.${(idx % 200) + 10}:1080 ` +
            `runtime_dir=/private/tmp/camoufox-netd-501/netd-runtime/stripe-${idx % 4}.sock ` +
            `latency_ms=${12 + (idx % 47)} tx_bytes=${4096 + (idx * 131) % 32768} rx_bytes=${8192 + (idx * 257) % 65536} status=OK`
        );
    }
    return out.join('\n');
}

test('xfrpc-auto-dict trainer beats plain zstd on realistic Camoufox/netd log corpus, guards collapse & skips incompressible inputs', () => {
    const trainSamples = [];
    for (let i = 0; i < 12; i += 1) {
        trainSamples.push(Buffer.from(generateRealisticLogBatch(i * 50, 28), 'utf8'));
    }

    const trained = trainAutoDict(trainSamples, { dictMaxBytes: 32 * 1024, gen: 1 });
    assert.ok(trained);
    assert.equal(trained.trainer, 'xfrpc-auto-dict');
    assert.equal(trained.gen, 1);
    assert.ok(trained.size >= 1024 && trained.size <= 32 * 1024, `unexpected dict size: ${trained.size}`);
    assert.match(trained.sha256, /^[0-9a-f]{64}$/);

    // Measure compression on fresh unseen log packets (realistic small/medium telemetry batches ~1-2 KiB each)
    let totalRaw = 0;
    let totalPlainZstd = 0;
    let totalDictZstd = 0;
    const zstdLevel = zlib.constants.ZSTD_c_compressionLevel;

    for (let i = 0; i < 20; i += 1) {
        const packet = Buffer.from(JSON.stringify({
            edition: 'admin',
            appVersion: '1.1.10',
            hostname: 'Studio-MacBook-Pro.local',
            logs: [{
                source: 'netd',
                filename: 'netd-runtime.log',
                lineCount: 6,
                content: generateRealisticLogBatch(10000 + i * 7, 6)
            }]
        }), 'utf8');
        const plain = zlib.zstdCompressSync(packet, { params: { [zstdLevel]: 3 } });
        const withDict = zlib.zstdCompressSync(packet, { dictionary: trained.dict, params: { [zstdLevel]: 3 } });
        assert.ok(zlib.zstdDecompressSync(withDict, { dictionary: trained.dict }).equals(packet));
        totalRaw += packet.length;
        totalPlainZstd += plain.length;
        totalDictZstd += withDict.length;
    }

    console.log(
        `[benchmark] xfrpc-auto-dict (${trained.size} B dict) on 20 unseen log packets: ` +
        `raw=${totalRaw} B | plain-zstd=${totalPlainZstd} B (${((totalPlainZstd / totalRaw) * 100).toFixed(1)}%) | ` +
        `zstd-dict=${totalDictZstd} B (${((totalDictZstd / totalRaw) * 100).toFixed(1)}%) | ` +
        `extra savings vs plain zstd=${(((totalPlainZstd - totalDictZstd) / totalPlainZstd) * 100).toFixed(1)}%`
    );

    assert.ok(
        totalDictZstd < totalPlainZstd,
        `expected zstd-dict (${totalDictZstd}) < plain zstd (${totalPlainZstd})`
    );

    // Optional native zstd --train path (runs on tp5 where /usr/bin/zstd is installed, or falls back gracefully)
    const nativeTrained = trainAutoDict(trainSamples, { dictMaxBytes: 32 * 1024, gen: 2, preferNativeTrain: true });
    assert.ok(nativeTrained);
    assert.ok(nativeTrained.trainer === 'zstd-train' || nativeTrained.trainer === 'xfrpc-auto-dict');

    // Collapse guard: healthy dict >= 2048 B is never replaced by a tiny collapsed candidate (< max(1024, cur/2))
    const healthyDict = Buffer.alloc(4096, 'A');
    const tinySample = Buffer.from('repeat-tiny-phrase-1234567890\n'.repeat(4), 'utf8');
    const guarded = trainAutoDict([tinySample], { dictMaxBytes: 32 * 1024, gen: 2, prevDict: healthyDict });
    assert.ok(guarded);
    assert.equal(guarded.collapseGuarded, true);
    assert.equal(guarded.keptPrevious, true);
    assert.ok(guarded.dict.equals(healthyDict));

    // Incompressible pre-checks (zstd, gzip, png, zip, high-entropy random bytes)
    assert.equal(autoDictIsIncompressible(Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), true);
    assert.equal(autoDictIsIncompressible(Buffer.from([0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), true);
    assert.equal(autoDictIsIncompressible(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), true);
    assert.equal(autoDictIsIncompressible(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), true);
    assert.equal(autoDictIsIncompressible(crypto.randomBytes(512)), true);
    assert.equal(autoDictIsIncompressible(Buffer.from(generateRealisticLogBatch(0, 5), 'utf8')), false);
});

test('NDAD0001 48-byte metadata binary format and atomic disk persistence round-trip & seed from xfrpc auto_dict_dir', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-ndad0001-'));
    const xfrpcDir = path.join(tmpDir, 'xfrpc-auto-dict');
    const mgrDir = path.join(tmpDir, 'mgr-persist');

    try {
        const dictBuf = Buffer.from(generateRealisticLogBatch(0, 20), 'utf8').subarray(0, 4096);
        const sha = crypto.createHash('sha256').update(dictBuf).digest('hex');

        const metaBuf = encodeXfrpcAutoDictMeta({ gen: 7, dict: dictBuf });
        assert.equal(metaBuf.length, AUTO_DICT_META_BYTES);
        assert.equal(metaBuf.length, 48);
        assert.ok(metaBuf.subarray(0, 8).equals(AUTO_DICT_META_MAGIC));
        assert.equal(metaBuf.readUInt32LE(8), 7);
        assert.equal(metaBuf.readUInt32LE(12), dictBuf.length);
        assert.equal(metaBuf.subarray(16, 48).toString('hex'), sha);

        const decoded = decodeXfrpcAutoDictMeta(metaBuf);
        assert.equal(decoded.magic, 'NDAD0001');
        assert.equal(decoded.gen, 7);
        assert.equal(decoded.len, dictBuf.length);
        assert.equal(decoded.sha256, sha);

        // Atomic persist & reload
        assert.equal(persistXfrpcAutoDict(xfrpcDir, { gen: 7, dict: dictBuf, trainer: 'xfrpc-auto-dict' }), true);
        assert.equal(fs.statSync(path.join(xfrpcDir, 'tx.meta')).size, 48);
        const reloaded = loadXfrpcAutoDict(xfrpcDir);
        assert.ok(reloaded);
        assert.equal(reloaded.gen, 7);
        assert.equal(reloaded.sha256, sha);
        assert.ok(reloaded.dict.equals(dictBuf));

        // Seed a brand-new duplex manager from xfrpc auto_dict_dir, verify persistence on restart
        const mgr1 = createZstdDuplexManager({
            role: 'client',
            persistDir: mgrDir,
            seedAutoDictDir: xfrpcDir
        });
        assert.equal(mgr1.getTxDict()?.sha256, sha);
        assert.equal(mgr1.getTxDict()?.gen, 7);

        // Register an RX dict and confirm warm reload on mgr2 restart
        const peerDict = Buffer.from('peer-shared-dictionary-payload-content-'.repeat(64), 'utf8');
        const reg = mgr1.registerRxDict(peerDict, { gen: 3, trainer: 'server-auto' });

        const mgr2 = createZstdDuplexManager({
            role: 'client',
            persistDir: mgrDir
        });
        assert.equal(mgr2.getTxDict()?.sha256, sha);
        assert.equal(mgr2.getTxDict()?.gen, 7);
        assert.ok(mgr2.getDict(reg.sha256)?.dict.equals(peerDict));
        assert.equal(mgr2.getStats().rxDictCount, 1);

        // Corrupt tx.meta magic -> returns null safely
        fs.writeFileSync(path.join(xfrpcDir, 'tx.meta'), Buffer.alloc(48, 0x41));
        assert.equal(loadXfrpcAutoDict(xfrpcDir), null);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('desktop log collector captures unredacted console output and incrementally tails files across appends and rotation without duplicates', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-log-collector-'));
    const logsDir = path.join(tmpDir, 'logs');
    const netdDir = path.join(tmpDir, 'netd-runtime');
    fs.mkdirSync(logsDir, { recursive: true });
    fs.mkdirSync(netdDir, { recursive: true });

    const appLog = path.join(logsDir, 'bridge-errors.log');
    const netdLog = path.join(netdDir, 'xfrpc-netd.err');
    fs.writeFileSync(appLog, 'line-1 secret=socks5://u:p@1.2.3.4:1080\nline-2 boot ok\n', 'utf8');
    fs.writeFileSync(netdLog, 'netd-start pid=9911\n', 'utf8');

    const delivered = [];
    const origLog = console.log;
    const origError = console.error;

    const collector = createDesktopLogCollector({
        stateDir: tmpDir,
        edition: 'admin',
        watchDirs: [logsDir, netdDir],
        includeDefaultPaths: false,
        captureConsole: true,
        flushIntervalMs: 60_000,
        onLogBatch: (batches) => delivered.push(...batches)
    });

    try {
        console.log('collector-test-info token=raw-unredacted-123');
        console.error('collector-test-error path=/Users/dev/secret');

        const firstFlush = collector.flushNow();
        assert.ok(firstFlush.length >= 3);
        const consoleBatch = firstFlush.find((b) => b.source === 'console');
        const bridgeBatch = firstFlush.find((b) => b.filename === 'bridge-errors.log');
        const netdBatch = firstFlush.find((b) => b.filename === 'xfrpc-netd.err');
        assert.ok(consoleBatch && consoleBatch.content.includes('token=raw-unredacted-123'));
        assert.ok(consoleBatch.content.includes('path=/Users/dev/secret'));
        assert.ok(bridgeBatch && bridgeBatch.source === 'bridge' && bridgeBatch.lineCount === 2);
        assert.ok(bridgeBatch.content.includes('socks5://u:p@1.2.3.4:1080'));
        assert.ok(netdBatch && netdBatch.source === 'netd' && netdBatch.content.includes('netd-start pid=9911'));

        // Flushing again with no new data produces ZERO duplicates
        const emptyFlush = collector.flushNow();
        assert.equal(emptyFlush.length, 0);

        // Append new lines to bridge-errors.log -> only appended lines are read
        fs.appendFileSync(appLog, 'line-3 incremental append\nline-4 second append\n', 'utf8');
        const secondFlush = collector.flushNow();
        assert.equal(secondFlush.length, 1);
        assert.equal(secondFlush[0].filename, 'bridge-errors.log');
        assert.equal(secondFlush[0].lineCount, 2);
        assert.equal(secondFlush[0].content, 'line-3 incremental append\nline-4 second append');

        // Rotate bridge-errors.log (unlink + recreate new inode with smaller file)
        fs.unlinkSync(appLog);
        fs.writeFileSync(appLog, 'rotated-line-1 fresh file\n', 'utf8');
        const rotatedFlush = collector.flushNow();
        assert.equal(rotatedFlush.length, 1);
        assert.equal(rotatedFlush[0].content, 'rotated-line-1 fresh file');

        // Truncate netdLog in-place (same inode, smaller size)
        fs.writeFileSync(netdLog, 'truncated-line-1\n', 'utf8');
        const truncFlush = collector.flushNow();
        assert.equal(truncFlush.length, 1);
        assert.equal(truncFlush[0].filename, 'xfrpc-netd.err');
        assert.equal(truncFlush[0].content, 'truncated-line-1');

        assert.ok(delivered.length >= 6);
    } finally {
        collector.dispose();
        assert.equal(console.log, origLog, 'console.log must be restored on dispose()');
        assert.equal(console.error, origError, 'console.error must be restored on dispose()');
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('full bidirectional Zstd dictionary HTTP E2E: legacy JSON, 428 dict_missing auto-push & retry, downlink zstd-dict, and admin APIs', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-zstd-e2e-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const credsPath = path.join(tmpDir, 'initial-admin.json');
    const clientStateDir = path.join(tmpDir, 'client-state');
    const adminStateDir = path.join(tmpDir, 'admin-state');

    const gateway = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        streamManager: makeNoopStreamManager(),
        backendRpc: async () => [],
        telemetryDuplexOptions: {
            dictMaxBytes: 32 * 1024,
            minSampleBytes: 4 * 1024,
            refreshMs: 0
        }
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;

    // Track 428 dict_missing + /api/telemetry/dict syncs by wrapping server request listener observation
    const observedRequests = [];
    gateway.server.on('request', (req, res) => {
        res.on('finish', () => {
            observedRequests.push({
                method: req.method,
                url: req.url,
                reqEncoding: req.headers['content-encoding'] || 'identity',
                reqDictSha: req.headers['x-zstd-dict-sha256'] || null,
                reqAcceptEncoding: req.headers['accept-encoding'] || '',
                reqAcceptDictSha: req.headers['x-zstd-accept-dict-sha256'] || null,
                status: res.statusCode,
                resEncoding: res.getHeader('content-encoding') || 'identity',
                resDictSha: res.getHeader('x-zstd-dict-sha256') || null,
                resServerDictSha: res.getHeader('x-zstd-server-dict-sha256') || null
            });
        });
    });

    const clientTelemetry = createDesktopTelemetry({
        edition: 'client',
        appVersion: '1.1.10',
        stateDir: clientStateDir,
        getCloudConfig: () => ({ serverUrl: baseUrl, tlsFingerprintSha256: '', knockToken: '' }),
        flushIntervalMs: 60_000,
        logFlushIntervalMs: 60_000,
        proactiveDictPush: false, // Force reactive 428 dict_missing -> auto-push -> retry flow!
        dictMaxBytes: 32 * 1024,
        dictMinSampleBytes: 4 * 1024,
        dictRefreshMs: 0
    });

    const adminTelemetry = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.10',
        stateDir: adminStateDir,
        getCloudConfig: () => ({ serverUrl: baseUrl, tlsFingerprintSha256: '', knockToken: '' }),
        flushIntervalMs: 60_000,
        logFlushIntervalMs: 60_000,
        proactiveDictPush: true,
        dictMaxBytes: 32 * 1024,
        dictMinSampleBytes: 4 * 1024,
        dictRefreshMs: 0
    });

    try {
        // 1. Legacy uncompressed JSON client still works (100% backward compatible with v1.1.6-v1.1.9)
        const legacyRes = await fetch(`${baseUrl}/api/telemetry/events`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                event: {
                    level: 'info',
                    category: 'legacy-compat',
                    edition: 'client',
                    appVersion: '1.1.6',
                    hostname: 'Legacy-Mac.local',
                    message: 'Uncompressed v1.1.6 client event'
                }
            })
        });
        assert.equal(legacyRes.status, 200);
        assert.deepEqual(await legacyRes.json(), { ok: true, inserted: 1 });

        // 2. Client uploads first batch of realistic logs -> trains TX dict (gen 1) AND triggers 428 dict_missing -> POST /api/telemetry/dict -> retries zstd-dict!
        clientTelemetry.captureLogs({
            source: 'console',
            filename: 'cloud-client-console.log',
            lineCount: 60,
            content: generateRealisticLogBatch(0, 60)
        });
        const firstUpload = await clientTelemetry.flushLogs();
        assert.equal(firstUpload.ok, true);
        assert.equal(firstUpload.sent, 1);
        assert.equal(firstUpload.requestEncoding, 'zstd-dict');

        // Verify the exact 428 -> POST /api/telemetry/dict -> 200 zstd-dict sequence happened!
        const saw428 = observedRequests.some((r) => r.url === '/api/telemetry/logs' && r.status === 428 && r.reqEncoding === 'zstd-dict');
        const sawDictPush = observedRequests.some((r) => r.url === '/api/telemetry/dict' && r.method === 'POST' && r.status === 200);
        const sawDictUpload200 = observedRequests.some((r) => r.url === '/api/telemetry/logs' && r.status === 200 && r.reqEncoding === 'zstd-dict');
        assert.equal(saw428, true, 'expected initial zstd-dict upload to receive 428 dict_missing');
        assert.equal(sawDictPush, true, 'expected client to auto-push TX dictionary to POST /api/telemetry/dict');
        assert.equal(sawDictUpload200, true, 'expected retried zstd-dict upload to succeed with 200');

        // Verify server trained its own downlink TX dictionary from the ingested logs and advertised X-Zstd-Server-Dict-Sha256
        const serverTxDict = gateway.telemetryDuplex.getTxDict();
        assert.ok(serverTxDict && serverTxDict.size >= 512, 'expected server to train a shared downlink dictionary from ingested logs');

        // Wait for client's background fetch of GET /api/telemetry/dict/:sha256 to finish
        await clientTelemetry.waitForPendingDictSync();
        const sawDictGet = observedRequests.some(
            (r) => r.method === 'GET' && r.url === `/api/telemetry/dict/${serverTxDict.sha256}` && r.status === 200
        );
        assert.equal(sawDictGet, true, 'expected client to fetch advertised server dictionary via GET /api/telemetry/dict/:sha256');
        assert.equal(clientTelemetry.getDuplexManager().getActiveRxDict()?.sha256, serverTxDict.sha256);

        // 3. Second client upload now sends BOTH uplink zstd-dict AND Accept-Encoding: zstd-dict + X-Zstd-Accept-Dict-Sha256 -> server responds with Content-Encoding: zstd-dict!
        const beforeCount = observedRequests.length;
        clientTelemetry.captureLogs({
            source: 'app-log',
            filename: 'camoufox-cloud.log',
            lineCount: 40,
            content: generateRealisticLogBatch(500, 40)
        });
        const secondUpload = await clientTelemetry.flushLogs();
        assert.equal(secondUpload.ok, true);
        assert.equal(secondUpload.requestEncoding, 'zstd-dict');
        assert.equal(secondUpload.responseEncoding, 'zstd-dict');
        assert.equal(secondUpload.response?.ok, true);
        assert.equal(secondUpload.response?.inserted, 1);
        assert.equal(secondUpload.response?.codec, 'zstd-dict');
        assert.ok(secondUpload.response.rawBytes > secondUpload.response.compressedBytes);

        const secondLogReq = observedRequests.slice(beforeCount).find((r) => r.url === '/api/telemetry/logs' && r.status === 200);
        assert.ok(secondLogReq);
        assert.equal(secondLogReq.reqEncoding, 'zstd-dict');
        assert.equal(secondLogReq.reqAcceptDictSha, serverTxDict.sha256);
        assert.equal(secondLogReq.resEncoding, 'zstd-dict');
        assert.equal(secondLogReq.resDictSha, serverTxDict.sha256);

        // 4. Admin edition proactive dict push + zstd-dict upload also works end-to-end
        adminTelemetry.captureLogs({
            source: 'netd',
            filename: 'netd-runtime.err',
            lineCount: 50,
            content: generateRealisticLogBatch(1200, 50)
        });
        const adminUpload = await adminTelemetry.flushLogs();
        assert.equal(adminUpload.ok, true);
        assert.equal(adminUpload.requestEncoding, 'zstd-dict');

        // 5. Reject bad SHA-256 on POST /api/telemetry/dict (400)
        const badDictRes = await fetch(`${baseUrl}/api/telemetry/dict`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/octet-stream',
                'X-Zstd-Dict-Sha256': '0'.repeat(64)
            },
            body: Buffer.from('not-matching-sha-dict-bytes'.repeat(4), 'utf8')
        });
        assert.equal(badDictRes.status, 400);

        // 6. Zip-bomb protection on /api/telemetry/events (> 512 KiB decompressed -> 413)
        const bombPayload = Buffer.from(JSON.stringify({ event: { level: 'error', category: 'bomb', message: 'A'.repeat(600 * 1024) } }), 'utf8');
        const bombCompressed = zlib.zstdCompressSync(bombPayload);
        assert.ok(bombCompressed.length < 10 * 1024, 'bomb payload should compress tiny on wire');
        const bombRes = await fetch(`${baseUrl}/api/telemetry/events`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Encoding': 'zstd'
            },
            body: bombCompressed
        });
        assert.equal(bombRes.status, 413);

        // 7. Admin RBAC & inspection endpoints: GET /api/admin/telemetry/logs, GET /api/admin/telemetry/compression, DELETE /api/admin/telemetry/logs
        assert.equal((await fetch(`${baseUrl}/api/admin/telemetry/logs`)).status, 401);
        assert.equal((await fetch(`${baseUrl}/api/admin/telemetry/compression`)).status, 401);

        const ownerCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(ownerCreds)
        });
        assert.equal(loginRes.status, 200);
        const adminCookie = loginRes.headers.get('set-cookie').split(';')[0];

        const logsRes = await fetch(`${baseUrl}/api/admin/telemetry/logs?limit=50`, {
            headers: { Cookie: adminCookie }
        });
        assert.equal(logsRes.status, 200);
        const logsBody = await logsRes.json();
        assert.equal(logsBody.ok, true);
        assert.equal(logsBody.logs.length, 3);
        assert.equal(logsBody.stats.total, 3);
        assert.ok(logsBody.stats.totalRawBytes > logsBody.stats.totalCompressedBytes);
        assert.ok(logsBody.stats.savedBytes > 0);
        assert.ok(logsBody.stats.compressionRatio < 0.35, `expected strong compression ratio, got ${logsBody.stats.compressionRatio}`);
        assert.equal(logsBody.stats.byCodec['zstd-dict'], 3);
        assert.equal(logsBody.stats.byEdition.client, 2);
        assert.equal(logsBody.stats.byEdition.admin, 1);
        // Verify unredacted content preserved verbatim
        assert.ok(logsBody.logs.some((l) => l.content.includes('socks5://ops-user:rawPass#')));

        // Filter by source & search
        const netdOnly = await (await fetch(`${baseUrl}/api/admin/telemetry/logs?source=netd&search=${encodeURIComponent('netd-runtime.err')}`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(netdOnly.logs.length, 1);
        assert.equal(netdOnly.logs[0].edition, 'admin');

        // Filter by source=files matches all non-console file logs (app-log + netd) and excludes console
        const filesOnly = await (await fetch(`${baseUrl}/api/admin/telemetry/logs?source=files`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(filesOnly.ok, true);
        assert.equal(filesOnly.logs.length, 2);
        assert.equal(filesOnly.logs.some((l) => l.source === 'console'), false);
        assert.deepEqual(filesOnly.logs.map((l) => l.source).sort(), ['app-log', 'netd']);

        // Compression stats endpoint
        const compRes = await fetch(`${baseUrl}/api/admin/telemetry/compression`, {
            headers: { Cookie: adminCookie }
        });
        assert.equal(compRes.status, 200);
        const compBody = await compRes.json();
        assert.equal(compBody.ok, true);
        assert.ok(compBody.server.txDictGen >= 1);
        assert.ok(compBody.server.txDictHits >= 1, 'expected server downlink zstd-dict hit');
        assert.ok(compBody.server.rxDictHits >= 3, 'expected server uplink zstd-dict hits');
        assert.ok(compBody.server.rxRawBytes > compBody.server.rxCompressedBytes);
        assert.ok(compBody.logs.savedBytes > 0);

        const clientStats = clientTelemetry.getCompressionStats();
        assert.ok(clientStats.txDictGen >= 1);
        assert.ok(clientStats.txDictHits >= 2);
        assert.ok(clientStats.rxDictHits >= 1, 'expected client downlink zstd-dict hit');
        assert.ok(clientStats.txRawBytes > clientStats.txCompressedBytes);

        console.log(
            `[e2e-stats] clientTX: raw=${clientStats.txRawBytes}B -> comp=${clientStats.txCompressedBytes}B (ratio=${clientStats.txRatio}) | ` +
            `serverRX: raw=${compBody.server.rxRawBytes}B -> comp=${compBody.server.rxCompressedBytes}B (ratio=${compBody.server.rxRatio}) | ` +
            `serverTX(downlink): dictGen=${compBody.server.txDictGen} dictHits=${compBody.server.txDictHits} | ` +
            `dbLogs: raw=${compBody.logs.totalRawBytes}B -> comp=${compBody.logs.totalCompressedBytes}B (saved=${compBody.logs.savedBytes}B, ratio=${compBody.logs.compressionRatio})`
        );

        // DELETE /api/admin/telemetry/logs clears rows
        const delRes = await fetch(`${baseUrl}/api/admin/telemetry/logs`, {
            method: 'DELETE',
            headers: { Cookie: adminCookie }
        });
        assert.equal(delRes.status, 200);
        assert.deepEqual(await delRes.json(), { ok: true, deleted: 3 });

        const afterDel = await (await fetch(`${baseUrl}/api/admin/telemetry/logs`, {
            headers: { Cookie: adminCookie }
        })).json();
        assert.equal(afterDel.logs.length, 0);
        assert.equal(afterDel.stats.total, 0);
    } finally {
        clientTelemetry.dispose();
        adminTelemetry.dispose();
        await gateway.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('listTelemetryLogs({ source: "files" }) matches netd/app-log/bridge/file and excludes console', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-log-source-filter-'));
    const dbPath = path.join(tmpDir, 'cloud.sqlite');
    const db = createCloudDb(dbPath);
    try {
        db.insertTelemetryLogs([
            { edition: 'admin', source: 'console', filename: 'studio-console.log', lineCount: 1, content: 'console line' },
            { edition: 'admin', source: 'netd', filename: 'netd-runtime.err', lineCount: 1, content: 'netd line' },
            { edition: 'client', source: 'app-log', filename: 'camoufox-cloud.log', lineCount: 1, content: 'app log line' },
            { edition: 'admin', source: 'bridge', filename: 'bridge-errors.log', lineCount: 1, content: 'bridge line' },
            { edition: 'client', source: 'file', filename: 'misc.log', lineCount: 1, content: 'file line' }
        ]);

        const filesRes = db.listTelemetryLogs({ source: 'files', limit: 50 });
        assert.equal(filesRes.logs.length, 4);
        assert.deepEqual(
            filesRes.logs.map((r) => r.source).sort(),
            ['app-log', 'bridge', 'file', 'netd']
        );
        assert.equal(filesRes.logs.some((r) => r.source === 'console'), false);

        // Case-insensitive 'FILES' behaves identically
        const filesUpper = db.listTelemetryLogs({ source: 'FILES', limit: 50 });
        assert.equal(filesUpper.logs.length, 4);

        // Exact source filter still works for console and individual file sources
        const consoleRes = db.listTelemetryLogs({ source: 'console', limit: 50 });
        assert.equal(consoleRes.logs.length, 1);
        assert.equal(consoleRes.logs[0].source, 'console');

        const bridgeRes = db.listTelemetryLogs({ source: 'bridge', limit: 50 });
        assert.equal(bridgeRes.logs.length, 1);
        assert.equal(bridgeRes.logs[0].source, 'bridge');
    } finally {
        db.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('exponential backoff retry automatically recovers both flush() and flushLogs() after transient failures', async () => {
    let eventAttempts = 0;
    let logAttempts = 0;
    const deliveredEvents = [];
    const deliveredLogs = [];

    const srv = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const raw = Buffer.concat(chunks);
            const ce = String(req.headers['content-encoding'] || '').trim().toLowerCase();
            const bodyBuf = ce === 'zstd' ? zlib.zstdDecompressSync(raw) : raw;
            const parsed = JSON.parse(bodyBuf.toString('utf8'));

            if (req.method === 'POST' && req.url === '/api/telemetry/events') {
                eventAttempts += 1;
                if (eventAttempts <= 2) {
                    res.writeHead(503, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'transient_unavailable' }));
                    return;
                }
                deliveredEvents.push(...(parsed.events || []));
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, inserted: (parsed.events || []).length }));
                return;
            }

            if (req.method === 'POST' && req.url === '/api/telemetry/logs') {
                logAttempts += 1;
                if (logAttempts <= 2) {
                    res.writeHead(503, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'transient_unavailable' }));
                    return;
                }
                deliveredLogs.push(...(parsed.logs || []));
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, inserted: (parsed.logs || []).length }));
                return;
            }

            res.writeHead(404);
            res.end();
        });
    });

    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${srv.address().port}`;

    const telemetry = createDesktopTelemetry({
        edition: 'client',
        appVersion: '1.1.11',
        getCloudConfig: () => ({ serverUrl: baseUrl, tlsFingerprintSha256: '', knockToken: '' }),
        flushIntervalMs: 60_000,
        logFlushIntervalMs: 60_000,
        retryBaseDelayMs: 35,
        retryMaxDelayMs: 120,
        compression: false
    });

    try {
        telemetry.capture({ level: 'info', category: 'retry-test', message: 'recover-event-after-503' });
        telemetry.captureLogs({ source: 'console', filename: 'cloud-client-console.log', lineCount: 1, content: 'recover-log-after-503' });

        // First manual flushes fail with 503 and schedule automatic backoff retries
        const firstEventRes = await telemetry.flush();
        const firstLogRes = await telemetry.flushLogs();
        assert.equal(firstEventRes.ok, false);
        assert.equal(firstEventRes.status, 503);
        assert.equal(telemetry.getQueueSize(), 1);
        assert.equal(firstLogRes.ok, false);
        assert.equal(firstLogRes.status, 503);
        assert.equal(telemetry.getLogQueueSize(), 1);

        // Wait WITHOUT any new capture()/captureLogs()/flush() calls; backoff timers must auto-recover both queues
        const deadline = Date.now() + 2500;
        while ((telemetry.getQueueSize() > 0 || telemetry.getLogQueueSize() > 0) && Date.now() < deadline) {
            await new Promise((r) => setTimeout(r, 25));
        }

        assert.equal(telemetry.getQueueSize(), 0, 'event queue should drain via automatic backoff retry');
        assert.equal(telemetry.getLogQueueSize(), 0, 'log queue should drain via automatic backoff retry');
        assert.equal(eventAttempts, 3);
        assert.equal(logAttempts, 3);
        assert.equal(deliveredEvents.length, 1);
        assert.equal(deliveredEvents[0].message, 'recover-event-after-503');
        assert.equal(deliveredLogs.length, 1);
        assert.equal(deliveredLogs[0].content, 'recover-log-after-503');
    } finally {
        telemetry.dispose();
        await new Promise((resolve) => srv.close(resolve));
    }
});

test('428 dict_missing re-compresses payload with fallback TX dict when original dict was evicted from txHistory', async () => {
    const serverDuplex = createZstdDuplexManager({ role: 'server', minSampleBytes: 1024 * 1024 });
    let clientTelemetry = null;
    let evictedInitialDict = false;
    let initialDictSha = '';
    let fallbackDictSha = '';
    const logPostEvents = [];
    let decodedRetryBody = null;

    const srv = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const raw = Buffer.concat(chunks);

            if (req.method === 'POST' && req.url === '/api/telemetry/dict') {
                const ce = String(req.headers['content-encoding'] || '').trim().toLowerCase();
                const dictBuf = ce === 'zstd' ? zlib.zstdDecompressSync(raw) : raw;
                const sha = String(req.headers['x-zstd-dict-sha256'] || '').trim().toLowerCase();
                const gen = Number(req.headers['x-zstd-dict-gen'] || 1) || 1;
                serverDuplex.registerRxDict(dictBuf, { sha256: sha, gen });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, sha256: sha, gen }));
                return;
            }

            if (req.method === 'POST' && req.url === '/api/telemetry/logs') {
                const enc = String(req.headers['content-encoding'] || 'identity').trim().toLowerCase();
                const dictSha = String(req.headers['x-zstd-dict-sha256'] || '').trim().toLowerCase();
                try {
                    const dec = serverDuplex.decompressPayload(raw, { encoding: enc, dictSha256: dictSha });
                    decodedRetryBody = JSON.parse(dec.body.toString('utf8'));
                    logPostEvents.push({ status: 200, enc, dictSha });
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: true, inserted: decodedRetryBody.logs?.length || 0, codec: enc }));
                } catch (err) {
                    if (err?.code === 'ERR_ZSTD_DICT_MISSING') {
                        logPostEvents.push({ status: 428, enc, dictSha });
                        if (!evictedInitialDict && clientTelemetry) {
                            evictedInitialDict = true;
                            const dup = clientTelemetry.getDuplexManager();
                            // Rotate TX dict 5 times so txHistory (cap 4) evicts initialDictSha completely
                            for (let r = 1; r <= 5; r += 1) {
                                const rotatedSample = Buffer.from(
                                    Array.from(
                                        { length: 80 },
                                        (_, j) => `[rot-${r}] phase=evict-${r}-token-${(j % 4)} detail=rotated-corpus-segment-${r}-${j % 7} path=/opt/rot-${r}/worker.log`
                                    ).join('\n'),
                                    'utf8'
                                );
                                dup.feedSample(rotatedSample, { allowAutoTrain: false });
                                dup.forceTrain({ bypassNovelty: true });
                            }
                            fallbackDictSha = dup.getTxDict()?.sha256 || '';
                            assert.equal(dup.getDict(dictSha), null, 'original compressed TX dict must be evicted from txHistory');
                            assert.ok(fallbackDictSha && fallbackDictSha !== dictSha);
                        }
                        res.writeHead(428, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ ok: false, error: 'dict_missing', dictSha256: dictSha }));
                        return;
                    }
                    logPostEvents.push({ status: 400, enc, dictSha, error: err?.message });
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: err?.message || 'decompress_failed' }));
                }
                return;
            }

            res.writeHead(404);
            res.end();
        });
    });

    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${srv.address().port}`;

    clientTelemetry = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.11',
        getCloudConfig: () => ({ serverUrl: baseUrl, tlsFingerprintSha256: '', knockToken: '' }),
        flushIntervalMs: 60_000,
        logFlushIntervalMs: 60_000,
        proactiveDictPush: false,
        dictMaxBytes: 16 * 1024,
        dictMinSampleBytes: 2 * 1024,
        dictRefreshMs: 60_000
    });

    try {
        // Pre-train initial TX dict D1
        const dup = clientTelemetry.getDuplexManager();
        dup.feedSample(Buffer.from(generateRealisticLogBatch(0, 60), 'utf8'), { allowAutoTrain: false });
        const d1 = dup.forceTrain({ bypassNovelty: true });
        assert.ok(d1?.sha256);
        initialDictSha = d1.sha256;

        const targetLog = generateRealisticLogBatch(500, 30);
        clientTelemetry.captureLogs({
            source: 'netd',
            filename: 'netd-evict-test.log',
            lineCount: 30,
            content: targetLog
        });

        const res = await clientTelemetry.flushLogs();
        assert.equal(res.ok, true);
        assert.equal(res.status, 200);
        assert.equal(res.sent, 1);
        assert.equal(logPostEvents.length, 2);
        assert.equal(logPostEvents[0].status, 428);
        assert.equal(logPostEvents[0].dictSha, initialDictSha);
        assert.equal(logPostEvents[1].status, 200);
        assert.equal(logPostEvents[1].enc, 'zstd-dict');
        assert.equal(logPostEvents[1].dictSha, fallbackDictSha);
        assert.equal(decodedRetryBody?.logs?.[0]?.content, targetLog);
    } finally {
        clientTelemetry.dispose();
        await new Promise((resolve) => srv.close(resolve));
    }
});

test('server duplex manager defaults to 256 RX dicts (>64 without eviction), allows up to 512, and keeps client default at 16', () => {
    const serverMgr = createZstdDuplexManager({ role: 'server' });
    const shas = [];
    for (let i = 0; i < 70; i += 1) {
        const dictBuf = Buffer.from(`server-rx-dict-client-${String(i).padStart(3, '0')}-` + 'telemetry-phrase-'.repeat(24), 'utf8');
        const reg = serverMgr.registerRxDict(dictBuf, { gen: 1, trainer: 'xfrpc-auto-dict' });
        shas.push(reg.sha256);
    }
    assert.equal(serverMgr.getStats().rxDictCount, 70);
    assert.ok(serverMgr.getDict(shas[0]), 'first registered RX dict must not be evicted at 70 dicts on server');
    assert.ok(serverMgr.getDict(shas[69]), 'latest registered RX dict must be present');

    // Upper clamp allows > 256 up to 512 (spot check with 300 dicts)
    const largeMgr = createZstdDuplexManager({ role: 'server', maxRxDicts: 512 });
    const largeFirst = largeMgr.registerRxDict(Buffer.from('large-dict-0-' + 'a'.repeat(128), 'utf8')).sha256;
    for (let i = 1; i < 300; i += 1) {
        largeMgr.registerRxDict(Buffer.from(`large-dict-${i}-` + 'b'.repeat(128), 'utf8'));
    }
    assert.equal(largeMgr.getStats().rxDictCount, 300);
    assert.ok(largeMgr.getDict(largeFirst), 'first dict retained under maxRxDicts=512');

    // Client role still defaults to 16
    const clientMgr = createZstdDuplexManager({ role: 'client' });
    const clientFirst = clientMgr.registerRxDict(Buffer.from('client-dict-0-' + 'c'.repeat(128), 'utf8')).sha256;
    for (let i = 1; i < 20; i += 1) {
        clientMgr.registerRxDict(Buffer.from(`client-dict-${i}-` + 'd'.repeat(128), 'utf8'));
    }
    assert.equal(clientMgr.getStats().rxDictCount, 16);
    assert.equal(clientMgr.getDict(clientFirst), null);
});

test('buildDefaultLogWatchDirs keeps Camoufox Studio and Camoufox Cloud disjoint on darwin', () => {
    const adminDirs = buildDefaultLogWatchDirs({ stateDir: '/tmp/cfx-state-admin', edition: 'admin', platform: 'darwin' });
    const clientDirs = buildDefaultLogWatchDirs({ stateDir: '/tmp/cfx-state-client', edition: 'client', platform: 'darwin' });

    assert.equal(adminDirs.some((d) => d.endsWith(path.join('Library', 'Logs', 'Camoufox Studio'))), true);
    assert.equal(adminDirs.some((d) => d.includes('Camoufox Cloud')), false, 'admin edition must not watch Camoufox Cloud logs');

    assert.equal(clientDirs.some((d) => d.endsWith(path.join('Library', 'Logs', 'Camoufox Cloud'))), true);
    assert.equal(clientDirs.some((d) => d.includes('Camoufox Studio')), false, 'client edition must not watch Camoufox Studio logs');
});
