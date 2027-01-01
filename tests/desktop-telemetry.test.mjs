import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { createDesktopTelemetry } from '../fingerprint/desktop/telemetry.mjs';
import { createDesktopLogCollector } from '../fingerprint/desktop/log-collector.mjs';

function generateSelfSignedCert() {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-telemetry-tls-'));
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');
    execFileSync(
        'openssl',
        [
            'req',
            '-x509',
            '-newkey',
            'rsa:2048',
            '-keyout',
            keyPath,
            '-out',
            certPath,
            '-days',
            '1',
            '-nodes',
            '-subj',
            '/CN=127.0.0.1'
        ],
        { stdio: 'pipe' }
    );
    const key = fs.readFileSync(keyPath, 'utf8');
    const cert = fs.readFileSync(certPath, 'utf8');
    const x509 = new crypto.X509Certificate(cert);
    const fingerprint256 = x509.fingerprint256;
    fs.rmSync(tmpDir, { recursive: true, force: true });
    return { key, cert, fingerprint256 };
}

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

function readBodyJson(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            try {
                let raw = Buffer.concat(chunks);
                const ce = String(req.headers['content-encoding'] || '').trim().toLowerCase();
                if (ce === 'zstd') {
                    raw = zlib.zstdDecompressSync(raw);
                }
                resolve(JSON.parse(raw.toString('utf8')));
            } catch (err) {
                reject(err);
            }
        });
        req.on('error', reject);
    });
}

test('captures full unredacted payload, static machine metadata, error details, and circular context without throwing', async () => {
    const receivedBatches = [];
    const srv = http.createServer(async (req, res) => {
        if (req.method === 'POST' && req.url === '/api/telemetry/events') {
            receivedBatches.push({
                contentType: req.headers['content-type'],
                body: await readBodyJson(req)
            });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, accepted: 1 }));
            return;
        }
        res.writeHead(404);
        res.end();
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const baseUrl = `http://127.0.0.1:${srv.address().port}`;

    const telemetry = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.6',
        getCloudConfig: () => ({ serverUrl: baseUrl, tlsFingerprintSha256: '', knockToken: '' }),
        baseDir: '/Applications/Camoufox Studio.app/Contents/Resources/resources/suite/desktop',
        flushIntervalMs: 60_000
    });

    try {
        const meta = telemetry.getMetadata();
        assert.equal(meta.edition, 'admin');
        assert.equal(meta.appVersion, '1.1.6');
        assert.equal(meta.hostname, os.hostname());
        assert.equal(meta.platform, process.platform);
        assert.equal(meta.arch, process.arch);
        assert.equal(meta.osRelease, os.release());
        assert.equal(meta.nodeVersion, process.version);
        assert.match(meta.machineId, /^[0-9a-f]{32}$/);

        const netdErr = Object.assign(
            new Error('netd exited prematurely with code 137 (SIGKILL) at /private/tmp/camoufox-netd-501/netd'),
            {
                code: 'NETD_BOOT_FAILED',
                exitCode: 137,
                signal: 'SIGKILL',
                netdStderr: 'dyld: Library not loaded: @rpath/libnetd.dylib for user alice@host.local'
            }
        );
        const circularCtx = {
            profileId: 'prof-42',
            proxy: 'socks5://alice:superSecretPass@198.51.100.10:1080',
            localPath: '/Users/alice/Library/Application Support/Camoufox/profiles/prof-42'
        };
        circularCtx.self = circularCtx;

        const evt = telemetry.capture({
            level: 'error',
            category: 'netd-boot',
            error: netdErr,
            context: circularCtx
        });
        assert.ok(evt);
        assert.equal(evt.level, 'error');
        assert.equal(evt.category, 'netd-boot');

        const flushRes = await telemetry.flush();
        assert.equal(flushRes.ok, true);
        assert.ok(receivedBatches.length >= 1);

        const allEvents = receivedBatches.flatMap((b) => b.body.events || []);
        assert.equal(allEvents.length, 1);
        const delivered = allEvents[0];
        assert.match(receivedBatches[0].contentType, /application\/json/i);
        assert.equal(delivered.edition, 'admin');
        assert.equal(delivered.appVersion, '1.1.6');
        assert.equal(delivered.hostname, os.hostname());
        assert.equal(delivered.platform, process.platform);
        assert.equal(delivered.arch, process.arch);
        assert.equal(delivered.osRelease, os.release());
        assert.equal(delivered.machineId, meta.machineId);
        assert.ok(delivered.message.includes('/private/tmp/camoufox-netd-501/netd'));
        assert.ok(delivered.stack && delivered.stack.includes('netd exited prematurely'));
        // Confirm NOTHING was redacted
        assert.equal(delivered.context.proxy, 'socks5://alice:superSecretPass@198.51.100.10:1080');
        assert.equal(delivered.context.localPath, '/Users/alice/Library/Application Support/Camoufox/profiles/prof-42');
        assert.equal(delivered.context.self, '[Circular]');
        assert.equal(delivered.context.errorDetails.exitCode, 137);
        assert.equal(delivered.context.errorDetails.signal, 'SIGKILL');
        assert.equal(
            delivered.context.errorDetails.netdStderr,
            'dyld: Library not loaded: @rpath/libnetd.dylib for user alice@host.local'
        );
        assert.equal(delivered.context.nodeVersion, process.version);
        assert.equal(
            delivered.context.baseDir,
            '/Applications/Camoufox Studio.app/Contents/Resources/resources/suite/desktop'
        );
    } finally {
        telemetry.dispose();
        await new Promise((r) => srv.close(r));
    }
});

test('TLS-pinned HTTPS delivery succeeds with matching SHA-256 fingerprint and rejects mismatched pin', async () => {
    const { key, cert, fingerprint256 } = generateSelfSignedCert();
    const received = [];
    const tlsSrv = https.createServer({ key, cert }, async (req, res) => {
        if (req.method === 'POST' && req.url === '/api/telemetry/events') {
            received.push(await readBodyJson(req));
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
            return;
        }
        res.writeHead(404);
        res.end();
    });
    await new Promise((r) => tlsSrv.listen(0, '127.0.0.1', r));
    const httpsUrl = `https://127.0.0.1:${tlsSrv.address().port}`;

    // 1. Wrong pin must fail closed without throwing and keep events queued
    const wrongPin = '00:'.repeat(31) + '00';
    let knockCalls = 0;
    const badTelemetry = createDesktopTelemetry({
        edition: 'client',
        appVersion: '1.1.6',
        getCloudConfig: () => ({
            serverUrl: httpsUrl,
            tlsFingerprintSha256: wrongPin,
            knockToken: Buffer.from(
                JSON.stringify({ host: '127.0.0.1', ports: [11111, 22222, 33333], secret: 's', url: httpsUrl })
            ).toString('base64url')
        }),
        flushIntervalMs: 60_000,
        sendKnockFn: async () => {
            knockCalls += 1;
            return { ok: true };
        }
    });

    // 2. Matching pin must succeed and deliver payload
    const goodTelemetry = createDesktopTelemetry({
        edition: 'client',
        appVersion: '1.1.6',
        getCloudConfig: () => ({
            serverUrl: httpsUrl,
            tlsFingerprintSha256: fingerprint256,
            knockToken: ''
        }),
        flushIntervalMs: 60_000
    });

    try {
        badTelemetry.capture({ level: 'info', category: 'tls-pin-reject', message: 'should-not-arrive' });
        const badRes = await badTelemetry.flush();
        assert.equal(badRes.ok, false);
        assert.equal(badRes.sent, 0);
        assert.equal(badTelemetry.getQueueSize(), 1);
        assert.equal(knockCalls, 0, 'TLS pin mismatch must not trigger knock retry');
        assert.equal(received.length, 0);

        goodTelemetry.capture({
            level: 'info',
            category: 'app-boot',
            message: 'Camoufox Cloud Client v1.1.6 booted',
            context: { port: 17420 }
        });
        const goodRes = await goodTelemetry.flush();
        assert.equal(goodRes.ok, true);
        assert.equal(goodRes.sent, 1);
        assert.equal(goodTelemetry.getQueueSize(), 0);
        assert.equal(received.length, 1);
        assert.equal(received[0].events[0].edition, 'client');
        assert.equal(received[0].events[0].category, 'app-boot');
        assert.equal(received[0].events[0].message, 'Camoufox Cloud Client v1.1.6 booted');
    } finally {
        badTelemetry.dispose();
        goodTelemetry.dispose();
        await new Promise((r) => tlsSrv.close(r));
    }
});

test('caps queue at 200 newest events and flushes info batches on periodic timer', async () => {
    const received = [];
    const srv = http.createServer(async (req, res) => {
        if (req.method === 'POST' && req.url === '/api/telemetry/events') {
            const payload = await readBodyJson(req);
            received.push(payload.events);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
            return;
        }
        res.writeHead(404);
        res.end();
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const baseUrl = `http://127.0.0.1:${srv.address().port}`;

    // Test 1: queue cap at 200 when offline
    const deadPort = await getUnusedPort();
    const cappedTelemetry = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.6',
        getCloudConfig: () => ({ serverUrl: `http://127.0.0.1:${deadPort}`, tlsFingerprintSha256: '', knockToken: '' }),
        flushIntervalMs: 60_000,
        maxQueueSize: 200
    });

    // Test 2: periodic timer flush for info batch
    const timerTelemetry = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.6',
        getCloudConfig: () => ({ serverUrl: baseUrl, tlsFingerprintSha256: '', knockToken: '' }),
        flushIntervalMs: 60
    });

    try {
        for (let i = 0; i < 250; i += 1) {
            cappedTelemetry.capture({ level: 'info', category: 'burst', message: `evt-${i}` });
        }
        assert.equal(cappedTelemetry.getQueueSize(), 200);

        timerTelemetry.capture({ level: 'info', category: 'app-boot', message: 'boot-1' });
        timerTelemetry.capture({ level: 'warn', category: 'cloud-probe', message: 'warn-2' });
        await new Promise((r) => setTimeout(r, 200));

        assert.equal(timerTelemetry.getQueueSize(), 0);
        const flat = received.flat();
        assert.equal(flat.length, 2);
        assert.equal(flat[0].message, 'boot-1');
        assert.equal(flat[1].message, 'warn-2');

        // Test 3: >50 queued events chunk into <=50 events per POST (matching server ingest cap)
        received.length = 0;
        const chunkTelemetry = createDesktopTelemetry({
            edition: 'admin',
            appVersion: '1.1.6',
            getCloudConfig: () => ({ serverUrl: baseUrl, tlsFingerprintSha256: '', knockToken: '' }),
            flushIntervalMs: 60_000
        });
        try {
            for (let i = 0; i < 75; i += 1) {
                chunkTelemetry.capture({ level: 'info', category: 'chunk-test', message: `m-${i}` });
            }
            const chunkRes = await chunkTelemetry.flush();
            assert.equal(chunkRes.ok, true);
            assert.equal(chunkRes.sent, 75);
            assert.equal(chunkTelemetry.getQueueSize(), 0);
            assert.equal(received.length, 2);
            assert.equal(received[0].length, 50);
            assert.equal(received[1].length, 25);
        } finally {
            chunkTelemetry.dispose();
        }
    } finally {
        cappedTelemetry.dispose();
        timerTelemetry.dispose();
        await new Promise((r) => srv.close(r));
    }
});

test('automatically sends 5s UDP knock sequence on connection failure and retries delivery', async () => {
    const targetPort = await getUnusedPort();
    const baseUrl = `http://127.0.0.1:${targetPort}`;
    const receivedEvents = [];
    const knockPackets = [];
    const udpSocks = [];
    const knockPorts = [];

    let lateServer = null;
    let serverStarted = false;

    for (let i = 0; i < 3; i += 1) {
        const sock = dgram.createSocket('udp4');
        await new Promise((r) => sock.bind(0, '127.0.0.1', r));
        const port = sock.address().port;
        sock.on('message', (msg) => {
            knockPackets.push({ port, text: msg.toString('utf8') });
            if (knockPackets.length === 3 && !serverStarted) {
                serverStarted = true;
                lateServer = http.createServer(async (req, res) => {
                    if (req.method === 'POST' && req.url === '/api/telemetry/events') {
                        const body = await readBodyJson(req);
                        receivedEvents.push(...(body.events || []));
                        res.writeHead(200, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ ok: true }));
                        return;
                    }
                    res.writeHead(404);
                    res.end();
                });
                lateServer.listen(targetPort, '127.0.0.1');
            }
        });
        udpSocks.push(sock);
        knockPorts.push(port);
    }

    const knockToken = Buffer.from(
        JSON.stringify({
            host: '127.0.0.1',
            ports: knockPorts,
            secret: 'telemetry-knock-secret-hex',
            url: baseUrl
        }),
        'utf8'
    ).toString('base64url');

    const telemetry = createDesktopTelemetry({
        edition: 'client',
        appVersion: '1.1.6',
        getCloudConfig: () => ({ serverUrl: baseUrl, tlsFingerprintSha256: '', knockToken }),
        flushIntervalMs: 60_000,
        knockDelayMs: 20,
        postKnockWaitMs: 120
    });

    try {
        telemetry.capture({
            level: 'info',
            category: 'cloud-knock',
            message: 'recovering after stealth firewall lock'
        });
        const res = await telemetry.flush();
        assert.equal(res.ok, true);
        assert.equal(res.knocked, true);
        assert.equal(res.sent, 1);
        assert.equal(knockPackets.length, 3);
        assert.equal(receivedEvents.length, 1);
        assert.equal(receivedEvents[0].message, 'recovering after stealth firewall lock');
    } finally {
        telemetry.dispose();
        for (const s of udpSocks) {
            try { s.close(); } catch {}
        }
        if (lateServer) {
            await new Promise((r) => lateServer.close(r));
        }
    }
});

test('offline resilience retains queued events and delivers once server comes online', async () => {
    const port = await getUnusedPort();
    const baseUrl = `http://127.0.0.1:${port}`;
    const received = [];

    const telemetry = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.6',
        getCloudConfig: () => ({ serverUrl: baseUrl, tlsFingerprintSha256: '', knockToken: '' }),
        flushIntervalMs: 60_000,
        requestTimeoutMs: 1000
    });

    let srv = null;
    try {
        telemetry.capture({ level: 'info', category: 'offline-test', message: 'queued-while-offline' });
        const failedRes = await telemetry.flush();
        assert.equal(failedRes.ok, false);
        assert.equal(failedRes.sent, 0);
        assert.equal(telemetry.getQueueSize(), 1);

        // Bring server online on the same port and flush again
        srv = http.createServer(async (req, res) => {
            if (req.method === 'POST' && req.url === '/api/telemetry/events') {
                const body = await readBodyJson(req);
                received.push(...(body.events || []));
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true }));
                return;
            }
            res.writeHead(404);
            res.end();
        });
        await new Promise((r) => srv.listen(port, '127.0.0.1', r));

        const okRes = await telemetry.flush();
        assert.equal(okRes.ok, true);
        assert.equal(okRes.sent, 1);
        assert.equal(telemetry.getQueueSize(), 0);
        assert.equal(received.length, 1);
        assert.equal(received[0].message, 'queued-while-offline');
    } finally {
        telemetry.dispose();
        if (srv) await new Promise((r) => srv.close(r));
    }
});

test('disabled telemetry and global hooks lifecycle behave safely', async () => {
    const disabled = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.6',
        enabled: false
    });
    assert.equal(disabled.isEnabled(), false);
    assert.equal(disabled.capture({ level: 'error', category: 'x', message: 'ignored' }), null);
    assert.equal(disabled.installGlobalHooks(), false);
    const flushRes = await disabled.flush();
    assert.equal(flushRes.skipped, true);

    const beforeUncaught = process.listenerCount('uncaughtException');
    const beforeRejection = process.listenerCount('unhandledRejection');

    const active = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.6',
        enabled: true
    });
    assert.equal(active.installGlobalHooks(), true);
    assert.equal(active.installGlobalHooks(), false); // idempotent
    assert.equal(process.listenerCount('uncaughtException'), beforeUncaught + 1);
    assert.equal(process.listenerCount('unhandledRejection'), beforeRejection + 1);

    active.dispose();
    assert.equal(process.listenerCount('uncaughtException'), beforeUncaught);
    assert.equal(process.listenerCount('unhandledRejection'), beforeRejection);
});

test('packaging and hot-patch scripts include telemetry.mjs (and netd-bridge.mjs for admin)', () => {
    const stageSrc = fs.readFileSync(
        path.resolve('fingerprint/desktop/scripts/stage-resources.mjs'),
        'utf8'
    );
    const buildEditionsSrc = fs.readFileSync(
        path.resolve('fingerprint/desktop/scripts/build-editions.mjs'),
        'utf8'
    );
    const publishSrc = fs.readFileSync(
        path.resolve('ops/scripts/publish-app-release.mjs'),
        'utf8'
    );

    assert.ok(stageSrc.includes("copyFile('desktop/telemetry.mjs')"));
    assert.ok(stageSrc.includes("copyFile('desktop/log-collector.mjs')"));
    assert.ok(stageSrc.includes("copyFile('shared/zstd-duplex-dict.mjs')"));
    assert.ok(buildEditionsSrc.includes("'telemetry.mjs'"));
    assert.ok(buildEditionsSrc.includes("'log-collector.mjs'"));
    assert.ok(buildEditionsSrc.includes("'zstd-duplex-dict.mjs'"));
    assert.ok(publishSrc.includes("'telemetry.mjs'"));
    assert.ok(publishSrc.includes("'log-collector.mjs'"));
    assert.ok(publishSrc.includes("'zstd-duplex-dict.mjs'"));
    assert.ok(publishSrc.includes("'netd-bridge.mjs'"));
});

test('offline telemetry spool persists events across app restarts and flushes once server recovers', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-telemetry-spool-'));
    const received = [];
    let srv = null;
    try {
        // Phase 1: server unreachable -> capture error, attempt flush, dispose (simulating app restart)
        const t1 = createDesktopTelemetry({
            edition: 'client',
            appVersion: '1.1.50',
            stateDir: tmpDir,
            getCloudConfig: () => ({ serverUrl: 'http://127.0.0.1:1', knockToken: '', tlsFingerprintSha256: '' }),
            flushIntervalMs: 60_000,
            retryBaseDelayMs: 60_000,
            requestTimeoutMs: 400
        });
        t1.capture({
            level: 'error',
            category: 'cloud-knock',
            message: 'Post-knock timeout while offline',
            context: { protocol: 'tcp', host: '156.238.245.223' }
        });
        const failRes = await t1.flush();
        assert.equal(failRes.ok, false);
        assert.equal(t1.getQueueSize(), 1);
        t1.dispose();

        const spoolFile = path.join(tmpDir, 'telemetry-spool-client.json');
        assert.equal(fs.existsSync(spoolFile), true, 'offline event must be persisted to spool file');

        // Phase 2: server comes online, new process starts with same stateDir -> reloads spool & delivers!
        srv = http.createServer((req, res) => {
            const chunks = [];
            req.on('data', (c) => chunks.push(c));
            req.on('end', () => {
                const raw = Buffer.concat(chunks);
                const ce = String(req.headers['content-encoding'] || '').toLowerCase();
                const body = ce === 'zstd' ? zlib.zstdDecompressSync(raw) : raw;
                const json = JSON.parse(body.toString('utf8'));
                if (Array.isArray(json.events)) received.push(...json.events);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, inserted: json.events?.length || 0 }));
            });
        });
        await new Promise((r) => srv.listen(0, '127.0.0.1', r));
        const srvUrl = `http://127.0.0.1:${srv.address().port}`;

        const t2 = createDesktopTelemetry({
            edition: 'client',
            appVersion: '1.1.50',
            stateDir: tmpDir,
            getCloudConfig: () => ({ serverUrl: srvUrl, knockToken: '', tlsFingerprintSha256: '' }),
            flushIntervalMs: 60_000
        });
        assert.equal(t2.getQueueSize(), 1, 'new telemetry instance must reload persisted offline event');
        const okRes = await t2.flush();
        assert.equal(okRes.ok, true);
        assert.equal(okRes.sent, 1);
        assert.equal(received.length, 1);
        assert.equal(received[0].category, 'cloud-knock');
        assert.equal(received[0].message, 'Post-knock timeout while offline');
        assert.equal(received[0].context.protocol, 'tcp');
        assert.equal(fs.existsSync(spoolFile), false, 'spool file must be cleaned up after full delivery');
        t2.dispose();
    } finally {
        if (srv) await new Promise((r) => srv.close(r));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('log collector persists file cursors across restarts so rotated historical logs are not re-uploaded', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-log-cursor-'));
    const logsDir = path.join(tmpDir, 'logs');
    fs.mkdirSync(logsDir, { recursive: true });
    const oldLog = path.join(logsDir, 'app-2026-11-27.log');
    fs.writeFileSync(oldLog, 'old-line-1\nold-line-2\n', 'utf8');

    try {
        const c1 = createDesktopLogCollector({
            stateDir: tmpDir,
            edition: 'admin',
            watchDirs: [logsDir],
            includeDefaultPaths: false,
            captureConsole: false,
            flushIntervalMs: 0
        });
        const firstBatches = c1.pollLogFiles({ drainRemainders: true });
        assert.equal(firstBatches.length, 1);
        assert.match(firstBatches[0].content, /old-line-1/);
        c1.dispose();

        // Restart collector with same stateDir: unchanged historical log must produce 0 duplicate batches
        const c2 = createDesktopLogCollector({
            stateDir: tmpDir,
            edition: 'admin',
            watchDirs: [logsDir],
            includeDefaultPaths: false,
            captureConsole: false,
            flushIntervalMs: 0
        });
        const dupBatches = c2.pollLogFiles({ drainRemainders: true });
        assert.equal(dupBatches.length, 0, 'unchanged historical log must not be re-uploaded on restart');

        // Appending a new line must deliver ONLY the newly appended line
        fs.appendFileSync(oldLog, 'new-line-3\n', 'utf8');
        const incBatches = c2.pollLogFiles({ drainRemainders: true });
        assert.equal(incBatches.length, 1);
        assert.equal(incBatches[0].content, 'new-line-3');
        c2.dispose();
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('stage-resources stages full shared/ modules (proxy-qr.mjs) and verifyStagedEsmImports catches missing relative modules', async () => {
    const { verifyStagedEsmImports } = await import('../fingerprint/desktop/scripts/stage-resources.mjs');
    const stageSrc = fs.readFileSync(path.resolve('fingerprint/desktop/scripts/stage-resources.mjs'), 'utf8');
    const { collectWindowsSuiteCopyPlan } = await import('../fingerprint/desktop/scripts/build-windows.mjs');
    assert.ok(stageSrc.includes("path.join(stageRoot, 'shared')"), 'stage-resources must stage full shared/ directory');
    const winShared = collectWindowsSuiteCopyPlan({ productId: 'platform-studio' }).directories
        .find(d => d.dstRel === 'shared' && d.required && d.exists);
    assert.equal(fs.realpathSync(winShared.src), fs.realpathSync('fingerprint/shared'));

    // 1. Real fingerprint tree must pass static ESM import completeness verification
    const tmpStage = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-esm-stage-'));
    try {
        fs.cpSync(path.resolve('fingerprint/desktop'), path.join(tmpStage, 'desktop'), {
            recursive: true,
            filter: (s) => !s.includes(`${path.sep}node_modules`) && !s.includes(`${path.sep}src-tauri`) && !s.includes(`${path.sep}dist`) && !s.includes(`${path.sep}vendor${path.sep}netd`)
        });
        fs.cpSync(path.resolve('fingerprint/src'), path.join(tmpStage, 'src'), { recursive: true });
        fs.cpSync(path.resolve('fingerprint/shared'), path.join(tmpStage, 'shared'), { recursive: true });
        fs.cpSync(path.resolve('fingerprint/scripts'), path.join(tmpStage, 'scripts'), { recursive: true });

        assert.doesNotThrow(() => verifyStagedEsmImports(tmpStage));

        const popupModule = path.join(tmpStage, 'desktop', 'browser-popup.mjs');
        fs.rmSync(popupModule);
        assert.throws(() => verifyStagedEsmImports(tmpStage), /browser-popup\.mjs/);
        fs.copyFileSync(path.resolve('fingerprint/desktop/browser-popup.mjs'), popupModule);

        // 2. Removing shared/proxy-qr.mjs must fail loudly during staging (regression for Startup Error ERR_MODULE_NOT_FOUND)
        fs.rmSync(path.join(tmpStage, 'shared', 'proxy-qr.mjs'));
        assert.throws(
            () => verifyStagedEsmImports(tmpStage),
            /proxy-qr\.mjs/
        );
    } finally {
        fs.rmSync(tmpStage, { recursive: true, force: true });
    }
});

test('boot-crash-reporter has zero relative imports and delivers pre-boot startup-crash telemetry', async () => {
    const reporterPath = path.resolve('fingerprint/desktop/boot-crash-reporter.mjs');
    const src = fs.readFileSync(reporterPath, 'utf8');
    assert.equal(/(?:^|\n)\s*import\s+[^'"]*['"]\./.test(src), false, 'boot-crash-reporter must use node:* built-ins only');

    const { reportBootCrash } = await import('../fingerprint/desktop/boot-crash-reporter.mjs');
    const received = [];
    const srv = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => {
            received.push({ path: req.url, json: JSON.parse(body) });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
        });
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const port = srv.address().port;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-boot-crash-'));
    try {
        const res = await reportBootCrash({
            crashMessage: "ERR_MODULE_NOT_FOUND: file:///Applications/Camoufox%20Studio.app/.../suite/shared/proxy-qr.mjs\n  at finalizeResolution",
            edition: 'admin',
            appVersion: '1.1.72',
            stateDir: tmpDir,
            cloudConfigOverride: { serverUrl: `http://127.0.0.1:${port}`, knockToken: '', tlsFingerprintSha256: '' }
        });
        assert.equal(res.ok, true);
        assert.equal(received.length, 1);
        assert.equal(received[0].path, '/api/telemetry/report');
        assert.equal(received[0].json.events[0].category, 'startup-crash');
        assert.match(received[0].json.events[0].stack, /proxy-qr\.mjs/);
    } finally {
        await new Promise((r) => srv.close(r));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
