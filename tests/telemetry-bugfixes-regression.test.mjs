import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';

import {
    createPinnedHttpsAgent,
    probeCloudHealth
} from '../fingerprint/desktop/cloud-bridge.mjs';
import { CamoufoxTrafficRecorder } from '../fingerprint/src/camoufox/traffic-recorder.js';

let serverHooksPromise = null;
async function getServerHooks() {
    if (!serverHooksPromise) {
        process.env.CAMOUFOX_TEST_MODE = '1';
        process.env.CAMOUFOX_DISABLE_TELEMETRY = '1';
        serverHooksPromise = import('../fingerprint/desktop/server.mjs').then((m) => m.__serverTestHooks);
    }
    return serverHooksPromise;
}

test('probeCloudHealth & createPinnedHttpsAgent enforce timeoutMs on stalled TLS handshake tarpit', async () => {
    const tarpit = net.createServer((sock) => {
        sock.on('error', () => {});
    });
    await new Promise((resolve) => tarpit.listen(0, '127.0.0.1', resolve));
    const port = tarpit.address().port;

    try {
        const t0 = Date.now();
        const res = await probeCloudHealth(`https://127.0.0.1:${port}`, {
            tlsFingerprintSha256: 'aa'.repeat(32),
            timeoutMs: 400
        });
        const elapsed = Date.now() - t0;

        assert.equal(res.ok, false);
        assert.equal(res.reachable, false);
        assert.equal(res.timedOut, true);
        assert.equal(res.timeoutMs, 400);
        assert.equal(res.code, 'ETIMEDOUT');
        assert.equal(res.stage, 'tls-handshake');
        assert.ok(elapsed < 1800, `probeCloudHealth took ${elapsed}ms instead of respecting 400ms timeout`);

        // Also verify createPinnedHttpsAgent directly enforces handshake timeout
        const agent = createPinnedHttpsAgent('127.0.0.1', port, 'aa'.repeat(32), { timeoutMs: 300 });
        const t1 = Date.now();
        await assert.rejects(
            () => new Promise((resolve, reject) => {
                const req = https.request(
                    { hostname: '127.0.0.1', port, path: '/api/health', method: 'GET', agent },
                    (r) => { r.resume(); resolve(); }
                );
                req.on('error', reject);
                req.end();
            }),
            (err) => err?.code === 'ETIMEDOUT' && err?.stage === 'tls-handshake'
        );
        const agentElapsed = Date.now() - t1;
        assert.ok(agentElapsed < 1500, `createPinnedHttpsAgent took ${agentElapsed}ms instead of ~300ms`);
    } finally {
        tarpit.close();
    }
});

test('isLoopbackHttpEndpointReachable distinguishes listening vs closed loopback endpoints', async () => {
    const hooks = await getServerHooks();

    // Closed ephemeral port
    const probeSrv = net.createServer();
    await new Promise((resolve) => probeSrv.listen(0, '127.0.0.1', resolve));
    const openPort = probeSrv.address().port;
    assert.equal(await hooks.isLoopbackHttpEndpointReachable(`http://127.0.0.1:${openPort}/`, 350), true);

    await new Promise((resolve) => probeSrv.close(resolve));
    const t0 = Date.now();
    const closedOk = await hooks.isLoopbackHttpEndpointReachable(`http://127.0.0.1:${openPort}/`, 350);
    const elapsed = Date.now() - t0;
    assert.equal(closedOk, false);
    assert.ok(elapsed < 1000, `Closed loopback probe took ${elapsed}ms`);

    // Non-loopback URLs are not blocked by loopback precheck
    assert.equal(await hooks.isLoopbackHttpEndpointReachable('https://example.com/', 350), true);
});

test('TrafficRecorder SHA-256 mismatch is detected as recoverable and auto-rotated cleanly without losing archive', async () => {
    const hooks = await getServerHooks();
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'tr-recover-'));
    try {
        const profileId = 'recover-profile-1';
        const profileDir = path.join(tmpBase, profileId);
        const trafficDir = path.join(profileDir, 'traffic');
        const nativeDir = path.join(profileDir, '.native');
        fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
        fs.mkdirSync(trafficDir, { recursive: true, mode: 0o700 });
        fs.mkdirSync(nativeDir, { recursive: true, mode: 0o700 });
        const storage = {
            profileDir,
            trafficDir,
            payloadsDir: path.join(trafficDir, 'payloads'),
            nativeDir,
            preTlsWireLogPath: path.join(trafficDir, 'pre-tls-wire.ndjson'),
            neckoMozLogPath: path.join(nativeDir, 'necko-pre-tls.moz_log'),
            harPath: path.join(trafficDir, 'network.har'),
            attributionIndexPath: path.join(trafficDir, 'traffic-index.json'),
            trafficNdjsonPath: path.join(trafficDir, 'traffic.ndjson')
        };

        let closed = false;
        const rec1 = new CamoufoxTrafficRecorder({
            profileId,
            trafficDir: storage.trafficDir,
            profileNativeDir: storage.nativeDir,
            trustedLocal: true,
            nativeLogsAreClosed: () => closed,
            sslKeyLog: false,
            sslKeyLogPath: null,
            preTlsWireLogPath: storage.preTlsWireLogPath,
            neckoMozLog: true,
            neckoMozLogPath: storage.neckoMozLogPath,
            harPath: storage.harPath,
            os: 'macos'
        });
        fs.writeFileSync(rec1.neckoMozLogPath, '2026-12-12 07:30:00.000 UTC - [Parent 1: Main Thread]: D/nsHostResolver init\n', { mode: 0o600 });
        await rec1.flushSummary({ nativeLogsClosed: false });
        closed = true;
        await rec1.stop({ nativeLogsClosed: true });

        // Simulate Firefox overwriting necko-pre-tls.moz_log after seal
        fs.writeFileSync(rec1.neckoMozLogPath, '2026-12-12 07:31:00.000 UTC - [Parent 2: Main Thread]: D/nsHostResolver overwritten\n', { mode: 0o600 });

        let caughtErr = null;
        try {
            new CamoufoxTrafficRecorder({
                profileId,
                trafficDir: storage.trafficDir,
                profileNativeDir: storage.nativeDir,
                trustedLocal: true,
                nativeLogsAreClosed: () => false,
                sslKeyLog: false,
                sslKeyLogPath: null,
                preTlsWireLogPath: storage.preTlsWireLogPath,
                neckoMozLog: true,
                neckoMozLogPath: storage.neckoMozLogPath,
                harPath: storage.harPath,
                os: 'macos'
            });
        } catch (err) {
            caughtErr = err;
        }
        assert.ok(caughtErr, 'Expected SHA-256 mismatch error');
        assert.equal(hooks.isRecoverableTrafficIntegrityError(caughtErr), true);

        const rot = hooks.rotateProfileTrafficIfNeeded(storage, { force: true });
        assert.equal(rot.rotated, true);
        assert.ok(fs.existsSync(path.join(rot.archiveDir, '.native', 'necko-pre-tls.moz_log')), 'Old evidence must be preserved in archive');

        // Fresh recorder initializes cleanly after forced archive rotation
        const rec2 = new CamoufoxTrafficRecorder({
            profileId,
            trafficDir: storage.trafficDir,
            profileNativeDir: storage.nativeDir,
            trustedLocal: true,
            nativeLogsAreClosed: () => false,
            sslKeyLog: false,
            sslKeyLogPath: null,
            preTlsWireLogPath: storage.preTlsWireLogPath,
            neckoMozLog: true,
            neckoMozLogPath: storage.neckoMozLogPath,
            harPath: storage.harPath,
            os: 'macos'
        });
        await rec2.flushSummary({ nativeLogsClosed: false });
        await rec2.stop({ nativeLogsClosed: true });
    } finally {
        fs.rmSync(tmpBase, { recursive: true, force: true });
    }
});

test('serveStatic returns 404 text/plain for missing /assets/*.js instead of 200 text/html on both Studio and Cloud Client servers', async () => {
    const hooks = await getServerHooks();
    assert.equal(hooks.isStaticAssetPathname('/assets/vendor-react-DxdQDRP7.js'), true);
    assert.equal(hooks.isStaticAssetPathname('/assets/style-ABC.css'), true);
    assert.equal(hooks.isStaticAssetPathname('/favicon.ico'), true);
    assert.equal(hooks.isStaticAssetPathname('/profiles'), false);
    assert.equal(hooks.isStaticAssetPathname('/'), false);

    const verifyServer = async (entry, portEnvKey) => {
        const tmpState = fs.mkdtempSync(path.join(os.tmpdir(), 'static-404-'));
        const srvPort = 41000 + Math.floor(Math.random() * 15000);
        const child = spawn(process.execPath, [entry], {
            env: {
                ...process.env,
                [portEnvKey]: String(srvPort),
                HOST: '127.0.0.1',
                CAMOUFOX_STATE_DIR: tmpState,
                CAMOUFOX_DISABLE_TELEMETRY: '1',
                CAMOUFOX_NO_AUTO_OPEN: '1'
            },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        try {
            let assetResp = null;
            for (let i = 0; i < 40; i++) {
                await new Promise((r) => setTimeout(r, 150));
                try {
                    assetResp = await new Promise((resolve, reject) => {
                        const req = http.get(`http://127.0.0.1:${srvPort}/assets/index-NONEXISTENT999.js`, (res) => {
                            let body = '';
                            res.on('data', (c) => { body += c; });
                            res.on('end', () => resolve({
                                status: res.statusCode,
                                contentType: res.headers['content-type'],
                                cacheControl: res.headers['cache-control'],
                                body
                            }));
                        });
                        req.on('error', reject);
                    });
                    break;
                } catch {}
            }
            assert.ok(assetResp, `${entry} failed to start on port ${srvPort}`);
            assert.equal(assetResp.status, 404, `${entry} must return 404 for missing hashed JS chunk`);
            assert.match(String(assetResp.contentType || ''), /^text\/plain/i);
            assert.equal(assetResp.cacheControl, 'no-store');
        } finally {
            child.kill('SIGTERM');
            await new Promise((r) => setTimeout(r, 200));
            fs.rmSync(tmpState, { recursive: true, force: true });
        }
    };

    await verifyServer('fingerprint/desktop/server.mjs', 'CAMOUFOX_UI_PORT');
    await verifyServer('fingerprint/desktop/cloud-client-server.mjs', 'CAMOUFOX_UI_PORT');
});

test('VPN and device-fingerprint effectiveness telemetry snapshots classify healthy, fallback, exit-mismatch, and WebRTC leak states without leaking credentials', async () => {
    const hooks = await getServerHooks();

    // 1. Healthy VPN via xfrpc-netd with verified exit IP
    const okVpn = hooks.buildVpnEffectiveTelemetrySnapshot({
        profile: { id: 'p1', name: 'acct' },
        preset: { presetId: 'mac-mbp16-m4-max-16c-128g', os: 'macos' },
        proxy: { kind: 'socks5', host: '133.169.2.154', port: 7108, username: 'secret-user', password: 'secret-password', last_ip: '133.169.2.154' },
        relay: { engine: 'xfrpc-netd', port: 51234, dnsStubPort: 51235, dohPort: 51236, dnsMode: 'xfrpc-private-doh+dot-local', dnsDisguise: 'xfrpc-private-dns', udpMode: 'socks5-udp', udpSupported: true, fallbackFromNetd: false, fallbackReason: null },
        effectiveNetworkConfig: { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns', udp_mode: 'socks5-udp' },
        launchBundle: { firefoxUserPrefs: { 'network.proxy.failover_direct': false, 'network.proxy.socks_remote_dns': true } },
        geoLocale: { country: 'JP', timezone: 'Asia/Tokyo' },
        ipReputation: { ip: '133.169.2.154', country: 'JP', timezone: 'Asia/Tokyo', score: 95, verdict: 'adopt' },
        ipv4OnlyProxy: true
    });
    assert.equal(okVpn.level, 'info');
    assert.equal(okVpn.context.vpnEffective, true);
    assert.equal(okVpn.context.exitIpVerified, true);
    assert.equal(okVpn.context.failoverDirectDisabled, true);
    assert.equal(JSON.stringify(okVpn).includes('secret-password'), false);
    assert.equal(JSON.stringify(okVpn).includes('secret-user'), false);

    // 2. Fallback from netd to node-relay -> warn + vpnEffective=false
    const fallbackVpn = hooks.buildVpnEffectiveTelemetrySnapshot({
        profile: { id: 'p2' },
        preset: { presetId: 'mac-mba13-m1-8c-16g', os: 'macos' },
        proxy: { kind: 'socks5', host: '103.100.109.243', port: 9255, last_ip: '103.100.109.243' },
        relay: { engine: 'node-relay', port: 52000, fallbackFromNetd: true, fallbackReason: 'netd spawn failed' },
        effectiveNetworkConfig: { engine: 'xfrpc-netd' },
        launchBundle: { firefoxUserPrefs: { 'network.proxy.failover_direct': false } },
        geoLocale: { country: 'PH' },
        ipReputation: { ip: '103.100.109.243', country: 'PH' }
    });
    assert.equal(fallbackVpn.level, 'warn');
    assert.equal(fallbackVpn.context.fallbackFromNetd, true);
    assert.equal(fallbackVpn.context.vpnEffective, false);

    // 3. Exit IP mismatch -> error
    const mismatchVpn = hooks.buildVpnEffectiveTelemetrySnapshot({
        profile: { id: 'p3' },
        preset: { presetId: 'win-xps15', os: 'windows' },
        proxy: { kind: 'socks5', host: '1.2.3.4', port: 1080, last_ip: '1.2.3.4', last_country: 'US', last_timezone: 'America/New_York' },
        relay: { engine: 'xfrpc-netd', port: 52001, fallbackFromNetd: false },
        ipReputation: { ip: '9.9.9.9', country: 'US' }
    });
    assert.equal(mismatchVpn.level, 'error');
    assert.equal(mismatchVpn.context.exitIpMismatch, true);
    assert.equal(mismatchVpn.context.vpnEffective, false);

    // 4. Fingerprint + WebRTC audit summary: clean pass vs WebRTC leak
    const cleanAudit = hooks.summarizeFingerprintAndVpnAudit({
        passedCount: 18,
        totalCount: 18,
        allPassed: true,
        failedChecks: [],
        checks: [
            { name: '1. 浏览器内核与引擎', ok: true, detail: 'Camoufox' },
            { name: '4. WebGL 渲染器与 GPU', ok: true, detail: 'Apple M4 Max' },
            { name: '5. 屏幕几何·DPR·媒体查询', ok: true, detail: '1728x1117' },
            { name: '6. 时区与语言 Locale', ok: true, detail: 'Asia/Tokyo' },
            { name: '7. WebRTC 防泄漏检测', ok: true, detail: '0 leak' },
            { name: '18. WebDriver 与自动化痕迹', ok: true, detail: 'false' }
        ]
    }, { proxyBound: true, activeEngine: 'xfrpc-netd', observedExitIp: '133.169.2.154', exitIpVerified: true });
    assert.equal(cleanAudit.status, 'pass');
    assert.equal(cleanAudit.fingerprintEffective, true);
    assert.equal(cleanAudit.webrtcLeakDetected, false);
    assert.equal(cleanAudit.vectors.webgl, true);
    assert.equal(cleanAudit.vectors.webrtcNoLeak, true);
    assert.equal(cleanAudit.vpnRouting.webrtcNoLeak, true);

    const leakAudit = hooks.summarizeFingerprintAndVpnAudit({
        passedCount: 17,
        totalCount: 18,
        allPassed: false,
        failedChecks: [{ name: '7. WebRTC 防泄漏检测', detail: '代理旁路公网 IP 泄漏: 223.73.119.248' }],
        checks: [
            { name: '4. WebGL 渲染器与 GPU', ok: true, detail: 'Apple M1' },
            { name: '7. WebRTC 防泄漏检测', ok: false, detail: '代理旁路公网 IP 泄漏' }
        ]
    }, { proxyBound: true, activeEngine: 'xfrpc-netd' });
    assert.equal(leakAudit.status, 'webrtc_leak');
    assert.equal(leakAudit.webrtcLeakDetected, true);
    assert.equal(leakAudit.fingerprintEffective, false);
    assert.equal(leakAudit.vectors.webrtcNoLeak, false);
});

test('probeCloudHealth & createPinnedHttpsAgent send keep-alive and reject cleanly on pre-TLS socket close', async () => {
    const http = await import('node:http');
    const seenConnections = [];
    const srv = http.createServer((req, res) => {
        seenConnections.push(String(req.headers.connection || '').toLowerCase());
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, version: '1.1.88' }));
    });
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const httpPort = srv.address().port;

    const closer = net.createServer((sock) => {
        sock.destroy();
    });
    await new Promise((resolve) => closer.listen(0, '127.0.0.1', resolve));
    const closerPort = closer.address().port;

    try {
        const health = await probeCloudHealth(`http://127.0.0.1:${httpPort}`, { timeoutMs: 2000 });
        assert.equal(health.ok, true);
        assert.equal(seenConnections[0], 'keep-alive', 'probeCloudHealth must send Connection: keep-alive');

        const agent = createPinnedHttpsAgent('127.0.0.1', closerPort, 'aa'.repeat(32), { timeoutMs: 5000 });
        const t0 = Date.now();
        await assert.rejects(
            () => new Promise((resolve, reject) => {
                const req = https.request(
                    { hostname: '127.0.0.1', port: closerPort, path: '/api/health', method: 'GET', agent },
                    (r) => { r.resume(); resolve(); }
                );
                req.on('error', reject);
                req.end();
            }),
            (err) => err?.stage === 'tls-handshake'
        );
        assert.ok(Date.now() - t0 < 2000, 'pre-TLS close must reject promptly rather than waiting for handshake timeout');
    } finally {
        srv.closeAllConnections?.();
        await new Promise((resolve) => srv.close(resolve));
        await new Promise((resolve) => closer.close(resolve));
    }
});
