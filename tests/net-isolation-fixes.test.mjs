import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import tls from 'node:tls';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
    detectNetdAvailability,
    dialTargetThroughProxy,
    ensurePrivateDnsIdentity,
    startProfileNetworkEngine
} from '../desktop/netd-bridge.mjs';
import { startLocalProxyRelay } from '../desktop/proxy-relay.mjs';
import { bindManagedProxy } from '../src/camoufox/network-policy.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function isPidAlive(pid) {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try {
        process.kill(pid, 0);
        return true;
    } catch {
        return false;
    }
}

async function startDummyTcpListener() {
    const server = net.createServer((sock) => sock.destroy());
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
        port: server.address().port,
        close: () => new Promise((resolve) => server.close(() => resolve()))
    };
}

test('P0 #10: startProfileNetworkEngine returns deduplicated protectedPorts including auxiliary loopback ports', async (t) => {
    const dummy = await startDummyTcpListener();
    t.after(async () => {
        await dummy.close();
    });

    // 1. node-relay path
    const nodeEng = await startProfileNetworkEngine(
        'test-p0-10-node',
        { kind: 'socks5', host: '127.0.0.1', port: dummy.port },
        { engine: 'node-relay', dns_disguise: 'remote-proxy', udp_mode: 'socks5-udp' }
    );
    t.after(async () => {
        await nodeEng?.close?.();
    });
    assert.equal(nodeEng.engine, 'node-relay');
    assert.ok(Array.isArray(nodeEng.protectedPorts), 'node-relay must expose protectedPorts array');
    assert.ok(nodeEng.protectedPorts.includes(nodeEng.port), 'protectedPorts must include relay port');
    if (nodeEng.tcp2udpPort) {
        assert.ok(nodeEng.protectedPorts.includes(nodeEng.tcp2udpPort), 'protectedPorts must include tcp2udpPort');
    }
    assert.equal(
        new Set(nodeEng.protectedPorts).size,
        nodeEng.protectedPorts.length,
        'protectedPorts must be deduplicated'
    );
    assert.ok(
        nodeEng.protectedPorts.every((p) => Number.isInteger(p) && p > 0 && p <= 65535),
        'protectedPorts must contain only valid positive integer ports'
    );

    // 2. xfrpc-netd path (authenticated SOCKS5 forces innerRelay + privateDns dotBridgePort/dohPort + dnsStubPort + tcp2udpPort)
    const netdAvail = detectNetdAvailability();
    if (netdAvail.available) {
        const netdEng = await startProfileNetworkEngine(
            'test-p0-10-netd',
            { kind: 'socks5', host: '127.0.0.1', port: dummy.port, username: 'u', password: 'p' },
            { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns' }
        );
        t.after(async () => {
            await netdEng?.close?.();
        });
        assert.equal(netdEng.engine, 'xfrpc-netd');
        assert.ok(Array.isArray(netdEng.protectedPorts));
        assert.ok(Number.isInteger(netdEng.dotBridgePort) && netdEng.dotBridgePort > 0);
        assert.ok(Number.isInteger(netdEng.innerRelayPort) && netdEng.innerRelayPort > 0);
        for (const expectedPort of [
            netdEng.port,
            netdEng.dnsStubPort,
            netdEng.dohPort,
            netdEng.dotBridgePort,
            netdEng.innerRelayPort,
            netdEng.tcp2udpPort
        ].filter(Boolean)) {
            assert.ok(
                netdEng.protectedPorts.includes(expectedPort),
                `protectedPorts must include auxiliary loopback port ${expectedPort}`
            );
        }
        assert.equal(new Set(netdEng.protectedPorts).size, netdEng.protectedPorts.length);

        // Also verify nexus-doh mode exposes uplink tunnel ports in protectedPorts
        if (netdAvail.dohAvailable) {
            const dohEng = await startProfileNetworkEngine(
                'test-p0-10-nexus-doh',
                { kind: 'socks5', host: '127.0.0.1', port: dummy.port, username: 'u', password: 'p' },
                { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns' },
                { useNexusDoh: true }
            );
            t.after(async () => {
                await dohEng?.close?.();
            });
            assert.ok(dohEng.dohPid > 0, 'nexus-doh mode should spawn nexus-doh');
            assert.ok(dohEng.protectedPorts.includes(dohEng.dohPort));
            assert.ok(dohEng.protectedPorts.includes(dohEng.dotBridgePort));
            assert.ok(dohEng.protectedPorts.includes(dohEng.innerRelayPort));
            // Primary + backup DoH endpoints create 2 proxy uplink tunnels
            assert.ok(
                dohEng.protectedPorts.length >= 6,
                `expected uplink tunnel ports to be included in protectedPorts, got ${JSON.stringify(dohEng.protectedPorts)}`
            );
        }
    }
});

test('P1 #12: proxy-relay setUpstream() clears cached TLS session ticket when switching HTTPS upstreams', async (t) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-tls-session-'));
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

    const keyPath = path.join(tmp, 'key.pem');
    const certPath = path.join(tmp, 'cert.pem');
    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath, '-out', certPath,
        '-days', '1', '-subj', '/CN=127.0.0.1',
        '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'
    ], { stdio: 'ignore' });
    const key = fs.readFileSync(keyPath);
    const cert = fs.readFileSync(certPath);

    // Trust self-signed test cert for this child probe via tls.connect? Instead test via child process
    // with NODE_EXTRA_CA_CERTS so tls.connect validates the cert without weakening verification.
    const probeScript = `
        import net from 'node:net';
        import tls from 'node:tls';
        import fs from 'node:fs';
        import { startLocalProxyRelay } from ${JSON.stringify(path.join(REPO_ROOT, 'desktop', 'proxy-relay.mjs'))};

        const key = fs.readFileSync(${JSON.stringify(keyPath)});
        const cert = fs.readFileSync(${JSON.stringify(certPath)});
        const ticketKeys = Buffer.alloc(48, 0x42);

        const makeHttpsProxy = (label) => {
            const events = { resumed: 0, requests: 0 };
            const srv = tls.createServer({ key, cert, ticketKeys, maxVersion: 'TLSv1.2' }, (sock) => {
                if (sock.isSessionReused()) events.resumed += 1;
                sock.once('data', () => {
                    events.requests += 1;
                    sock.end('HTTP/1.1 200 OK\\r\\nContent-Length: ' + label.length + '\\r\\n\\r\\n' + label);
                });
            });
            return { srv, events };
        };

        const u1 = makeHttpsProxy('UP1');
        const u2 = makeHttpsProxy('UP2');
        await new Promise((r) => u1.srv.listen(0, '127.0.0.1', r));
        await new Promise((r) => u2.srv.listen(0, '127.0.0.1', r));

        const relay = await startLocalProxyRelay({
            kind: 'https',
            host: '127.0.0.1',
            port: u1.srv.address().port
        });

        const sendReq = () => new Promise((resolve, reject) => {
            const c = net.createConnection({ host: '127.0.0.1', port: relay.port });
            let out = '';
            c.once('connect', () => c.write('GET http://example.invalid/ HTTP/1.1\\r\\nHost: example.invalid\\r\\n\\r\\n'));
            c.on('data', (d) => { out += d.toString('utf8'); });
            c.once('end', () => resolve(out));
            c.once('error', reject);
        });

        const r1 = await sendReq();
        const r2 = await sendReq(); // should reuse session on u1
        const switched = relay.setUpstream({ kind: 'https', host: '127.0.0.1', port: u2.srv.address().port });
        const r3 = await sendReq(); // must NOT reuse u1's session on u2 even though ticketKeys match!
        const r4 = await sendReq(); // may reuse u2's own session

        relay.close();
        u1.srv.close();
        u2.srv.close();
        console.log(JSON.stringify({
            switched,
            u1Resumed: u1.events.resumed,
            u2ResumedAfterFirst: u2.events.resumed,
            r1HasUp1: r1.endsWith('UP1'),
            r2HasUp1: r2.endsWith('UP1'),
            r3HasUp2: r3.endsWith('UP2'),
            r4HasUp2: r4.endsWith('UP2')
        }));
    `;

    const stdout = execFileSync(process.execPath, ['--input-type=module', '-e', probeScript], {
        env: { ...process.env, NODE_EXTRA_CA_CERTS: certPath },
        encoding: 'utf8',
        timeout: 15000
    }).trim();
    const res = JSON.parse(stdout.split('\n').pop());
    assert.equal(res.switched, true);
    assert.equal(res.r1HasUp1, true);
    assert.equal(res.r2HasUp1, true);
    assert.equal(res.r3HasUp2, true);
    assert.equal(res.r4HasUp2, true);
    assert.equal(res.u1Resumed, 1, 'second request to u1 should reuse u1 TLS session');
    // If stale u1 session were sent to u2 (which shares ticketKeys to detect ticket presentation), u2Resumed would be 2 (both r3 and r4).
    // With tlsSessionBox.session reset on setUpstream, r3 starts fresh (not resumed) and only r4 resumes u2's own ticket -> 1.
    assert.equal(
        res.u2ResumedAfterFirst,
        1,
        'first request after setUpstream() must not present stale TLS session ticket from previous upstream'
    );
});

test('P1 #13: ensurePrivateDnsIdentity is race-free under concurrent multi-process launch_many', async (t) => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'netd-dns-id-race-'));
    t.after(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));

    const workerCode = `
        import fs from 'node:fs';
        import crypto from 'node:crypto';
        import { ensurePrivateDnsIdentity } from ${JSON.stringify(path.join(REPO_ROOT, 'desktop', 'netd-bridge.mjs'))};
        const { identityPath, caPath } = ensurePrivateDnsIdentity(${JSON.stringify(tmpRoot)});
        const idPem = fs.readFileSync(identityPath, 'utf8');
        const caPem = fs.readFileSync(caPath, 'utf8');
        const x509 = new crypto.X509Certificate(caPem);
        const keyDer = crypto.createPrivateKey(idPem).export({ type: 'pkcs8', format: 'der' });
        if (!idPem.includes(caPem.trim())) throw new Error('CA/identity mismatch');
        console.log(JSON.stringify({ fingerprint256: x509.fingerprint256, keyLen: keyDer.length }));
    `;

    const workers = Array.from({ length: 8 }, () => new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ['--input-type=module', '-e', workerCode], {
            stdio: ['ignore', 'pipe', 'pipe']
        });
        let out = '';
        let err = '';
        child.stdout.on('data', (d) => { out += d.toString('utf8'); });
        child.stderr.on('data', (d) => { err += d.toString('utf8'); });
        child.once('exit', (code) => {
            if (code !== 0) reject(new Error(`worker exit ${code}: ${err}`));
            else resolve(JSON.parse(out.trim().split('\n').pop()));
        });
    }));

    const results = await Promise.all(workers);
    assert.equal(results.length, 8);
    const fingerprints = new Set(results.map((r) => r.fingerprint256));
    assert.equal(
        fingerprints.size,
        1,
        `all 8 concurrent processes must converge on the exact same certificate, got ${fingerprints.size}`
    );
    for (const r of results) {
        assert.ok(r.keyLen > 0 && r.keyLen <= 180, `unexpected EC PKCS#8 DER length ${r.keyLen}`);
    }
    const lockPath = path.join(tmpRoot, 'private-dns', '.dns-identity.lock');
    assert.equal(fs.existsSync(lockPath), false, 'lock directory must be cleaned up after completion');
});

test('P1 #14: netd/nexus-doh close() awaits child exit and escalates SIGKILL on SIGTERM-ignoring children', async (t) => {
    const netdAvail = detectNetdAvailability();
    const dummy = await startDummyTcpListener();
    t.after(async () => {
        await dummy.close();
    });

    if (netdAvail.available) {
        const eng = await startProfileNetworkEngine(
            'test-p1-14-real-netd',
            { kind: 'socks5', host: '127.0.0.1', port: dummy.port, username: 'u', password: 'p' },
            { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns' },
            netdAvail.dohAvailable ? { useNexusDoh: true } : {}
        );
        const netdPid = eng.pid;
        const dohPid = eng.dohPid;
        assert.ok(isPidAlive(netdPid), 'netd should be alive before close()');
        if (dohPid) assert.ok(isPidAlive(dohPid), 'nexus-doh should be alive before close()');

        const closeRet = eng.close();
        assert.ok(closeRet && typeof closeRet.then === 'function', 'close() must return a Promise');
        await closeRet;

        assert.equal(isPidAlive(netdPid), false, 'netd child must already have exited when close() resolves');
        if (dohPid) {
            assert.equal(isPidAlive(dohPid), false, 'nexus-doh child must already have exited when close() resolves');
        }

        // Also test a child that ignores SIGTERM to prove bounded SIGKILL escalation before close() resolves
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'netd-sigterm-stub-'));
        t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
        const stubBin = path.join(tmp, 'stub-netd.mjs');
        fs.writeFileSync(
            stubBin,
            `#!${process.execPath}
import fs from 'node:fs';
import net from 'node:net';
process.on('SIGTERM', () => { /* intentionally ignore SIGTERM to test SIGKILL escalation */ });
const iniIdx = process.argv.indexOf('-c');
const ini = fs.readFileSync(process.argv[iniIdx + 1], 'utf8');
const m = /listen=127\\.0\\.0\\.1:(\\d+);mode=mixed/.exec(ini);
const port = Number(m[1]);
const s = net.createServer((sock) => sock.destroy());
s.listen(port, '127.0.0.1');
`,
            { mode: 0o755 }
        );

        const stubEng = await startProfileNetworkEngine(
            'test-p1-14-stub-sigkill',
            { kind: 'socks5', host: '127.0.0.1', port: dummy.port },
            { engine: 'xfrpc-netd', dns_disguise: 'remote-proxy' },
            { netdBin: stubBin }
        );
        const stubPid = stubEng.pid;
        assert.ok(isPidAlive(stubPid), 'stub child should be alive before close()');

        const t0 = Date.now();
        await stubEng.close();
        const elapsedMs = Date.now() - t0;

        assert.equal(isPidAlive(stubPid), false, 'SIGTERM-ignoring child must be SIGKILLed before close() resolves');
        assert.ok(elapsedMs >= 500 && elapsedMs < 2500, `expected bounded SIGKILL escalation (~650ms), took ${elapsedMs}ms`);
    }
});

test('P1 #22a: netd boot failure enforces fail-closed for explicit dot-private / xfrpc-private-dns disguise', async (t) => {
    const netdAvail = detectNetdAvailability();
    if (!netdAvail.available) return;

    const dummy = await startDummyTcpListener();
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'netd-fail-closed-'));
    t.after(async () => {
        await dummy.close();
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const crashingNetd = path.join(tmp, 'crash-netd.sh');
    fs.writeFileSync(crashingNetd, '#!/bin/sh\necho "simulated netd crash" >&2\nexit 2\n', { mode: 0o755 });

    await assert.rejects(
        startProfileNetworkEngine(
            'test-p1-22-xfrpc-private',
            { kind: 'socks5', host: '127.0.0.1', port: dummy.port },
            { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns' },
            { netdBin: crashingNetd }
        ),
        /Fail-closed:.*xfrpc-private-dns/
    );

    await assert.rejects(
        startProfileNetworkEngine(
            'test-p1-22-dot-private',
            { kind: 'socks5', host: '127.0.0.1', port: dummy.port },
            {
                engine: 'xfrpc-netd',
                dns_disguise: 'dot-private',
                dns_custom_servers: '1.1.1.1:853#cloudflare-dns.com'
            },
            { netdBin: crashingNetd }
        ),
        /Fail-closed:.*dot-private/
    );

    // Non-explicit / remote-proxy mode still falls back to node-relay when netd fails
    const fallbackEng = await startProfileNetworkEngine(
        'test-p1-22-remote-proxy-fallback',
        { kind: 'socks5', host: '127.0.0.1', port: dummy.port },
        { engine: 'xfrpc-netd', dns_disguise: 'remote-proxy' },
        { netdBin: crashingNetd }
    );
    t.after(async () => {
        await fallbackEng?.close?.();
    });
    assert.equal(fallbackEng.engine, 'node-relay', 'remote-proxy mode should still fall back to node-relay');
});

test('P1 #22b: dialTargetThroughProxy encodes IPv6 literal targets as RFC 1928 ATYP=0x04 (16-byte IPv6)', async (t) => {
    let observedAtyp = null;
    let observedAddrBytes = null;
    let observedPort = null;

    const mockSocks = net.createServer((sock) => {
        let stage = 0;
        let rx = Buffer.alloc(0);
        sock.on('data', (chunk) => {
            rx = Buffer.concat([rx, chunk]);
            if (stage === 0) {
                if (rx.length < 3) return;
                rx = rx.subarray(2 + rx[1]);
                stage = 1;
                sock.write(Buffer.from([0x05, 0x00]));
            }
            if (stage === 1) {
                if (rx.length < 4) return;
                observedAtyp = rx[3];
                if (observedAtyp === 0x04) {
                    if (rx.length < 22) return;
                    observedAddrBytes = Buffer.from(rx.subarray(4, 20));
                    observedPort = rx.readUInt16BE(20);
                } else if (observedAtyp === 0x03) {
                    const len = rx[4];
                    if (rx.length < 5 + len + 2) return;
                    observedAddrBytes = Buffer.from(rx.subarray(5, 5 + len));
                    observedPort = rx.readUInt16BE(5 + len);
                }
                sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                stage = 2;
            }
        });
    });

    await new Promise((r) => mockSocks.listen(0, '127.0.0.1', r));
    t.after(() => new Promise((r) => mockSocks.close(() => r())));

    const sock = await dialTargetThroughProxy(
        { kind: 'socks5', host: '127.0.0.1', port: mockSocks.address().port },
        '127.0.0.1',
        '2606:4700:4700::1111',
        853
    );
    sock.destroy();

    assert.equal(observedAtyp, 0x04, 'IPv6 target must use RFC 1928 ATYP=0x04, not ATYP=0x03');
    assert.deepEqual(
        observedAddrBytes,
        Buffer.from('26064700470000000000000000001111', 'hex'),
        'ATYP=0x04 payload must be the 16-byte big-endian IPv6 address'
    );
    assert.equal(observedPort, 853);
});

test('P1 #22c: proxy-relay rejects SOCKS5 UDP ASSOCIATE domain BND.ADDR to prevent host OS DNS leaks', async (t) => {
    const mockSocks = net.createServer((sock) => {
        sock.once('data', () => {
            sock.write(Buffer.from([0x05, 0x00]));
            sock.once('data', () => {
                // Return ATYP=0x03 domain 'localhost' (which OS DNS would otherwise resolve)
                const hostBuf = Buffer.from('localhost', 'utf8');
                sock.write(Buffer.concat([
                    Buffer.from([0x05, 0x00, 0x00, 0x03, hostBuf.length]),
                    hostBuf,
                    Buffer.from([0x14, 0xe9])
                ]));
            });
        });
    });

    await new Promise((r) => mockSocks.listen(0, '127.0.0.1', r));
    const relay = await startLocalProxyRelay({
        kind: 'socks5',
        host: '127.0.0.1',
        port: mockSocks.address().port
    });
    t.after(async () => {
        relay.close();
        await new Promise((r) => mockSocks.close(() => r()));
    });

    const replyCode = await new Promise((resolve, reject) => {
        const c = net.createConnection({ host: '127.0.0.1', port: relay.port });
        let step = 0;
        c.once('connect', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
        c.on('data', (d) => {
            if (step === 0) {
                step = 1;
                c.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            } else {
                const rep = d[1];
                c.destroy();
                resolve(rep);
            }
        });
        c.once('error', reject);
    });

    assert.notEqual(replyCode, 0x00, 'UDP ASSOCIATE with domain BND.ADDR must be rejected instead of resolved via host OS DNS');
    assert.equal(replyCode, 0x01);
});

test('P2 #28: network-policy accepts socks5h:// and blocks network.trr.*, network.dns.*, and media.peerconnection.ice.* overrides', (t) => {
    const prevOrigin = process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN;
    t.after(() => {
        if (prevOrigin === undefined) delete process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN;
        else process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN = prevOrigin;
    });

    // 1. socks5h:// accepted
    const socks5hOrigin = 'socks5h://egress.example.invalid:1080';
    process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN = socks5hOrigin;
    const binding = bindManagedProxy({ server: socks5hOrigin }, {});
    assert.equal(binding.origin, socks5hOrigin);

    // 2. DNS/TRR/WebRTC ICE preference overrides rejected in all pref containers
    const forbiddenPrefs = [
        { 'network.trr.mode': 3 },
        { 'network.trr.uri': 'https://attacker.example/dns-query' },
        { 'network.dns.disableIPv6': false },
        { 'network.dns.disablePrefetch': false },
        { 'media.peerconnection.ice.proxy_only': false },
        { 'media.peerconnection.ice.default_address_only': false }
    ];

    for (const prefs of forbiddenPrefs) {
        assert.throws(
            () => bindManagedProxy({ server: socks5hOrigin }, { firefox_user_prefs: prefs }),
            { code: 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING' },
            `firefox_user_prefs ${JSON.stringify(prefs)} must be rejected in managed-proxy mode`
        );
        assert.throws(
            () => bindManagedProxy({ server: socks5hOrigin }, { launchOptions: { firefox_user_prefs: prefs } }),
            { code: 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING' },
            `launchOptions.firefox_user_prefs ${JSON.stringify(prefs)} must be rejected`
        );
        assert.throws(
            () => bindManagedProxy({ server: socks5hOrigin }, { launchOptions: { firefoxUserPrefs: prefs } }),
            { code: 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING' },
            `launchOptions.firefoxUserPrefs ${JSON.stringify(prefs)} must be rejected`
        );
    }

    // 3. Unrelated safe prefs remain permitted
    const okBinding = bindManagedProxy(
        { server: socks5hOrigin },
        { firefox_user_prefs: { 'browser.tabs.warnOnClose': false } }
    );
    assert.equal(okBinding.origin, socks5hOrigin);
});
