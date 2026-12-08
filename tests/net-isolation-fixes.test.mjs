import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import tls from 'node:tls';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
    buildSyntheticLocalhostDnsReply,
    detectNetdAvailability,
    dialTargetThroughProxy,
    encodeSocks5Address,
    ensurePrivateDnsIdentity,
    parseDnsQuestionKey,
    startProfileNetworkEngine
} from '../desktop/netd-bridge.mjs';
import {
    classifyPrivateOrLoopbackHost,
    evaluateRelayTargetPolicy,
    startLocalProxyRelay
} from '../desktop/proxy-relay.mjs';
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

test('Carbon BLOCKER 1: proxy-relay blocks loopback, RFC1918, link-local, ULA, and protectedPorts across SOCKS5 CONNECT/UDP and HTTP CONNECT/plain', async (t) => {
    // Unit-level classification matrix
    for (const blockedHost of [
        'localhost',
        'sub.localhost',
        'LOCALHOST.',
        '127.0.0.1',
        '127.255.255.254',
        '0.0.0.0',
        '::1',
        '[::1]',
        '::',
        '::ffff:127.0.0.1',
        '::ffff:192.168.1.5',
        '10.0.0.1',
        '172.16.0.1',
        '172.31.255.254',
        '192.168.1.1',
        '169.254.169.254',
        'fe80::1',
        'fe80::1%en0',
        'fc00::1',
        'fd12:3456:789a::1'
    ]) {
        assert.notEqual(
            classifyPrivateOrLoopbackHost(blockedHost),
            null,
            `expected ${blockedHost} to be classified as private/loopback`
        );
    }
    for (const publicHost of ['1.1.1.1', '8.8.8.8', '172.32.0.1', '2606:4700:4700::1111', 'example.com']) {
        assert.equal(classifyPrivateOrLoopbackHost(publicHost), null, `expected ${publicHost} to be public`);
    }

    // Policy check: allowedLoopbackPorts allows only non-protected loopback ports; protectedPorts ALWAYS wins
    const allowedSet = new Set([3000, 5274]);
    const protectedSet = new Set([5274]);
    assert.equal(
        evaluateRelayTargetPolicy('127.0.0.1', 3000, { protectedPorts: protectedSet, allowedLoopbackPorts: allowedSet }).blocked,
        false,
        'explicitly allowed non-protected loopback port should be permitted'
    );
    assert.equal(
        evaluateRelayTargetPolicy('127.0.0.1', 5274, { protectedPorts: protectedSet, allowedLoopbackPorts: allowedSet }).blocked,
        true,
        'protected loopback port must NEVER be allowed even if listed in allowedLoopbackPorts'
    );
    assert.equal(
        evaluateRelayTargetPolicy('192.168.1.10', 3000, { protectedPorts: protectedSet, allowedLoopbackPorts: allowedSet }).blocked,
        true,
        'RFC1918 targets remain blocked even when allowedLoopbackPorts is set'
    );

    // End-to-end SOCKS5 CONNECT + UDP ASSOCIATE blocking
    const forwardedTargets = [];
    const upstreamUdp = dgram.createSocket('udp4');
    const forwardedUdpPackets = [];
    upstreamUdp.on('message', (msg) => forwardedUdpPackets.push(msg));
    await new Promise((r) => upstreamUdp.bind(0, '127.0.0.1', r));
    const upUdpPort = upstreamUdp.address().port;

    const mockSocks = net.createServer((sock) => {
        let stage = 0;
        let rx = Buffer.alloc(0);
        sock.on('error', () => {});
        sock.on('data', (chunk) => {
            rx = Buffer.concat([rx, chunk]);
            if (stage === 0) {
                if (rx.length < 2 || rx.length < 2 + rx[1]) return;
                rx = rx.subarray(2 + rx[1]);
                stage = 1;
                sock.write(Buffer.from([0x05, 0x00]));
            }
            if (stage === 1) {
                if (rx.length < 4) return;
                const cmd = rx[1];
                const atyp = rx[3];
                let host = '';
                let portOff = 0;
                if (atyp === 1) {
                    if (rx.length < 10) return;
                    host = `${rx[4]}.${rx[5]}.${rx[6]}.${rx[7]}`;
                    portOff = 8;
                } else if (atyp === 3) {
                    if (rx.length < 5) return;
                    const l = rx[4];
                    if (rx.length < 5 + l + 2) return;
                    host = rx.subarray(5, 5 + l).toString('utf8');
                    portOff = 5 + l;
                } else if (atyp === 4) {
                    if (rx.length < 22) return;
                    host = 'ipv6';
                    portOff = 20;
                }
                const port = rx.readUInt16BE(portOff);
                forwardedTargets.push({ cmd, host, port });
                if (cmd === 0x03) {
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, (upUdpPort >> 8) & 0xff, upUdpPort & 0xff]));
                } else {
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    sock.end();
                }
                stage = 2;
            }
        });
    });
    await new Promise((r) => mockSocks.listen(0, '127.0.0.1', r));

    const s5Relay = await startLocalProxyRelay(
        { kind: 'socks5', host: '127.0.0.1', port: mockSocks.address().port },
        { protectedPorts: [5274], allowedLoopbackPorts: [3999] }
    );
    t.after(async () => {
        s5Relay.close();
        upstreamUdp.close();
        await new Promise((r) => mockSocks.close(() => r()));
    });

    const socksConnect = (addrBuf, port) => new Promise((resolve, reject) => {
        const c = net.createConnection({ host: '127.0.0.1', port: s5Relay.port });
        let step = 0;
        c.once('connect', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
        c.on('data', (d) => {
            if (step === 0) {
                step = 1;
                c.write(Buffer.concat([
                    Buffer.from([0x05, 0x01, 0x00]),
                    addrBuf,
                    Buffer.from([(port >> 8) & 0xff, port & 0xff])
                ]));
            } else {
                const rep = d[1];
                c.destroy();
                resolve(rep);
            }
        });
        c.once('error', reject);
    });

    // Blocked targets return SOCKS5 0x02 (connection not allowed by ruleset) and NEVER reach upstream
    assert.equal(await socksConnect(Buffer.from([0x01, 127, 0, 0, 1]), 5274), 0x02);
    assert.equal(await socksConnect(Buffer.from([0x01, 192, 168, 1, 1]), 80), 0x02);
    assert.equal(await socksConnect(Buffer.from([0x01, 10, 0, 0, 1]), 443), 0x02);
    assert.equal(await socksConnect(Buffer.from([0x01, 169, 254, 169, 254]), 80), 0x02);
    assert.equal(await socksConnect(Buffer.concat([Buffer.from([0x03, 9]), Buffer.from('localhost')]), 5274), 0x02);
    assert.equal(await socksConnect(encodeSocks5Address('::1'), 5274), 0x02);
    assert.equal(await socksConnect(encodeSocks5Address('fe80::1'), 80), 0x02);
    assert.equal(await socksConnect(encodeSocks5Address('fd00::1'), 80), 0x02);
    assert.equal(forwardedTargets.filter((x) => x.cmd === 0x01).length, 0, 'blocked SOCKS5 CONNECT targets must not reach upstream');

    // Allowed non-protected loopback port + public target succeed
    assert.equal(await socksConnect(Buffer.from([0x01, 127, 0, 0, 1]), 3999), 0x00);
    assert.equal(await socksConnect(Buffer.from([0x01, 1, 1, 1, 1]), 443), 0x00);
    assert.equal(forwardedTargets.filter((x) => x.cmd === 0x01).length, 2);

    // UDP ASSOCIATE drops datagrams targeting loopback/RFC1918 while forwarding public datagrams
    const ctrl = net.createConnection({ host: '127.0.0.1', port: s5Relay.port });
    const localUdpPort = await new Promise((resolve, reject) => {
        let step = 0;
        ctrl.once('connect', () => ctrl.write(Buffer.from([0x05, 0x01, 0x00])));
        ctrl.on('data', (d) => {
            if (step === 0) {
                step = 1;
                ctrl.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            } else {
                assert.equal(d[1], 0x00);
                resolve(d.readUInt16BE(8));
            }
        });
        ctrl.once('error', reject);
    });
    const clientUdp = dgram.createSocket('udp4');
    await new Promise((r) => clientUdp.bind(0, '127.0.0.1', r));
    t.after(() => {
        ctrl.destroy();
        clientUdp.close();
    });
    const blockedUdpPkt = Buffer.from([0, 0, 0, 0x01, 127, 0, 0, 1, 0x14, 0x9a, 0x42, 0x41, 0x44]);
    const privateUdpPkt = Buffer.from([0, 0, 0, 0x01, 192, 168, 1, 1, 0x00, 0x35, 0x42, 0x41, 0x44]);
    const publicUdpPkt = Buffer.from([0, 0, 0, 0x01, 1, 1, 1, 1, 0x00, 0x35, 0x4f, 0x4b]);
    clientUdp.send(blockedUdpPkt, localUdpPort, '127.0.0.1');
    clientUdp.send(privateUdpPkt, localUdpPort, '127.0.0.1');
    clientUdp.send(publicUdpPkt, localUdpPort, '127.0.0.1');
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(forwardedUdpPackets.length, 1, 'only public UDP datagram should be forwarded');
    assert.deepEqual(forwardedUdpPackets[0], publicUdpPkt);

    // End-to-end HTTP CONNECT + plain HTTP blocking
    const httpForwarded = [];
    const mockHttp = net.createServer((sock) => {
        sock.once('data', (chunk) => {
            httpForwarded.push(chunk.toString('latin1').split('\r\n')[0]);
            sock.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK');
        });
    });
    await new Promise((r) => mockHttp.listen(0, '127.0.0.1', r));
    const httpRelay = await startLocalProxyRelay(
        { kind: 'http', host: '127.0.0.1', port: mockHttp.address().port },
        { protectedPorts: [5274] }
    );
    t.after(async () => {
        httpRelay.close();
        await new Promise((r) => mockHttp.close(() => r()));
    });

    const sendHttp = (rawReq) => new Promise((resolve, reject) => {
        const c = net.createConnection({ host: '127.0.0.1', port: httpRelay.port });
        let out = '';
        c.once('connect', () => c.write(rawReq));
        c.on('data', (d) => { out += d.toString('latin1'); });
        c.once('close', () => resolve(out.split('\r\n')[0]));
        c.once('error', reject);
    });

    assert.match(await sendHttp('CONNECT 127.0.0.1:5274 HTTP/1.1\r\nHost: 127.0.0.1:5274\r\n\r\n'), /^HTTP\/1\.1 403/);
    assert.match(await sendHttp('CONNECT [::1]:5274 HTTP/1.1\r\nHost: [::1]:5274\r\n\r\n'), /^HTTP\/1\.1 403/);
    assert.match(await sendHttp('GET http://localhost:5274/api/health HTTP/1.1\r\nHost: localhost:5274\r\n\r\n'), /^HTTP\/1\.1 403/);
    assert.match(await sendHttp('GET http://192.168.0.1/admin HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n'), /^HTTP\/1\.1 403/);
    assert.match(await sendHttp('GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n'), /^HTTP\/1\.1 403/);
    assert.equal(httpForwarded.length, 0, 'blocked HTTP requests must not reach upstream proxy');

    assert.match(await sendHttp('GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n'), /^HTTP\/1\.1 200/);
    assert.equal(httpForwarded.length, 1);
});

test('Carbon BLOCKER 1 (netd path) & MAJOR 3: netd routes through innerRelay firewall to block loopback/RFC1918 and exposes dynamic getProtectedPorts()', async (t) => {
    const netdAvail = detectNetdAvailability();
    if (!netdAvail.available) return;

    let localSecretHit = false;
    const localSecret = net.createServer((s) => {
        localSecretHit = true;
        s.end('SECRET');
    });
    await new Promise((r) => localSecret.listen(0, '127.0.0.1', r));
    const secretPort = localSecret.address().port;

    const upstreamTargets = [];
    const mockUpstream = net.createServer((sock) => {
        let stage = 0;
        let rx = Buffer.alloc(0);
        sock.on('error', () => {});
        sock.on('data', (chunk) => {
            rx = Buffer.concat([rx, chunk]);
            if (stage === 0) {
                if (rx.length < 2 || rx.length < 2 + rx[1]) return;
                rx = rx.subarray(2 + rx[1]);
                stage = 1;
                sock.write(Buffer.from([0x05, 0x00]));
            }
            if (stage === 1) {
                if (rx.length < 10) return;
                upstreamTargets.push(Buffer.from(rx));
                sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                sock.end();
                stage = 2;
            }
        });
    });
    await new Promise((r) => mockUpstream.listen(0, '127.0.0.1', r));

    // Unauthenticated upstream SOCKS5 proxy: must STILL chain through innerRelay so loopback/RFC1918 is blocked!
    const eng = await startProfileNetworkEngine(
        'test-carbon-netd-fw',
        { kind: 'socks5', host: '127.0.0.1', port: mockUpstream.address().port },
        { engine: 'xfrpc-netd', dns_disguise: 'remote-proxy' }
    );
    t.after(async () => {
        await eng?.close?.();
        await new Promise((r) => mockUpstream.close(() => r()));
        await new Promise((r) => localSecret.close(() => r()));
    });

    assert.equal(eng.engine, 'xfrpc-netd');
    assert.ok(Number.isInteger(eng.innerRelayPort) && eng.innerRelayPort > 0, 'netd must chain through innerRelay firewall');
    assert.equal(typeof eng.getProtectedPorts, 'function', 'engine must expose dynamic getProtectedPorts()');
    const dynamicPorts = eng.getProtectedPorts();
    assert.ok(dynamicPorts.includes(eng.port));
    assert.ok(dynamicPorts.includes(eng.innerRelayPort));
    assert.deepEqual(dynamicPorts, eng.protectedPorts);

    // Send SOCKS5 CONNECT 127.0.0.1:secretPort into netd -> must be blocked before reaching mockUpstream or localSecret
    const rep = await new Promise((resolve, reject) => {
        const c = net.createConnection({ host: '127.0.0.1', port: eng.port });
        let step = 0;
        c.once('connect', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
        c.on('data', (d) => {
            if (step === 0) {
                step = 1;
                c.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, (secretPort >> 8) & 0xff, secretPort & 0xff]));
            } else {
                const code = d[1];
                c.destroy();
                resolve(code);
            }
        });
        c.once('error', reject);
    });

    assert.notEqual(rep, 0x00, 'netd must reject SOCKS5 CONNECT to 127.0.0.1');
    assert.equal(localSecretHit, false, 'local secret service must never be reached');
    assert.equal(upstreamTargets.length, 0, 'blocked loopback target must be stopped at innerRelay before upstream proxy');
});

test('Carbon MINOR 2: encodeSocks5Address strips IPv6 %zone before net.isIP() and encodes as ATYP=0x04', () => {
    const scoped = encodeSocks5Address('fe80::1%en0');
    assert.equal(scoped[0], 0x04, 'scoped IPv6 must encode as ATYP=0x04, not ATYP=0x03 domain');
    assert.equal(scoped.length, 17);
    assert.deepEqual(scoped.subarray(1), Buffer.from('fe800000000000000000000000000001', 'hex'));

    const bracketedScoped = encodeSocks5Address('[fe80::1%en0]');
    assert.deepEqual(bracketedScoped, scoped);

    const loopback = encodeSocks5Address('::1');
    assert.equal(loopback[0], 0x04);
    assert.deepEqual(loopback.subarray(1), Buffer.from('00000000000000000000000000000001', 'hex'));

    const v4Mapped = encodeSocks5Address('::ffff:1.1.1.1');
    assert.equal(v4Mapped[0], 0x04);
    assert.deepEqual(v4Mapped.subarray(1), Buffer.from('00000000000000000000ffff01010101', 'hex'));
});

test('Local OAuth/app loopback callbacks: synthetic localhost DNS + direct loopback routing while keeping protected/admin/RFC1918 ports blocked', async (t) => {
    // 1. Synthetic DNS for localhost / sub.localhost resolves locally to 127.0.0.1 / ::1
    const buildQuery = (name, qtype) => {
        const labels = name.split('.').map((part) => Buffer.concat([Buffer.from([part.length]), Buffer.from(part, 'ascii')]));
        const hdr = Buffer.alloc(12);
        hdr.writeUInt16BE(0x1234, 0);
        hdr.writeUInt16BE(0x0100, 2);
        hdr.writeUInt16BE(1, 4);
        const tail = Buffer.alloc(4);
        tail.writeUInt16BE(qtype, 0);
        tail.writeUInt16BE(1, 2);
        return Buffer.concat([hdr, ...labels, Buffer.from([0]), tail]);
    };
    const qA = buildQuery('localhost', 1);
    const parsedA = parseDnsQuestionKey(qA);
    const replyA = buildSyntheticLocalhostDnsReply(qA, parsedA);
    assert.ok(replyA, 'localhost A query should produce synthetic reply');
    assert.equal(replyA.readUInt16BE(6), 1, 'ANCOUNT=1');
    assert.deepEqual(replyA.subarray(replyA.length - 4), Buffer.from([127, 0, 0, 1]));

    const qAAAA = buildQuery('app.localhost', 28);
    const replyAAAA = buildSyntheticLocalhostDnsReply(qAAAA, parseDnsQuestionKey(qAAAA));
    assert.ok(replyAAAA, 'sub.localhost AAAA query should produce synthetic reply');
    assert.equal(replyAAAA.readUInt16BE(6), 1);
    assert.equal(replyAAAA[replyAAAA.length - 1], 1);

    const qPublic = buildQuery('example.com', 1);
    assert.equal(buildSyntheticLocalhostDnsReply(qPublic, parseDnsQuestionKey(qPublic)), null);

    // 2. Policy check for allowLoopbackCallbacks
    const protectedSet = new Set([17420, 5274]);
    assert.deepEqual(
        evaluateRelayTargetPolicy('localhost', 54265, { protectedPorts: protectedSet, allowLoopbackCallbacks: true }),
        { blocked: false, reason: null, directLocalLoopback: true }
    );
    assert.equal(
        evaluateRelayTargetPolicy('localhost', 17420, { protectedPorts: protectedSet, allowLoopbackCallbacks: true }).blocked,
        true,
        'protected Studio port must remain blocked'
    );
    assert.equal(
        evaluateRelayTargetPolicy('127.0.0.1', 9222, { protectedPorts: protectedSet, allowLoopbackCallbacks: true }).blocked,
        true,
        'critical admin/debugger port must remain blocked'
    );
    assert.equal(
        evaluateRelayTargetPolicy('192.168.1.1', 54265, { protectedPorts: protectedSet, allowLoopbackCallbacks: true }).blocked,
        true,
        'RFC1918 LAN target must remain blocked'
    );

    // 3. End-to-end local OAuth callback HTTP server reached directly through SOCKS5 relay (bypassing remote upstream!)
    let callbackPath = null;
    const localOAuthServer = http.createServer((req, res) => {
        callbackPath = req.url;
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('OAUTH_OK');
    });
    await new Promise((r) => localOAuthServer.listen(0, '127.0.0.1', r));
    const cbPort = localOAuthServer.address().port;

    let upstreamHits = 0;
    const mockUpstream = net.createServer((sock) => {
        upstreamHits += 1;
        sock.destroy();
    });
    await new Promise((r) => mockUpstream.listen(0, '127.0.0.1', r));

    const relay = await startLocalProxyRelay(
        { kind: 'socks5', host: '127.0.0.1', port: mockUpstream.address().port },
        { protectedPorts: [17420], allowLoopbackCallbacks: true }
    );
    t.after(async () => {
        relay.close();
        await new Promise((r) => localOAuthServer.close(() => r()));
        await new Promise((r) => mockUpstream.close(() => r()));
    });

    const body = await new Promise((resolve, reject) => {
        const c = net.createConnection({ host: '127.0.0.1', port: relay.port });
        let step = 0;
        let rx = '';
        c.once('connect', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
        c.on('data', (d) => {
            if (step === 0) {
                step = 1;
                const hostBuf = Buffer.from('localhost', 'utf8');
                c.write(Buffer.concat([
                    Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
                    hostBuf,
                    Buffer.from([(cbPort >> 8) & 0xff, cbPort & 0xff])
                ]));
            } else if (step === 1) {
                assert.equal(d[1], 0x00, 'SOCKS5 CONNECT to local OAuth callback port must succeed');
                step = 2;
                c.write(`GET /oauth-callback?state=test&code=123 HTTP/1.1\r\nHost: localhost:${cbPort}\r\nConnection: close\r\n\r\n`);
            } else {
                rx += d.toString('utf8');
            }
        });
        c.once('end', () => resolve(rx));
        c.once('error', reject);
    });

    assert.match(body, /OAUTH_OK/);
    assert.equal(callbackPath, '/oauth-callback?state=test&code=123');

    // 4. End-to-end through native netd (with libnetd_dot + socks5_local_dns=1 + innerRelay)
    const netdAvail = detectNetdAvailability();
    if (netdAvail.available) {
        const netdEng = await startProfileNetworkEngine(
            'test-local-oauth-netd',
            { kind: 'socks5', host: '127.0.0.1', port: mockUpstream.address().port },
            { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns' },
            { extraProtectedPorts: [17420], allowLoopbackCallbacks: true }
        );
        t.after(async () => {
            await netdEng?.close?.();
        });
        assert.equal(netdEng.engine, 'xfrpc-netd');

        callbackPath = null;
        const netdBody = await new Promise((resolve, reject) => {
            const c = net.createConnection({ host: '127.0.0.1', port: netdEng.port });
            let step = 0;
            let rx = '';
            c.once('connect', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
            c.on('data', (d) => {
                if (step === 0) {
                    step = 1;
                    const hostBuf = Buffer.from('localhost', 'utf8');
                    c.write(Buffer.concat([
                        Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
                        hostBuf,
                        Buffer.from([(cbPort >> 8) & 0xff, cbPort & 0xff])
                    ]));
                } else if (step === 1) {
                    assert.equal(d[1], 0x00, `netd SOCKS5 CONNECT to localhost:${cbPort} must succeed, got rep=${d[1]}`);
                    step = 2;
                    c.write(`GET /oauth-callback?state=netd&code=456 HTTP/1.1\r\nHost: localhost:${cbPort}\r\nConnection: close\r\n\r\n`);
                } else {
                    rx += d.toString('utf8');
                }
            });
            c.once('end', () => resolve(rx));
            c.once('error', reject);
        });
        assert.match(netdBody, /OAUTH_OK/);
        assert.equal(callbackPath, '/oauth-callback?state=netd&code=456');
    }
});
