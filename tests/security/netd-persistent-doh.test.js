import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

import {
    DEFAULT_NETWORK_CONFIG,
    parseDnsQuestionKey,
    parseDnsReplyMeta,
    startPersistentProxyEncryptedDnsStack,
    startProfileNetworkEngine
} from '../../desktop/netd-bridge.mjs';
import {
    CamoufoxTrafficRecorder,
    normalizePersistedTrafficAnomaly
} from '../../src/camoufox/traffic-recorder.js';

function buildDnsQuery(name, qtype = 1, txid = 0x1234) {
    const labels = name.split('.').filter(Boolean);
    const qParts = [];
    for (const label of labels) {
        const b = Buffer.from(label, 'ascii');
        qParts.push(Buffer.from([b.length]), b);
    }
    qParts.push(Buffer.from([0x00]));
    const qname = Buffer.concat(qParts);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(txid, 0);
    header.writeUInt16BE(0x0100, 2); // RD=1
    header.writeUInt16BE(1, 4);      // QDCOUNT=1
    const tail = Buffer.alloc(4);
    tail.writeUInt16BE(qtype, 0);
    tail.writeUInt16BE(1, 2);        // IN
    return Buffer.concat([header, qname, tail]);
}

function buildDnsAnswer(queryWire, ipv4 = '203.0.113.42', ttl = 120, rcode = 0) {
    const txid = queryWire.readUInt16BE(0);
    const question = queryWire.subarray(12);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(txid, 0);
    header.writeUInt16BE(0x8180 | (rcode & 0x0f), 2); // QR=1, RD=1, RA=1
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(rcode === 0 && ipv4 ? 1 : 0, 6);
    if (rcode !== 0 || !ipv4) {
        return Buffer.concat([header, question]);
    }
    const answer = Buffer.alloc(16);
    answer.writeUInt16BE(0xc00c, 0); // pointer to question name
    answer.writeUInt16BE(1, 2);      // A
    answer.writeUInt16BE(1, 4);      // IN
    answer.writeUInt32BE(ttl, 6);
    answer.writeUInt16BE(4, 10);
    const octets = ipv4.split('.').map(Number);
    for (let i = 0; i < 4; i += 1) answer[12 + i] = octets[i];
    return Buffer.concat([header, question, answer]);
}

function makeSelfSignedIdentity(dir, name = 'localhost') {
    const keyPath = path.join(dir, `${name}.key.pem`);
    const certPath = path.join(dir, `${name}.cert.pem`);
    const combinedPath = path.join(dir, `${name}.identity.pem`);
    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath,
        '-out', certPath,
        '-days', '2',
        '-subj', `/CN=${name}`,
        '-addext', `subjectAltName=DNS:${name},IP:127.0.0.1`
    ], { stdio: 'ignore' });
    const pem = fs.readFileSync(keyPath, 'utf8') + '\n' + fs.readFileSync(certPath, 'utf8');
    fs.writeFileSync(combinedPath, pem, { mode: 0o600 });
    return { keyPath, certPath, identityPath: combinedPath };
}

async function startMockSocks5Proxy() {
    let connectCount = 0;
    const sockets = new Set();
    const server = net.createServer((client) => {
        sockets.add(client);
        let stage = 0;
        let rx = Buffer.alloc(0);
        let upstream = null;
        const cleanup = () => {
            sockets.delete(client);
            if (upstream) sockets.delete(upstream);
            try { client.destroy(); } catch {}
            try { upstream?.destroy(); } catch {}
        };
        client.on('error', cleanup);
        client.on('close', cleanup);
        const onData = (chunk) => {
            rx = Buffer.concat([rx, chunk]);
            if (stage === 0) {
                if (rx.length < 2) return;
                const nMethods = rx[1];
                if (rx.length < 2 + nMethods) return;
                rx = rx.subarray(2 + nMethods);
                stage = 1;
                client.write(Buffer.from([0x05, 0x00]));
            }
            if (stage === 1) {
                if (rx.length < 4) return;
                const atyp = rx[3];
                let host = '';
                let portOff = 0;
                if (atyp === 1) {
                    if (rx.length < 10) return;
                    host = `${rx[4]}.${rx[5]}.${rx[6]}.${rx[7]}`;
                    portOff = 8;
                } else if (atyp === 3) {
                    if (rx.length < 5) return;
                    const len = rx[4];
                    if (rx.length < 5 + len + 2) return;
                    host = rx.subarray(5, 5 + len).toString('utf8');
                    portOff = 5 + len;
                } else {
                    cleanup();
                    return;
                }
                const port = rx.readUInt16BE(portOff);
                const leftover = rx.subarray(portOff + 2);
                rx = Buffer.alloc(0);
                stage = 2;
                client.off('data', onData);
                connectCount += 1;
                const dialHost = host === 'localhost' ? '127.0.0.1' : host;
                upstream = net.createConnection({ host: dialHost, port, noDelay: true }, () => {
                    client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    if (leftover.length) upstream.write(leftover);
                    client.pipe(upstream);
                    upstream.pipe(client);
                });
                sockets.add(upstream);
                upstream.on('error', cleanup);
                upstream.on('close', cleanup);
            }
        };
        client.on('data', onData);
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return {
        port: server.address().port,
        getConnectCount: () => connectCount,
        close: () => {
            for (const s of sockets) {
                try { s.destroy(); } catch {}
            }
            sockets.clear();
            try { server.close(); } catch {}
        }
    };
}

async function startMockH2DohServer({ keyPath, certPath, delayMs = 0, ip = '203.0.113.42', status = 200 }) {
    let queryCount = 0;
    const server = http2.createSecureServer({
        key: fs.readFileSync(keyPath),
        cert: fs.readFileSync(certPath)
    });
    server.on('stream', (stream) => {
        const chunks = [];
        stream.on('data', (c) => chunks.push(c));
        stream.on('end', () => {
            queryCount += 1;
            const reqWire = Buffer.concat(chunks);
            const respond = () => {
                if (stream.closed || stream.destroyed) return;
                if (status !== 200) {
                    stream.respond({ ':status': status });
                    stream.end();
                    return;
                }
                const reply = buildDnsAnswer(reqWire, ip, 120, 0);
                stream.respond({ ':status': 200, 'content-type': 'application/dns-message' });
                stream.end(reply);
            };
            if (delayMs > 0) setTimeout(respond, delayMs).unref?.();
            else respond();
        });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return {
        port: server.address().port,
        getQueryCount: () => queryCount,
        close: () => new Promise((r) => server.close(() => r()))
    };
}

function queryLocalDot(port, caPem, wire) {
    return new Promise((resolve, reject) => {
        const sock = tls.connect({
            host: '127.0.0.1',
            port,
            servername: 'localhost',
            ca: caPem,
            rejectUnauthorized: true
        }, () => {
            const frame = Buffer.alloc(2 + wire.length);
            frame.writeUInt16BE(wire.length, 0);
            wire.copy(frame, 2);
            sock.write(frame);
        });
        let rx = Buffer.alloc(0);
        sock.on('data', (c) => {
            rx = Buffer.concat([rx, c]);
            if (rx.length >= 2) {
                const len = rx.readUInt16BE(0);
                if (rx.length >= 2 + len) {
                    const reply = rx.subarray(2, 2 + len);
                    sock.destroy();
                    resolve(reply);
                }
            }
        });
        sock.on('error', reject);
    });
}

function queryLocalDoh(port, caPem, wire) {
    return new Promise((resolve, reject) => {
        const req = https.request({
            host: '127.0.0.1',
            port,
            path: '/dns-query',
            method: 'POST',
            servername: 'localhost',
            ca: caPem,
            headers: {
                'Content-Type': 'application/dns-message',
                'Accept': 'application/dns-message',
                'Content-Length': wire.length
            }
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                if (res.statusCode !== 200) reject(new Error(`HTTP ${res.statusCode}`));
                else resolve(Buffer.concat(chunks));
            });
        });
        req.on('error', reject);
        req.end(wire);
    });
}

test('DEFAULT_NETWORK_CONFIG uses single-query IPv4 egress by default', () => {
    assert.equal(DEFAULT_NETWORK_CONFIG.egress, 'v4');
});

test('DNS wire parser extracts canonical question key and answer TTL', () => {
    const q = buildDnsQuery('Sentinel.OpenAI.COM', 1, 0xabcd);
    const parsed = parseDnsQuestionKey(q);
    assert.deepEqual(parsed, {
        txid: 0xabcd,
        qname: 'sentinel.openai.com',
        qtype: 1,
        qclass: 1,
        key: 'sentinel.openai.com\x001\x001'
    });
    const ans = buildDnsAnswer(q, '104.18.32.47', 180, 0);
    const meta = parseDnsReplyMeta(ans);
    assert.equal(meta.qr, true);
    assert.equal(meta.rcode, 0);
    assert.equal(meta.ancount, 1);
    assert.equal(meta.minTtlSec, 180);
});

test('persistent proxy-tunnelled H2 DoH reuses a single proxy tunnel, coalesces in-flight queries, and caches hits', async (t) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'netd-h2-pool-'));
    const localId = makeSelfSignedIdentity(tmp, 'localhost');
    const upId = makeSelfSignedIdentity(tmp, 'localhost');
    const socks = await startMockSocks5Proxy();
    const dohUp = await startMockH2DohServer({ keyPath: upId.keyPath, certPath: upId.certPath, delayMs: 30, ip: '198.51.100.77' });

    const stack = await startPersistentProxyEncryptedDnsStack({
        identityPath: localId.identityPath,
        caPath: localId.certPath,
        customCaFile: upId.certPath,
        endpoints: [{
            kind: 'doh',
            url: `https://localhost:${dohUp.port}/dns-query`,
            host: 'localhost',
            port: dohUp.port,
            sni: 'localhost'
        }],
        proxy: { kind: 'socks5', host: '127.0.0.1', port: socks.port },
        resolvedProxyHost: '127.0.0.1',
        requireUpfrontProbe: false
    });

    t.after(async () => {
        stack.close();
        await dohUp.close();
        socks.close();
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const caPem = fs.readFileSync(localId.certPath, 'utf8');

    // 1. Fire 3 concurrent queries for the exact same domain with different TXIDs
    const [r1, r2, r3] = await Promise.all([
        queryLocalDot(stack.dotBridgePort, caPem, buildDnsQuery('auth.openai.com', 1, 0x1111)),
        queryLocalDot(stack.dotBridgePort, caPem, buildDnsQuery('auth.openai.com', 1, 0x2222)),
        queryLocalDoh(stack.dohPort, caPem, buildDnsQuery('auth.openai.com', 1, 0x3333))
    ]);
    assert.equal(r1.readUInt16BE(0), 0x1111);
    assert.equal(r2.readUInt16BE(0), 0x2222);
    assert.equal(r3.readUInt16BE(0), 0x3333);
    assert.equal(dohUp.getQueryCount(), 1, 'concurrent duplicate queries must coalesce into 1 upstream DoH request');

    // 2. Subsequent query for same host hits cache with 0 extra upstream requests
    const r4 = await queryLocalDot(stack.dotBridgePort, caPem, buildDnsQuery('auth.openai.com', 1, 0x4444));
    assert.equal(r4.readUInt16BE(0), 0x4444);
    assert.equal(dohUp.getQueryCount(), 1, 'cached host must not hit upstream');

    // 3. Query 3 different domains; all must multiplex over the single persistent H2 proxy tunnel
    await Promise.all([
        queryLocalDot(stack.dotBridgePort, caPem, buildDnsQuery('sentinel.openai.com', 1, 0x5551)),
        queryLocalDot(stack.dotBridgePort, caPem, buildDnsQuery('ab.chatgpt.com', 1, 0x5552)),
        queryLocalDot(stack.dotBridgePort, caPem, buildDnsQuery('auth-cdn.oaistatic.com', 1, 0x5553))
    ]);
    assert.equal(dohUp.getQueryCount(), 4);
    assert.equal(socks.getConnectCount(), 1, 'all multiplexed DoH queries must reuse 1 persistent SOCKS5+TLS+H2 tunnel');
});

test('hedged failover shifts to healthy secondary DoH upstream when primary stalls', async (t) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'netd-hedge-'));
    const localId = makeSelfSignedIdentity(tmp, 'localhost');
    const upId = makeSelfSignedIdentity(tmp, 'localhost');
    const socks = await startMockSocks5Proxy();
    const slowPrimary = await startMockH2DohServer({ keyPath: upId.keyPath, certPath: upId.certPath, delayMs: 2500, ip: '198.51.100.1' });
    const fastSecondary = await startMockH2DohServer({ keyPath: upId.keyPath, certPath: upId.certPath, delayMs: 10, ip: '198.51.100.2' });

    const stack = await startPersistentProxyEncryptedDnsStack({
        identityPath: localId.identityPath,
        caPath: localId.certPath,
        customCaFile: upId.certPath,
        endpoints: [
            { kind: 'doh', url: `https://localhost:${slowPrimary.port}/dns-query`, host: 'localhost', port: slowPrimary.port, sni: 'localhost' },
            { kind: 'doh', url: `https://localhost:${fastSecondary.port}/dns-query`, host: 'localhost', port: fastSecondary.port, sni: 'localhost' }
        ],
        proxy: { kind: 'socks5', host: '127.0.0.1', port: socks.port },
        resolvedProxyHost: '127.0.0.1',
        hedgeDelayMs: 120,
        queryTimeoutMs: 4000
    });

    t.after(async () => {
        stack.close();
        await slowPrimary.close();
        await fastSecondary.close();
        socks.close();
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const caPem = fs.readFileSync(localId.certPath, 'utf8');
    const t0 = Date.now();
    const reply = await queryLocalDot(stack.dotBridgePort, caPem, buildDnsQuery('sentinel.openai.com', 1, 0x7777));
    const elapsedMs = Date.now() - t0;
    assert.equal(reply.readUInt16BE(0), 0x7777);
    assert.equal(reply.subarray(reply.length - 4).join('.'), '198.51.100.2', 'secondary hedged upstream must win');
    assert.ok(elapsedMs < 1500, `expected hedged resolution < 1500ms, got ${elapsedMs}ms`);
});

test('fail-closed invariants reject missing proxy or disabled fallback without nexus-doh', async () => {
    await assert.rejects(
        startPersistentProxyEncryptedDnsStack({
            identityPath: '/nonexistent',
            caPath: '/nonexistent',
            endpoints: [{ kind: 'doh', url: 'https://cloudflare-dns.com/dns-query', host: 'cloudflare-dns.com', port: 443, sni: 'cloudflare-dns.com' }],
            proxy: null,
            resolvedProxyHost: null
        }),
        /Fail-closed:/
    );

    await assert.rejects(
        startProfileNetworkEngine(
            'test-fail-closed',
            { kind: 'socks5', host: '127.0.0.1', port: 1 },
            { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns' },
            { dohBin: null, disableNodeDnsFallback: true }
        ),
        /Fail-closed:/
    );
});

test('traffic-recorder avoids duplicate Host header and passive Cloudflare JSD / routine OpenAI verify false positives', () => {
    const rec = new CamoufoxTrafficRecorder({ profileId: 'test-wire' });
    const block = rec._formatEgressWireBlock({
        timestamp: '2026-12-02T00:00:00.000Z',
        correlationId: 'corr-1',
        actionStep: 'test',
        triggerSummary: 'test',
        method: 'GET',
        parsedUrl: { host: 'chatgpt.com', pathname: '/auth/login', search: '' },
        headersArray: [
            { name: 'Host', value: 'chatgpt.com' },
            { name: 'User-Agent', value: 'Mozilla/5.0' }
        ],
        bodyPreview: ''
    });
    const hostLines = block.split('\n').filter((line) => /^host:/i.test(line.trim()));
    assert.equal(hostLines.length, 1, 'should not emit duplicate Host header');

    assert.equal(
        normalizePersistedTrafficAnomaly({
            type: 'risk-signal:challenge',
            severity: 'high',
            status: 200,
            url: 'https://chatgpt.com/cdn-cgi/challenge-platform/h/b/scripts/jsd/ea9f21c91213/main.js?ray=abc'
        }),
        null,
        'passive Cloudflare JSD script (HTTP 200) must not be flagged as antibot block'
    );
    assert.equal(
        normalizePersistedTrafficAnomaly({
            type: 'risk-signal:verify',
            severity: 'medium',
            status: 200,
            url: 'https://auth.openai.com/api/accounts/password/verify'
        }),
        null,
        'routine OpenAI password verify (HTTP 200) must not be flagged as risk signal'
    );
    assert.notEqual(
        normalizePersistedTrafficAnomaly({
            type: 'risk-signal:challenge',
            severity: 'high',
            status: 403,
            url: 'https://chatgpt.com/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1'
        }),
        null,
        'real Cloudflare 403 challenge must remain flagged'
    );
});

test('browser-hud paste helper uses IME-independent key code 9 and waits for osascript before restoring clipboard', () => {
    const hudSrc = fs.readFileSync(path.join(REPO_ROOT, 'desktop', 'browser-hud.py'), 'utf8');
    assert.match(hudSrc, /key code 9 using command down/);
    assert.match(hudSrc, /subprocess\.run\(/);
    assert.match(hudSrc, /_paste_seq/);
});
