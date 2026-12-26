// SPDX-License-Identifier: AGPL-3.0-or-later
// Isolated regression tests for proxy-relay transient dial/handshake retry,
// bounded total connect deadline, DoH multi-IP / hostname failover, SSRF guard,
// and dialTargetThroughProxy shared deadline.
// 100% self-contained on 127.0.0.1 loopback (zero external network traffic).

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http2 from 'node:http2';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import tls from 'node:tls';

import { startLocalProxyRelay } from '../fingerprint/desktop/proxy-relay.mjs';
import {
    dialTargetThroughProxy,
    extractDnsAnswerIps,
    normalizeIpLookupKey,
    startPersistentProxyEncryptedDnsStack
} from '../fingerprint/desktop/netd-bridge.mjs';

function readExact(socket, length, timeoutMs = 4000) {
    return new Promise((resolve, reject) => {
        if (length <= 0) return resolve(Buffer.alloc(0));
        if (!socket.__rx) socket.__rx = Buffer.alloc(0);
        if (socket.__rx.length >= length) {
            const head = socket.__rx.subarray(0, length);
            socket.__rx = socket.__rx.subarray(length);
            return resolve(head);
        }
        let done = false;
        const finish = (err, val) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            socket.off('data', onData);
            socket.off('error', onErr);
            socket.off('close', onClose);
            if (err) reject(err);
            else resolve(val);
        };
        const timer = setTimeout(() => finish(new Error('readExact timeout')), timeoutMs);
        const onData = (chunk) => {
            socket.__rx = Buffer.concat([socket.__rx, chunk]);
            if (socket.__rx.length >= length) {
                const head = socket.__rx.subarray(0, length);
                socket.__rx = socket.__rx.subarray(length);
                finish(null, head);
            }
        };
        const onErr = (e) => finish(e);
        const onClose = () => finish(new Error('socket closed'));
        socket.on('data', onData);
        socket.on('error', onErr);
        socket.on('close', onClose);
    });
}

function encodeSocks5Addr(atyp, host, port) {
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(port, 0);
    if (atyp === 0x01) {
        const octs = host.split('.').map((n) => Number.parseInt(n, 10));
        return Buffer.concat([Buffer.from([0x01, ...octs]), portBuf]);
    }
    const hb = Buffer.from(host, 'utf8');
    return Buffer.concat([Buffer.from([0x03, hb.length]), hb, portBuf]);
}

async function socks5ConnectAndEcho(relayPort, { atyp = 0x01, host, port, payload = 'ping', timeoutMs = 4000 }) {
    const s = net.createConnection({ host: '127.0.0.1', port: relayPort, noDelay: true });
    s.on('error', () => {});
    try {
        await new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('connect timeout')), timeoutMs);
            s.once('connect', () => { clearTimeout(t); resolve(); });
            s.once('error', (err) => { clearTimeout(t); reject(err); });
        });
        s.write(Buffer.from([0x05, 0x01, 0x00]));
        const g = await readExact(s, 2, timeoutMs);
        assert.deepEqual([...g], [0x05, 0x00]);
        s.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), encodeSocks5Addr(atyp, host, port)]));
        const head = await readExact(s, 4, timeoutMs);
        if (head[3] === 0x01) await readExact(s, 6, timeoutMs);
        else if (head[3] === 0x04) await readExact(s, 18, timeoutMs);
        else if (head[3] === 0x03) {
            const l = (await readExact(s, 1, timeoutMs))[0];
            await readExact(s, l + 2, timeoutMs);
        }
        if (head[1] !== 0x00) {
            return { ok: false, rep: head[1], data: null };
        }
        s.write(`${payload}\n`);
        const chunks = [];
        await new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('echo read timeout')), timeoutMs);
            if (s.__rx?.length) {
                chunks.push(s.__rx);
                s.__rx = Buffer.alloc(0);
            }
            s.on('data', (c) => chunks.push(c));
            s.once('end', () => { clearTimeout(t); resolve(); });
            s.once('close', () => { clearTimeout(t); resolve(); });
            s.once('error', (e) => { clearTimeout(t); reject(e); });
        });
        return { ok: true, rep: 0x00, data: Buffer.concat(chunks).toString('utf8').trim() };
    } finally {
        try { s.destroy(); } catch {}
    }
}

function buildDnsQuery(name, qtype = 1, txid = 0x4242) {
    const labels = name.split('.').filter(Boolean);
    const parts = [];
    for (const label of labels) {
        const b = Buffer.from(label, 'ascii');
        parts.push(Buffer.from([b.length]), b);
    }
    parts.push(Buffer.from([0x00]));
    const header = Buffer.alloc(12);
    header.writeUInt16BE(txid, 0);
    header.writeUInt16BE(0x0100, 2);
    header.writeUInt16BE(1, 4);
    const tail = Buffer.alloc(4);
    tail.writeUInt16BE(qtype, 0);
    tail.writeUInt16BE(1, 2);
    return Buffer.concat([header, ...parts, tail]);
}

function buildDnsMultiAnswer(queryWire, ipv4List, { includeCname = false, ttl = 120 } = {}) {
    const txid = queryWire.readUInt16BE(0);
    const question = queryWire.subarray(12);
    const records = [];
    if (includeCname) {
        const cnameTarget = Buffer.from([3, 99, 100, 110, 7, 101, 120, 97, 109, 112, 108, 101, 0]); // cdn.example.
        const hdr = Buffer.alloc(12);
        hdr.writeUInt16BE(0xc00c, 0);
        hdr.writeUInt16BE(5, 2); // CNAME
        hdr.writeUInt16BE(1, 4);
        hdr.writeUInt32BE(ttl, 6);
        hdr.writeUInt16BE(cnameTarget.length, 10);
        records.push(Buffer.concat([hdr, cnameTarget]));
    }
    for (const ip of ipv4List) {
        const ans = Buffer.alloc(16);
        ans.writeUInt16BE(0xc00c, 0);
        ans.writeUInt16BE(1, 2); // A
        ans.writeUInt16BE(1, 4);
        ans.writeUInt32BE(ttl, 6);
        ans.writeUInt16BE(4, 10);
        const octs = ip.split('.').map(Number);
        for (let i = 0; i < 4; i += 1) ans[12 + i] = octs[i];
        records.push(ans);
    }
    const header = Buffer.alloc(12);
    header.writeUInt16BE(txid, 0);
    header.writeUInt16BE(0x8180, 2);
    header.writeUInt16BE(1, 4);
    header.writeUInt16BE(records.length, 6);
    return Buffer.concat([header, question, ...records]);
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
    fs.writeFileSync(combinedPath, fs.readFileSync(keyPath, 'utf8') + '\n' + fs.readFileSync(certPath, 'utf8'), { mode: 0o600 });
    return { keyPath, certPath, identityPath: combinedPath };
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
        sock.once('error', reject);
    });
}

test('Bug 1: proxy-relay retries transient SOCKS5 dial/greeting/auth drops instead of immediately returning rep=1', async (t) => {
    const sockets = new Set();
    let connSeq = 0;
    let mode = 'drop-greet-then-auth-then-ok';

    const upstream = net.createServer((s) => {
        sockets.add(s);
        s.on('error', () => {});
        s.once('close', () => sockets.delete(s));
        const seq = ++connSeq;
        void (async () => {
            try {
                const head = await readExact(s, 2, 2000);
                await readExact(s, head[1], 2000);

                if (mode === 'drop-greet-then-auth-then-ok') {
                    if (seq === 1) {
                        // Simulate TUN/proxy 5s drop (scaled to 180ms) before greeting reply
                        await new Promise((r) => setTimeout(r, 180));
                        s.destroy();
                        return;
                    }
                    s.write(Buffer.from([0x05, 0x02]));
                    const uVerLen = await readExact(s, 2, 2000);
                    await readExact(s, uVerLen[1], 2000);
                    const pLen = await readExact(s, 1, 2000);
                    await readExact(s, pLen[0], 2000);
                    if (seq === 2) {
                        // Simulate transient reset during auth step
                        if (typeof s.resetAndDestroy === 'function') s.resetAndDestroy();
                        else s.destroy();
                        return;
                    }
                    s.write(Buffer.from([0x01, 0x00]));
                } else if (mode === 'auth-fail-deterministic') {
                    s.write(Buffer.from([0x05, 0x02]));
                    const uVerLen = await readExact(s, 2, 2000);
                    await readExact(s, uVerLen[1], 2000);
                    const pLen = await readExact(s, 1, 2000);
                    await readExact(s, pLen[0], 2000);
                    s.write(Buffer.from([0x01, 0x01])); // deterministic auth fail
                    s.end();
                    return;
                }

                const req = await readExact(s, 4, 2000);
                let targetHost = '';
                if (req[3] === 0x01) {
                    const b = await readExact(s, 4, 2000);
                    targetHost = Array.from(b).join('.');
                } else if (req[3] === 0x03) {
                    const l = (await readExact(s, 1, 2000))[0];
                    targetHost = (await readExact(s, l, 2000)).toString('utf8');
                }
                const portBuf = await readExact(s, 2, 2000);
                const port = portBuf.readUInt16BE(0);
                s.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                let line = '';
                while (!line.includes('\n')) {
                    const ch = await readExact(s, 1, 2000);
                    line += ch.toString('utf8');
                }
                s.end(`OK#${seq}|${targetHost}:${port}|${line.trim()}\n`);
            } catch {
                try { s.destroy(); } catch {}
            }
        })();
    });
    await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
    const anomalies = [];
    const relay = await startLocalProxyRelay({
        kind: 'socks5',
        host: '127.0.0.1',
        port: upstream.address().port,
        username: 'u1',
        password: 'p1'
    }, {
        connectBudgetMs: 3500,
        attemptDialTimeoutMs: 1200,
        onAnomaly: (ev) => anomalies.push(ev)
    });
    t.after(async () => {
        try { relay?.close(); } catch {}
        for (const s of sockets) try { s.destroy(); } catch {}
        await new Promise((r) => upstream.close(r));
    });

    // 1. Transient greeting EOF + auth RST must transparently recover on attempt #3
    const res = await socks5ConnectAndEcho(relay.port, {
        atyp: 0x03,
        host: 'myaccount.google.test',
        port: 443,
        payload: 'hello'
    });
    assert.equal(res.ok, true);
    assert.equal(res.rep, 0x00);
    assert.equal(res.data, 'OK#3|myaccount.google.test:443|hello');
    assert.equal(connSeq, 3);
    assert.equal(anomalies.length, 0, 'Recovered transient dial drops must not emit failure anomaly');

    // 2. Deterministic auth failure must NOT retry (attempts === 1) and must report stage=upstream_auth
    mode = 'auth-fail-deterministic';
    connSeq = 0;
    const authRes = await socks5ConnectAndEcho(relay.port, {
        atyp: 0x03,
        host: 'myaccount.google.test',
        port: 443,
        payload: 'hello'
    });
    assert.equal(authRes.ok, false);
    assert.equal(authRes.rep, 0x01);
    assert.equal(connSeq, 1, 'Deterministic SOCKS5 auth failure must fail fast with 1 attempt');
    assert.ok(anomalies.some((a) => a.stage === 'upstream_auth' && a.reason === 'auth_failed'));
});

test('Bug 2 & 3: DoH IP failover recovers from blackholed IP (sibling IP -> hostname), cools down bad IP, honors dot-private & SSRF firewall', async (t) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-failover-'));
    t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const id = makeSelfSignedIdentity(tmpDir, 'localhost');
    const caPem = fs.readFileSync(id.certPath, 'utf8');

    const dnsRecords = new Map([
        ['multi.google.test', ['198.51.100.10', '198.51.100.20']],
        ['single.google.test', ['198.51.100.99']],
        ['poison.google.test', ['198.51.100.55', '127.0.0.1', '10.0.0.8', '169.254.169.254']]
    ]);

    const dohSessions = new Set();
    const dohServer = http2.createSecureServer({
        key: fs.readFileSync(id.keyPath),
        cert: fs.readFileSync(id.certPath)
    });
    dohServer.on('session', (sess) => {
        dohSessions.add(sess);
        sess.once('close', () => dohSessions.delete(sess));
    });
    dohServer.on('stream', (stream, headers) => {
        if (headers[':path'] !== '/dns-query') {
            stream.respond({ ':status': 404 });
            stream.end();
            return;
        }
        const chunks = [];
        stream.on('data', (c) => chunks.push(c));
        stream.on('end', () => {
            const wire = Buffer.concat(chunks);
            // Parse qname from wire
            let off = 12;
            const labels = [];
            while (off < wire.length && wire[off] !== 0) {
                const l = wire[off];
                labels.push(wire.subarray(off + 1, off + 1 + l).toString('ascii').toLowerCase());
                off += 1 + l;
            }
            const qname = labels.join('.');
            const ips = dnsRecords.get(qname) || ['198.51.100.200'];
            const reply = buildDnsMultiAnswer(wire, ips, { includeCname: true });
            stream.respond({ ':status': 200, 'content-type': 'application/dns-message' });
            stream.end(reply);
        });
    });
    await new Promise((r) => dohServer.listen(0, '127.0.0.1', r));
    const dohPort = dohServer.address().port;

    // Upstream SOCKS5 server:
    // - Routes DoH server (127.0.0.1:dohPort) through directly
    // - Blackholes 198.51.100.10, 198.51.100.99, and 198.51.100.55 (hangs silently!)
    // - Succeeds on 198.51.100.20 and hostname 'single.google.test'
    const upstreamTargets = [];
    const upSockets = new Set();
    const mockUpstream = net.createServer((s) => {
        upSockets.add(s);
        s.on('error', () => {});
        s.once('close', () => upSockets.delete(s));
        void (async () => {
            try {
                const head = await readExact(s, 2, 3000);
                await readExact(s, head[1], 3000);
                s.write(Buffer.from([0x05, 0x00]));
                const req = await readExact(s, 4, 3000);
                let host = '';
                if (req[3] === 0x01) {
                    const b = await readExact(s, 4, 3000);
                    host = Array.from(b).join('.');
                } else if (req[3] === 0x03) {
                    const l = (await readExact(s, 1, 3000))[0];
                    host = (await readExact(s, l, 3000)).toString('utf8');
                }
                const port = (await readExact(s, 2, 3000)).readUInt16BE(0);

                if (host === '127.0.0.1' && port === dohPort) {
                    const up = net.createConnection({ host: '127.0.0.1', port: dohPort, noDelay: true }, () => {
                        s.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                        if (s.__rx?.length) { up.write(s.__rx); s.__rx = Buffer.alloc(0); }
                        s.pipe(up);
                        up.pipe(s);
                    });
                    upSockets.add(up);
                    up.on('error', () => { try { s.destroy(); } catch {} });
                    s.on('close', () => { try { up.destroy(); } catch {} });
                    return;
                }

                upstreamTargets.push({ atyp: req[3], host, port });

                if (host === '198.51.100.10' || host === '198.51.100.99' || host === '198.51.100.55') {
                    // Blackhole: keep socket open without replying (like 142.250.199.100 on PH proxy)
                    s.resume();
                    return;
                }

                s.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                let line = '';
                while (!line.includes('\n')) {
                    line += (await readExact(s, 1, 3000)).toString('utf8');
                }
                s.end(`REACHED|atyp=${req[3]}|${host}:${port}|${line.trim()}\n`);
            } catch {
                try { s.destroy(); } catch {}
            }
        })();
    });
    await new Promise((r) => mockUpstream.listen(0, '127.0.0.1', r));

    const proxy = { kind: 'socks5', host: '127.0.0.1', port: mockUpstream.address().port };
    const dnsStack = await startPersistentProxyEncryptedDnsStack({
        identityPath: id.identityPath,
        caPath: id.certPath,
        customCaFile: id.certPath,
        endpoints: [{ kind: 'doh', host: '127.0.0.1', port: dohPort, sni: 'localhost', url: `https://127.0.0.1:${dohPort}/dns-query` }],
        proxy,
        resolvedProxyHost: '127.0.0.1',
        requireUpfrontProbe: true
    });
    const activeRelays = [];
    t.after(async () => {
        for (const r of activeRelays) {
            try { r.close(); } catch {}
        }
        try { dnsStack.close(); } catch {}
        for (const s of upSockets) {
            try { s.destroy(); } catch {}
        }
        for (const sess of dohSessions) {
            try { sess.destroy(); } catch {}
        }
        await new Promise((r) => mockUpstream.close(r));
        await new Promise((r) => dohServer.close(r));
    });

    // Populate privateDns cache via local DoT (simulating libnetd_dot resolving domains before SOCKS5 CONNECT)
    for (const domain of ['multi.google.test', 'single.google.test', 'poison.google.test']) {
        const reply = await queryLocalDot(dnsStack.dotBridgePort, caPem, buildDnsQuery(domain, 1));
        const parsed = extractDnsAnswerIps(reply);
        assert.equal(parsed?.qname, domain);
    }

    const relay = await startLocalProxyRelay(proxy, {
        connectBudgetMs: 2500,
        attemptDialTimeoutMs: 800,
        attemptReplyTimeoutMs: 320,
        resolveFailoverTargets: (ip, port) => dnsStack.resolveFailoverTargets(ip, port, { allowHostnameFailover: true }),
        reportTargetConnectResult: (ev) => dnsStack.markTargetConnectResult(ev)
    });
    activeRelays.push(relay);

    // 2A. Multi-IP blackhole -> fails over to sibling encrypted-DNS IP (ATYP=0x01) without sending hostname
    upstreamTargets.length = 0;
    const r1 = await socks5ConnectAndEcho(relay.port, {
        atyp: 0x01,
        host: '198.51.100.10',
        port: 443,
        payload: 'req1'
    });
    assert.equal(r1.ok, true);
    assert.equal(r1.data, 'REACHED|atyp=1|198.51.100.20:443|req1');
    assert.deepEqual(
        upstreamTargets.map((x) => `${x.atyp}:${x.host}`),
        ['1:198.51.100.10', '1:198.51.100.20']
    );

    // 2A-cooldown. Second request to the same cached bad IP skips straight to healthy sibling IP (0 timeouts!)
    upstreamTargets.length = 0;
    const tCool = Date.now();
    const r2 = await socks5ConnectAndEcho(relay.port, {
        atyp: 0x01,
        host: '198.51.100.10',
        port: 443,
        payload: 'req2'
    });
    const coolElapsed = Date.now() - tCool;
    assert.equal(r2.ok, true);
    assert.equal(r2.data, 'REACHED|atyp=1|198.51.100.20:443|req2');
    assert.deepEqual(upstreamTargets.map((x) => `${x.atyp}:${x.host}`), ['1:198.51.100.20']);
    assert.ok(coolElapsed < 250, `Cooled-down bad IP must be bypassed immediately, took ${coolElapsed}ms`);

    // 2B. Single-IP blackhole (like 142.250.199.100) -> fails over to ATYP=0x03 hostname on SAME upstream proxy
    upstreamTargets.length = 0;
    const r3 = await socks5ConnectAndEcho(relay.port, {
        atyp: 0x01,
        host: '198.51.100.99',
        port: 443,
        payload: 'req3'
    });
    assert.equal(r3.ok, true);
    assert.equal(r3.data, 'REACHED|atyp=3|single.google.test:443|req3');
    assert.deepEqual(
        upstreamTargets.map((x) => `${x.atyp}:${x.host}`),
        ['1:198.51.100.99', '3:single.google.test']
    );

    // 2C. Strict dot-private mode (allowHostnameFailover: false) MUST NEVER send hostname ATYP=0x03
    const strictRelay = await startLocalProxyRelay(proxy, {
        connectBudgetMs: 900,
        attemptDialTimeoutMs: 400,
        attemptReplyTimeoutMs: 250,
        resolveFailoverTargets: (ip, port) => dnsStack.resolveFailoverTargets(ip, port, { allowHostnameFailover: false }),
        reportTargetConnectResult: null
    });
    activeRelays.push(strictRelay);
    upstreamTargets.length = 0;
    const rStrict = await socks5ConnectAndEcho(strictRelay.port, {
        atyp: 0x01,
        host: '198.51.100.99',
        port: 443,
        payload: 'strict'
    });
    assert.equal(rStrict.ok, false);
    assert.ok(
        upstreamTargets.every((x) => x.atyp === 1 && x.host === '198.51.100.99'),
        `dot-private must never leak hostname failover, got: ${JSON.stringify(upstreamTargets)}`
    );

    // 2D. SSRF firewall guard: poisoned DoH answer containing 127.0.0.1 / 10.0.0.8 / 169.254.169.254 must NEVER be dialed!
    const ssrfRelay = await startLocalProxyRelay(proxy, {
        connectBudgetMs: 1100,
        attemptDialTimeoutMs: 400,
        attemptReplyTimeoutMs: 250,
        blockPrivateTargets: true,
        allowLoopbackCallbacks: true,
        resolveFailoverTargets: (ip, port) => dnsStack.resolveFailoverTargets(ip, port, { allowHostnameFailover: false }),
        reportTargetConnectResult: null
    });
    activeRelays.push(ssrfRelay);
    upstreamTargets.length = 0;
    const rPoison = await socks5ConnectAndEcho(ssrfRelay.port, {
        atyp: 0x01,
        host: '198.51.100.55',
        port: 443,
        payload: 'poison'
    });
    assert.equal(rPoison.ok, false);
    assert.ok(
        upstreamTargets.every((x) => x.host === '198.51.100.55'),
        `Private/loopback sibling IPs must be filtered by transport firewall, got: ${JSON.stringify(upstreamTargets)}`
    );
});

test('Bug 4: dialTargetThroughProxy enforces a single shared total deadline across greet/auth/connect stages', async (t) => {
    const sockets = new Set();
    const slowProxy = net.createServer((s) => {
        sockets.add(s);
        s.on('error', () => {});
        s.once('close', () => sockets.delete(s));
        void (async () => {
            try {
                const head = await readExact(s, 2, 2000);
                await readExact(s, head[1], 2000);
                await new Promise((r) => setTimeout(r, 200));
                if (s.destroyed) return;
                s.write(Buffer.from([0x05, 0x02]));
                const u = await readExact(s, 2, 2000);
                await readExact(s, u[1], 2000);
                const p = await readExact(s, 1, 2000);
                await readExact(s, p[0], 2000);
                await new Promise((r) => setTimeout(r, 200));
                if (s.destroyed) return;
                s.write(Buffer.from([0x01, 0x00]));
                await readExact(s, 10, 2000);
                await new Promise((r) => setTimeout(r, 200));
                if (s.destroyed) return;
                s.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            } catch {
                try { s.destroy(); } catch {}
            }
        })();
    });
    await new Promise((r) => slowProxy.listen(0, '127.0.0.1', r));
    t.after(async () => {
        for (const s of sockets) try { s.destroy(); } catch {}
        await new Promise((r) => slowProxy.close(r));
    });

    const t0 = Date.now();
    await assert.rejects(
        () => dialTargetThroughProxy(
            { kind: 'socks5', host: '127.0.0.1', port: slowProxy.address().port, username: 'u', password: 'p' },
            '127.0.0.1',
            '1.1.1.1',
            443,
            320
        ),
        /timeout/i
    );
    const elapsed = Date.now() - t0;
    assert.ok(elapsed >= 280 && elapsed < 520, `Shared deadline must reject near 320ms (not 3x320ms), took ${elapsed}ms`);
});

test('Helper unit checks: extractDnsAnswerIps handles CNAME+multi-A and normalizeIpLookupKey canonicalizes IPv6', () => {
    const q = buildDnsQuery('api.google.test', 1);
    const rep = buildDnsMultiAnswer(q, ['142.250.199.100', '142.251.170.84'], { includeCname: true });
    const parsed = extractDnsAnswerIps(rep);
    assert.deepEqual(parsed, {
        qname: 'api.google.test',
        ips: ['142.250.199.100', '142.251.170.84']
    });
    assert.equal(normalizeIpLookupKey('2606:4700::1'), '2606:4700:0:0:0:0:0:1');
    assert.equal(normalizeIpLookupKey('[2606:4700:0:0:0:0:0:1]'), '2606:4700:0:0:0:0:0:1');
    assert.equal(normalizeIpLookupKey('142.251.170.84'), '142.251.170.84');
});
