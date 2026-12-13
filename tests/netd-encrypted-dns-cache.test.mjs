import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http2 from 'node:http2';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import tls from 'node:tls';

import {
    DNS_DISGUISE_PRESETS,
    startPersistentProxyEncryptedDnsStack
} from '../fingerprint/desktop/netd-bridge.mjs';
import {
    formatNetdEngineProxyUrl,
    openAccountProfile,
    parseProxyForNetdBridge,
    shouldUseNetdEncryptedDns
} from '../farm/core/account-profile.mjs';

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
        close: () => {
            for (const s of sockets) {
                try { s.destroy(); } catch {}
            }
            sockets.clear();
            try { server.close(); } catch {}
        }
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

test('xfrpc-private-dns preset bootstraps DoH/DoT strictly by IP so broken exit plain DNS cannot block DoH', () => {
    const servers = String(DNS_DISGUISE_PRESETS['xfrpc-private-dns'].servers || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    assert.ok(servers.length >= 2, 'must have at least 2 redundant encrypted DNS upstreams');
    for (const s of servers) {
        if (s.startsWith('https://')) {
            const u = new URL(s);
            assert.notEqual(net.isIP(u.hostname), 0, `DoH bootstrap endpoint ${s} must use raw IP, not hostname`);
        } else {
            const host = s.split('#')[0].split(':')[0];
            assert.notEqual(net.isIP(host), 0, `DoT bootstrap endpoint ${s} must use raw IP, not hostname`);
        }
    }
});

test('persistent proxy encrypted DNS serves stale-on-error fallback and persists positive entries to disk across restarts', async (t) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'netd-dns-cache-'));
    const localId = makeSelfSignedIdentity(tmp, 'localhost');
    const upId = makeSelfSignedIdentity(tmp, 'localhost');
    const cacheFilePath = path.join(tmp, 'scoped-dns-cache.json');
    const socks = await startMockSocks5Proxy();

    let upstreamFail = false;
    let queryCount = 0;
    const currentIp = '198.51.100.88';
    const dohSessions = new Set();
    const dohServer = http2.createSecureServer({
        key: fs.readFileSync(upId.keyPath),
        cert: fs.readFileSync(upId.certPath)
    });
    dohServer.on('session', (sess) => {
        dohSessions.add(sess);
        sess.on('close', () => dohSessions.delete(sess));
    });
    dohServer.on('stream', (stream) => {
        const chunks = [];
        stream.on('data', (c) => chunks.push(c));
        stream.on('end', () => {
            queryCount += 1;
            const reqWire = Buffer.concat(chunks);
            if (upstreamFail) {
                stream.respond({ ':status': 502 });
                stream.end();
                return;
            }
            const reply = buildDnsAnswer(reqWire, currentIp, 1, 0);
            stream.respond({ ':status': 200, 'content-type': 'application/dns-message' });
            stream.end(reply);
        });
    });
    await new Promise((r) => dohServer.listen(0, '127.0.0.1', r));
    const dohPort = dohServer.address().port;

    let stack1 = null;
    let stack2 = null;
    t.after(async () => {
        try { stack1?.close(); } catch {}
        try { stack2?.close(); } catch {}
        socks.close();
        for (const sess of dohSessions) {
            try { sess.destroy(); } catch {}
        }
        dohSessions.clear();
        await new Promise((r) => dohServer.close(() => r()));
        fs.rmSync(tmp, { recursive: true, force: true });
    });

    const caPem = fs.readFileSync(localId.certPath, 'utf8');
    stack1 = await startPersistentProxyEncryptedDnsStack({
        identityPath: localId.identityPath,
        caPath: localId.certPath,
        customCaFile: upId.certPath,
        endpoints: [{
            kind: 'doh',
            url: `https://localhost:${dohPort}/dns-query`,
            host: 'localhost',
            port: dohPort,
            sni: 'localhost'
        }],
        proxy: { kind: 'socks5', host: '127.0.0.1', port: socks.port },
        resolvedProxyHost: '127.0.0.1',
        minPositiveTtlSec: 0.05,
        maxPositiveTtlSec: 0.05,
        staleGraceSec: 0.05,
        staleOnErrorSec: 60,
        cacheFilePath
    });

    // 1. Cold query populates memory + schedules disk cache
    const r1 = await queryLocalDot(stack1.dotBridgePort, caPem, buildDnsQuery('accounts.google.com', 1, 0x2001));
    assert.equal(r1.subarray(r1.length - 4).join('.'), '198.51.100.88');
    assert.equal(queryCount, 1);

    // 2. Wait past freshUntil + staleUntil, break upstream -> stale-on-error serves cached IP instead of SERVFAIL
    await new Promise((r) => setTimeout(r, 140));
    upstreamFail = true;
    const r2 = await queryLocalDot(stack1.dotBridgePort, caPem, buildDnsQuery('accounts.google.com', 1, 0x2002));
    assert.equal(r2.readUInt16BE(0), 0x2002);
    assert.equal(r2.readUInt16BE(2) & 0x0f, 0, 'stale-on-error must return NOERROR, not SERVFAIL');
    assert.equal(r2.subarray(r2.length - 4).join('.'), '198.51.100.88');
    assert.equal(stack1.getCacheStats().staleErrorFallbacks, 1);

    // 3. Close stack1 -> flushes cache to disk with 0600 permissions
    stack1.close();
    stack1 = null;
    assert.ok(fs.existsSync(cacheFilePath), 'closing stack must flush positive DNS cache to disk');
    const st = fs.statSync(cacheFilePath);
    assert.equal(st.mode & 0o077, 0, 'disk DNS cache must be owner-only (0600)');

    // 4. Start fresh stack2 while upstream is STILL failing -> loads disk cache and serves stale-on-error cleanly
    stack2 = await startPersistentProxyEncryptedDnsStack({
        identityPath: localId.identityPath,
        caPath: localId.certPath,
        customCaFile: upId.certPath,
        endpoints: [{
            kind: 'doh',
            url: `https://localhost:${dohPort}/dns-query`,
            host: 'localhost',
            port: dohPort,
            sni: 'localhost'
        }],
        proxy: { kind: 'socks5', host: '127.0.0.1', port: socks.port },
        resolvedProxyHost: '127.0.0.1',
        staleOnErrorSec: 60,
        cacheFilePath
    });
    assert.equal(stack2.getCacheStats().loadedFromDisk, 1);
    const r3 = await queryLocalDot(stack2.dotBridgePort, caPem, buildDnsQuery('accounts.google.com', 1, 0x2003));
    assert.equal(r3.readUInt16BE(0), 0x2003);
    assert.equal(r3.readUInt16BE(2) & 0x0f, 0);
    assert.equal(r3.subarray(r3.length - 4).join('.'), '198.51.100.88');
});

test('account-profile parses upstream proxies for netd-bridge and wires encrypted DNS lifecycle without mutating persisted proxy', async () => {
    assert.deepEqual(
        parseProxyForNetdBridge('socks5h://scanner%2BF4GV:sec%40123@relay.cnetios.cc:11001'),
        { kind: 'socks5', host: 'relay.cnetios.cc', port: 11001, username: 'scanner+F4GV', password: 'sec@123' }
    );
    assert.deepEqual(
        parseProxyForNetdBridge({ server: 'socks5://relay.cnetios.cc:11001', username: 'u', password: 'p' }),
        { kind: 'socks5', host: 'relay.cnetios.cc', port: 11001, username: 'u', password: 'p' }
    );
    assert.equal(parseProxyForNetdBridge('socks5://127.0.0.1:51234'), null, 'must never double-wrap loopback proxy');
    assert.equal(formatNetdEngineProxyUrl({ host: '127.0.0.1', port: 54321, kind: 'socks5' }), 'socks5://127.0.0.1:54321');
    assert.equal(shouldUseNetdEncryptedDns({ useNetdEncryptedDns: false }, {}), false);
    assert.equal(shouldUseNetdEncryptedDns({}, { FARM_NETD_ENCRYPTED_DNS: '0' }), false);
    assert.equal(shouldUseNetdEncryptedDns({}, { CAMOUFOX_MANAGED_EGRESS_ORIGIN: 'http://127.0.0.1:9999' }), false);
    assert.equal(shouldUseNetdEncryptedDns({}, {}), true);

    const createdProxies = [];
    const updatedProxies = [];
    const launchedProxies = [];
    const startedEngines = [];
    const deletedProfiles = [];
    let engineClosedCount = 0;
    let failNextStart = false;

    class FakeCamoufoxProfile {
        constructor(id, opts) {
            this.profileId = id;
            this.opts = opts;
        }
        async start() {
            if (failNextStart) {
                failNextStart = false;
                throw new Error('simulated launch failure');
            }
            launchedProxies.push(this.opts.proxy);
        }
        async stop() {
            return { stopped: true };
        }
    }

    const fakeClient = {
        async createProfile(_name, proxy, opts) {
            if (createdProxies.length > 0 && opts.profileId !== 'acct-fail-rollback') {
                throw Object.assign(new Error('already exists'), { code: 'EEXIST' });
            }
            createdProxies.push(proxy);
            return { id: opts.profileId, os: 'windows', geoip: false, humanize: false, _storageGeneration: 1 };
        },
        async updateProfileProxy(_ids, proxy) {
            updatedProxies.push(proxy);
        },
        async deleteProfile(id) {
            deletedProfiles.push(id);
        }
    };

    const fakeStartEngine = async (profileId, parsedProxy, netCfg, internalOpts) => {
        startedEngines.push({ profileId, parsedProxy, netCfg, internalOpts });
        return {
            engine: 'xfrpc-netd',
            dnsMode: 'xfrpc-private-doh+dot-local',
            host: '127.0.0.1',
            port: 55100 + startedEngines.length,
            kind: 'socks5',
            close: async () => { engineClosedCount += 1; }
        };
    };

    const upstream = 'socks5h://scanner+F4GV3K76HG6Y:pass@relay.cnetios.cc:11001';

    // 1. New profile: profile.json gets real upstream proxy, browser gets local netd loopback proxy
    const resNew = await openAccountProfile({
        key: 'netd-test@gmail.com',
        proxy: upstream,
        skipProbe: true,
        options: {
            _profileModule: { CamoufoxProfile: FakeCamoufoxProfile, createAndStartProfile: async () => { throw new Error('unexpected'); } },
            _clientModule: fakeClient,
            _startNetworkEngine: fakeStartEngine
        }
    });
    assert.equal(resNew.reused, false);
    assert.equal(createdProxies[0], 'socks5://scanner+F4GV3K76HG6Y:pass@relay.cnetios.cc:11001');
    assert.equal(launchedProxies[0], 'socks5://127.0.0.1:55101');
    assert.equal(startedEngines[0].netCfg.dns_disguise, 'xfrpc-private-dns');
    assert.equal(startedEngines[0].internalOpts.allowLoopbackCallbacks, true);
    await resNew.session.stop();
    assert.equal(engineClosedCount, 1, 'session.stop() must close attached netd network engine');

    // 2. Reused profile: updateProfileProxy gets real upstream, browser gets local netd loopback proxy
    const resReuse = await openAccountProfile({
        key: 'netd-test@gmail.com',
        proxy: upstream,
        skipProbe: true,
        options: {
            _profileModule: { CamoufoxProfile: FakeCamoufoxProfile, createAndStartProfile: async () => { throw new Error('unexpected'); } },
            _clientModule: fakeClient,
            _startNetworkEngine: fakeStartEngine
        }
    });
    assert.equal(resReuse.reused, true);
    assert.equal(updatedProxies[0], 'socks5://scanner+F4GV3K76HG6Y:pass@relay.cnetios.cc:11001');
    assert.equal(launchedProxies[1], 'socks5://127.0.0.1:55102');
    await resReuse.session.stop();
    assert.equal(engineClosedCount, 2, 'reused session.stop() must close attached netd network engine');

    // 3. Startup failure on new profile closes netd engine and rolls back profile cleanly
    failNextStart = true;
    await assert.rejects(
        openAccountProfile({
            key: 'rollback-test@gmail.com',
            proxy: upstream,
            skipProbe: true,
            options: {
                profileId: 'acct-fail-rollback',
                _profileModule: { CamoufoxProfile: FakeCamoufoxProfile, createAndStartProfile: async () => { throw new Error('unexpected'); } },
                _clientModule: fakeClient,
                _startNetworkEngine: fakeStartEngine
            }
        }),
        /simulated launch failure/
    );
    assert.equal(engineClosedCount, 3, 'failed startup must close netd engine without leaking processes');
    assert.deepEqual(deletedProfiles, ['acct-fail-rollback']);
});
