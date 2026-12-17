import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

import {
    classifyNetAnomaly,
    createProfileTelemetryObserver,
    sanitizeTelemetryText,
    sanitizeTelemetryUrl
} from '../fingerprint/desktop/browser-telemetry.mjs';
import {
    startLocalProxyRelay
} from '../fingerprint/desktop/proxy-relay.mjs';
import {
    startTcp2UdpBridge
} from '../fingerprint/desktop/netd-bridge.mjs';

const tmpStateDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-vpn1-fp-fixes-')));
const isolatedStateDir = path.join(tmpStateDir, 'state');
const isolatedStorageDir = path.join(tmpStateDir, 'storage');
const isolatedProfilesDir = path.join(tmpStateDir, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_TEST_MODE = '1';
process.env.CAMOUFOX_DISABLE_TELEMETRY = '1';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const serverMod = await import('../fingerprint/desktop/server.mjs');
const {
    resolveEffectiveNetworkConfigForProxy,
    __serverTestHooks: hooks
} = serverMod;

test.after(() => {
    try {
        hooks.flushPendingStateSync();
    } catch {}
    try {
        fs.rmSync(tmpStateDir, { recursive: true, force: true });
    } catch {}
});

function buildStunXorMappedIpv4Response(txId, ipv4) {
    const octets = ipv4.split('.').map((x) => Number.parseInt(x, 10));
    const attr = Buffer.alloc(12);
    attr.writeUInt16BE(0x0020, 0); // XOR-MAPPED-ADDRESS
    attr.writeUInt16BE(8, 2);
    attr[4] = 0x00;
    attr[5] = 0x01; // IPv4
    attr.writeUInt16BE(54321 ^ 0x2112, 6);
    attr[8] = octets[0] ^ 0x21;
    attr[9] = octets[1] ^ 0x12;
    attr[10] = octets[2] ^ 0xa4;
    attr[11] = octets[3] ^ 0x42;

    const hdr = Buffer.alloc(20);
    hdr.writeUInt16BE(0x0101, 0); // Binding Success Response
    hdr.writeUInt16BE(attr.length, 2);
    hdr.writeUInt32BE(0x2112a442, 4);
    txId.copy(hdr, 8);
    return Buffer.concat([hdr, attr]);
}

function parseMuxTargetAndPayload(body) {
    if (!Buffer.isBuffer(body) || body.length < 7) return null;
    const atyp = body[0];
    if (atyp === 0x01) {
        if (body.length < 7) return null;
        return {
            host: `${body[1]}.${body[2]}.${body[3]}.${body[4]}`,
            port: body.readUInt16BE(5),
            addrPortHeader: body.subarray(0, 7),
            payload: body.subarray(7)
        };
    }
    if (atyp === 0x03) {
        const dlen = body[1];
        if (body.length < 2 + dlen + 2) return null;
        return {
            host: body.subarray(2, 2 + dlen).toString('utf8'),
            port: body.readUInt16BE(2 + dlen),
            addrPortHeader: body.subarray(0, 2 + dlen + 2),
            payload: body.subarray(2 + dlen + 2)
        };
    }
    return null;
}

/**
 * Starts a mock upstream SOCKS5 server modelling either:
 * - an xfrpc-ios netd node (supports 0xF1 S5_UDP_CONN & 0xF2 S5_UDP_MUX, optionally rejects 0x03)
 * - a TCP-only commercial SOCKS5 proxy (rejects both 0x03 and 0xF2 with repCode + immediate FIN)
 */
async function startMockSocks5Upstream({
    allow0x03 = false,
    allow0xF1 = true,
    allow0xF2 = true,
    rejectRepCode = 0x07,
    stunMappedIpv4 = '203.0.113.55'
} = {}) {
    const stats = {
        cmd01: 0,
        cmd03: 0,
        cmdF1: 0,
        cmdF2: 0,
        muxFramesReceived: [],
        f1Targets: [],
        f1Payloads: []
    };
    const sockets = new Set();

    const server = net.createServer((sock) => {
        sockets.add(sock);
        sock.on('close', () => sockets.delete(sock));
        sock.on('error', () => {});

        let stage = 'greeting';
        let buf = Buffer.alloc(0);
        let f1Target = null;

        sock.on('data', (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            while (true) {
                if (stage === 'greeting') {
                    if (buf.length < 2) return;
                    const nmethods = buf[1];
                    if (buf.length < 2 + nmethods) return;
                    buf = buf.subarray(2 + nmethods);
                    sock.write(Buffer.from([0x05, 0x00]));
                    stage = 'request';
                    continue;
                }
                if (stage === 'request') {
                    if (buf.length < 4) return;
                    const cmd = buf[1];
                    const atyp = buf[3];
                    let reqLen = 0;
                    let host = '';
                    let port = 0;
                    if (atyp === 0x01) {
                        if (buf.length < 10) return;
                        host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
                        port = buf.readUInt16BE(8);
                        reqLen = 10;
                    } else if (atyp === 0x03) {
                        if (buf.length < 5) return;
                        const dlen = buf[4];
                        if (buf.length < 5 + dlen + 2) return;
                        host = buf.subarray(5, 5 + dlen).toString('utf8');
                        port = buf.readUInt16BE(5 + dlen);
                        reqLen = 5 + dlen + 2;
                    } else if (atyp === 0x04) {
                        if (buf.length < 22) return;
                        host = '::1';
                        port = buf.readUInt16BE(20);
                        reqLen = 22;
                    } else {
                        sock.destroy();
                        return;
                    }
                    buf = buf.subarray(reqLen);

                    if (cmd === 0x03) {
                        stats.cmd03 += 1;
                        if (!allow0x03) {
                            sock.write(Buffer.from([0x05, rejectRepCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                            sock.end();
                            return;
                        }
                    } else if (cmd === 0xf2) {
                        stats.cmdF2 += 1;
                        if (!allow0xF2) {
                            sock.write(Buffer.from([0x05, rejectRepCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                            sock.end();
                            return;
                        }
                        sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                        stage = 'mux';
                        continue;
                    } else if (cmd === 0xf1) {
                        stats.cmdF1 += 1;
                        if (!allow0xF1) {
                            sock.write(Buffer.from([0x05, rejectRepCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                            sock.end();
                            return;
                        }
                        f1Target = { host, port };
                        stats.f1Targets.push(f1Target);
                        sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                        stage = 'f1';
                        continue;
                    } else if (cmd === 0x01) {
                        stats.cmd01 += 1;
                        sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                        stage = 'tcp';
                        return;
                    } else {
                        sock.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                        sock.end();
                        return;
                    }
                }
                if (stage === 'mux') {
                    if (buf.length < 2) return;
                    const flen = buf.readUInt16BE(0);
                    if (buf.length < 2 + flen) return;
                    const body = buf.subarray(2, 2 + flen);
                    buf = buf.subarray(2 + flen);
                    const parsed = parseMuxTargetAndPayload(body);
                    if (!parsed) continue;
                    stats.muxFramesReceived.push({
                        host: parsed.host,
                        port: parsed.port,
                        payload: Buffer.from(parsed.payload)
                    });

                    // Reply with STUN Binding Success Response if STUN Binding Request, otherwise echo payload
                    let replyPayload;
                    if (
                        parsed.payload.length >= 20 &&
                        parsed.payload.readUInt16BE(0) === 0x0001 &&
                        parsed.payload.readUInt32BE(4) === 0x2112a442 &&
                        stunMappedIpv4
                    ) {
                        replyPayload = buildStunXorMappedIpv4Response(parsed.payload.subarray(8, 20), stunMappedIpv4);
                    } else {
                        replyPayload = Buffer.concat([Buffer.from('echo:'), parsed.payload]);
                    }
                    const respBody = Buffer.concat([parsed.addrPortHeader, replyPayload]);
                    const respFrame = Buffer.allocUnsafe(2 + respBody.length);
                    respFrame.writeUInt16BE(respBody.length, 0);
                    respBody.copy(respFrame, 2);
                    sock.write(respFrame);
                    continue;
                }
                if (stage === 'f1') {
                    if (buf.length < 2) return;
                    const plen = buf.readUInt16BE(0);
                    if (buf.length < 2 + plen) return;
                    const payload = Buffer.from(buf.subarray(2, 2 + plen));
                    buf = buf.subarray(2 + plen);
                    stats.f1Payloads.push(payload);
                    const echoed = Buffer.concat([Buffer.from('f1:'), payload]);
                    const resp = Buffer.allocUnsafe(2 + echoed.length);
                    resp.writeUInt16BE(echoed.length, 0);
                    echoed.copy(resp, 2);
                    sock.write(resp);
                    continue;
                }
                return;
            }
        });
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    return {
        port,
        stats,
        close: async () => {
            for (const s of sockets) {
                try { s.destroy(); } catch {}
            }
            await new Promise((resolve) => server.close(resolve));
        }
    };
}

async function openSocks5UdpAssociateClient(relayPort) {
    const ctrl = net.createConnection({ host: '127.0.0.1', port: relayPort, noDelay: true });
    const udpPort = await new Promise((resolve, reject) => {
        let stage = 0;
        let rx = Buffer.alloc(0);
        const timer = setTimeout(() => reject(new Error('UDP ASSOCIATE handshake timed out')), 3000);
        ctrl.on('error', (err) => {
            clearTimeout(timer);
            reject(err);
        });
        ctrl.on('connect', () => {
            ctrl.write(Buffer.from([0x05, 0x01, 0x00]));
        });
        ctrl.on('data', (chunk) => {
            rx = Buffer.concat([rx, chunk]);
            if (stage === 0) {
                if (rx.length < 2) return;
                assert.equal(rx[0], 0x05);
                assert.equal(rx[1], 0x00);
                rx = rx.subarray(2);
                stage = 1;
                ctrl.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            }
            if (stage === 1) {
                if (rx.length < 10) return;
                clearTimeout(timer);
                if (rx[1] !== 0x00) {
                    const err = new Error(`UDP ASSOCIATE rejected with rep=${rx[1]}`);
                    err.repCode = rx[1];
                    reject(err);
                    return;
                }
                resolve(rx.readUInt16BE(8));
            }
        });
    });

    const udp = dgram.createSocket('udp4');
    await new Promise((resolve) => udp.bind(0, '127.0.0.1', resolve));
    return {
        ctrl,
        udp,
        udpPort,
        close: () => {
            try { udp.close(); } catch {}
            try { ctrl.destroy(); } catch {}
        }
    };
}

test('proxy-relay 0xF2 UDP-over-TCP mode, automatic 0x03 -> 0xF2 fallback, and per-target/per-packet RFC1918/loopback firewall', async () => {
    const upstream = await startMockSocks5Upstream({
        allow0x03: false,
        allow0xF1: true,
        allow0xF2: true,
        rejectRepCode: 0x07
    });

    const anomalies = [];
    const relay = await startLocalProxyRelay(
        { kind: 'socks5', host: '127.0.0.1', port: upstream.port },
        {
            udpMode: 'socks5-udp',
            tcp2udpFallback: true,
            blockPrivateTargets: true,
            onAnomaly: (ev) => anomalies.push(ev)
        }
    );

    try {
        // 1. First client sends standard RFC 1928 0x03 UDP ASSOCIATE:
        //    Upstream rejects 0x03 (rep=7 + immediate FIN), relay transparently falls back to 0xF2 UDP-over-TCP!
        const sess1 = await openSocks5UdpAssociateClient(relay.port);
        try {
            // Send blocked private RFC1918 packet (192.168.1.25:53) first -> must be dropped before upstream
            const blockedPkt = Buffer.concat([
                Buffer.from([0x00, 0x00, 0x00, 0x01, 192, 168, 1, 25, 0x00, 0x35]),
                Buffer.from('leak-attempt')
            ]);
            sess1.udp.send(blockedPkt, sess1.udpPort, '127.0.0.1');

            // Send public UDP packet (8.8.8.8:5353) -> must tunnel over 0xF2 TCP and return echoed UDP datagram
            const pubPkt = Buffer.concat([
                Buffer.from([0x00, 0x00, 0x00, 0x01, 8, 8, 8, 8, (5353 >> 8) & 0xff, 5353 & 0xff]),
                Buffer.from('hello-mux')
            ]);
            const replyPkt = await new Promise((resolve, reject) => {
                const t = setTimeout(() => reject(new Error('Timed out waiting for 0xF2 UDP reply')), 3000);
                sess1.udp.once('message', (msg) => {
                    clearTimeout(t);
                    resolve(msg);
                });
                sess1.udp.send(pubPkt, sess1.udpPort, '127.0.0.1');
            });

            // Reply must carry valid RFC 1928 3-byte RSV/FRAG header + ATYP=0x01 8.8.8.8:5353 + payload
            assert.deepEqual([...replyPkt.subarray(0, 4)], [0x00, 0x00, 0x00, 0x01]);
            assert.equal(replyPkt.subarray(10).toString('utf8'), 'echo:hello-mux');

            // Upstream must NEVER have received the 192.168.1.25 packet
            assert.equal(upstream.stats.muxFramesReceived.length, 1);
            assert.equal(upstream.stats.muxFramesReceived[0].host, '8.8.8.8');
            assert.equal(upstream.stats.cmd03, 1);
            assert.equal(upstream.stats.cmdF2, 1);
            assert.equal(anomalies.length, 0, 'Successful 0x03 -> 0xF2 fallback must not emit net-anomaly');
        } finally {
            sess1.close();
        }

        // 2. Second 0x03 session reuses cached rawUdpRejected capability and goes straight to 0xF2 (cmd03 stays 1)
        const sess2 = await openSocks5UdpAssociateClient(relay.port);
        try {
            assert.equal(upstream.stats.cmd03, 1, 'Cached rawUdpRejected must skip redundant 0x03 round-trip');
            assert.equal(upstream.stats.cmdF2, 2);
        } finally {
            sess2.close();
        }

        // 3. Native 0xF1 (S5_UDP_CONN) enforces target firewall (blocks 127.0.0.1 with rep=0x02, forwards public 1.1.1.1)
        const blockedF1Rep = await new Promise((resolve, reject) => {
            const s = net.createConnection({ host: '127.0.0.1', port: relay.port, noDelay: true });
            let stage = 0;
            let rx = Buffer.alloc(0);
            s.on('error', reject);
            s.on('connect', () => s.write(Buffer.from([0x05, 0x01, 0x00])));
            s.on('data', (c) => {
                rx = Buffer.concat([rx, c]);
                if (stage === 0 && rx.length >= 2) {
                    rx = rx.subarray(2);
                    stage = 1;
                    s.write(Buffer.from([0x05, 0xf1, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50]));
                }
                if (stage === 1 && rx.length >= 10) {
                    const rep = rx[1];
                    s.destroy();
                    resolve(rep);
                }
            });
        });
        assert.equal(blockedF1Rep, 0x02, '0xF1 to loopback must fail closed with rep=0x02');
        assert.equal(upstream.stats.cmdF1, 0, 'Blocked 0xF1 target must never reach upstream');

        const f1Echo = await new Promise((resolve, reject) => {
            const s = net.createConnection({ host: '127.0.0.1', port: relay.port, noDelay: true });
            let stage = 0;
            let rx = Buffer.alloc(0);
            s.on('error', reject);
            s.on('connect', () => s.write(Buffer.from([0x05, 0x01, 0x00])));
            s.on('data', (c) => {
                rx = Buffer.concat([rx, c]);
                if (stage === 0 && rx.length >= 2) {
                    rx = rx.subarray(2);
                    stage = 1;
                    s.write(Buffer.from([0x05, 0xf1, 0x00, 0x01, 1, 1, 1, 1, 0x11, 0x5c]));
                }
                if (stage === 1 && rx.length >= 10) {
                    assert.equal(rx[1], 0x00);
                    rx = rx.subarray(10);
                    stage = 2;
                    const body = Buffer.from('quic-ping');
                    const frame = Buffer.allocUnsafe(2 + body.length);
                    frame.writeUInt16BE(body.length, 0);
                    body.copy(frame, 2);
                    s.write(frame);
                }
                if (stage === 2 && rx.length >= 2) {
                    const plen = rx.readUInt16BE(0);
                    if (rx.length >= 2 + plen) {
                        const out = rx.subarray(2, 2 + plen).toString('utf8');
                        s.destroy();
                        resolve(out);
                    }
                }
            });
        });
        assert.equal(f1Echo, 'f1:quic-ping');
        assert.equal(upstream.stats.cmdF1, 1);
    } finally {
        await relay.close();
        await upstream.close();
    }
});

test('netd-bridge startTcp2UdpBridge translates xfrpc-ios 0xF2 frames (no 3-byte RSV/FRAG) <-> RFC 1928 UDP datagrams', async () => {
    const udpEchoServer = dgram.createSocket('udp4');
    let receivedRfc1928Packet = null;
    udpEchoServer.on('message', (msg, rinfo) => {
        receivedRfc1928Packet = Buffer.from(msg);
        // Reply with RFC 1928 3-byte RSV/FRAG header + ATYP=0x01 9.9.9.9:53 + payload
        const resp = Buffer.concat([
            msg.subarray(0, 10),
            Buffer.from('bridge-ok')
        ]);
        udpEchoServer.send(resp, rinfo.port, rinfo.address);
    });
    await new Promise((resolve) => udpEchoServer.bind(0, '127.0.0.1', resolve));
    const echoUdpPort = udpEchoServer.address().port;

    // Minimal SOCKS5 server handling 0x03 UDP ASSOCIATE pointing to echoUdpPort
    const socksServer = net.createServer((sock) => {
        let stage = 0;
        let rx = Buffer.alloc(0);
        sock.on('error', () => {});
        sock.on('data', (c) => {
            rx = Buffer.concat([rx, c]);
            if (stage === 0 && rx.length >= 3) {
                rx = rx.subarray(3);
                stage = 1;
                sock.write(Buffer.from([0x05, 0x00]));
            }
            if (stage === 1 && rx.length >= 10) {
                rx = rx.subarray(10);
                stage = 2;
                const rep = Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                rep.writeUInt16BE(echoUdpPort, 8);
                sock.write(rep);
            }
        });
    });
    await new Promise((resolve) => socksServer.listen(0, '127.0.0.1', resolve));
    const socksPort = socksServer.address().port;

    const bridge = await startTcp2UdpBridge('127.0.0.1', socksPort);
    try {
        const muxReplyBody = await new Promise((resolve, reject) => {
            const client = net.createConnection({ host: '127.0.0.1', port: bridge.port, noDelay: true });
            let stage = 0;
            let rx = Buffer.alloc(0);
            const timer = setTimeout(() => reject(new Error('startTcp2UdpBridge 0xF2 timeout')), 3000);
            client.on('error', (err) => {
                clearTimeout(timer);
                reject(err);
            });
            client.on('connect', () => client.write(Buffer.from([0x05, 0x01, 0x00])));
            client.on('data', (c) => {
                rx = Buffer.concat([rx, c]);
                if (stage === 0 && rx.length >= 2) {
                    rx = rx.subarray(2);
                    stage = 1;
                    client.write(Buffer.from([0x05, 0xf2, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                }
                if (stage === 1 && rx.length >= 10) {
                    assert.equal(rx[1], 0x00);
                    rx = rx.subarray(10);
                    stage = 2;
                    // Send xfrpc-ios 0xF2 frame: [LEN_BE16][ATYP=0x01][9.9.9.9][0x0035]['ping'] (NO 0x00,0x00,0x00 prefix)
                    const muxBody = Buffer.concat([
                        Buffer.from([0x01, 9, 9, 9, 9, 0x00, 0x35]),
                        Buffer.from('ping')
                    ]);
                    const frame = Buffer.allocUnsafe(2 + muxBody.length);
                    frame.writeUInt16BE(muxBody.length, 0);
                    muxBody.copy(frame, 2);
                    client.write(frame);
                }
                if (stage === 2 && rx.length >= 2) {
                    const flen = rx.readUInt16BE(0);
                    if (rx.length >= 2 + flen) {
                        clearTimeout(timer);
                        const body = Buffer.from(rx.subarray(2, 2 + flen));
                        client.destroy();
                        resolve(body);
                    }
                }
            });
        });

        // Uplink UDP datagram received by RFC 1928 UDP relay must have [0,0,0] prepended
        assert.ok(receivedRfc1928Packet);
        assert.deepEqual([...receivedRfc1928Packet.subarray(0, 4)], [0x00, 0x00, 0x00, 0x01]);
        assert.equal(receivedRfc1928Packet.subarray(10).toString('utf8'), 'ping');

        // Downlink 0xF2 frame received by TCP client must have [0,0,0] stripped (starts directly with ATYP=0x01)
        assert.equal(muxReplyBody[0], 0x01);
        assert.deepEqual([...muxReplyBody.subarray(1, 5)], [9, 9, 9, 9]);
        assert.equal(muxReplyBody.subarray(7).toString('utf8'), 'bridge-ok');
    } finally {
        await bridge.close();
        await new Promise((resolve) => socksServer.close(resolve));
        await new Promise((resolve) => udpEchoServer.close(resolve));
    }
});

test('resolveEffectiveNetworkConfigForProxy auto-switches socks5-udp -> udp-over-tcp on 0xF2 STUN match and auto-downgrades TCP-only or mismatched proxies to block-udp', async () => {
    hooks.socks5UdpStunCache.clear();

    // Case A: Upstream rejects 0x03 (rep=7) + supports 0xF2 with matching STUN exit IP -> auto-switches to udp-over-tcp
    const muxCapableUpstream = await startMockSocks5Upstream({
        allow0x03: false,
        allow0xF2: true,
        rejectRepCode: 0x07,
        stunMappedIpv4: '203.0.113.55'
    });
    try {
        const switched = await resolveEffectiveNetworkConfigForProxy(
            {
                kind: 'socks5',
                host: '127.0.0.1',
                port: muxCapableUpstream.port,
                last_ip: '203.0.113.55',
                last_country: 'US'
            },
            { udp_mode: 'socks5-udp', tcp2udp_enable: true }
        );
        assert.equal(switched.udp_mode, 'udp-over-tcp');
    } finally {
        await muxCapableUpstream.close();
    }

    // Case B: Upstream supports 0xF2 but STUN exit IP mismatches verified TCP exit IP -> auto-downgrades to block-udp
    const mismatchUpstream = await startMockSocks5Upstream({
        allow0x03: false,
        allow0xF2: true,
        rejectRepCode: 0x07,
        stunMappedIpv4: '198.51.100.99'
    });
    try {
        const downgradedMismatch = await resolveEffectiveNetworkConfigForProxy(
            {
                kind: 'socks5',
                host: '127.0.0.1',
                port: mismatchUpstream.port,
                last_ip: '203.0.113.55',
                last_country: 'US'
            },
            { udp_mode: 'socks5-udp', tcp2udp_enable: true }
        );
        assert.equal(downgradedMismatch.udp_mode, 'block-udp');
    } finally {
        await mismatchUpstream.close();
    }

    // Case C: Commercial TCP-only SOCKS5 proxy rejects BOTH 0x03 and 0xF2 (rep=1 + immediate FIN) -> auto-downgrades to block-udp
    const tcpOnlyUpstream = await startMockSocks5Upstream({
        allow0x03: false,
        allow0xF2: false,
        rejectRepCode: 0x01
    });
    try {
        const downgradedTcpOnly = await resolveEffectiveNetworkConfigForProxy(
            {
                kind: 'socks5',
                host: '127.0.0.1',
                port: tcpOnlyUpstream.port,
                last_ip: '133.169.2.154',
                last_country: 'JP'
            },
            { udp_mode: 'socks5-udp', tcp2udp_enable: true }
        );
        assert.equal(downgradedTcpOnly.udp_mode, 'block-udp');
    } finally {
        await tcpOnlyUpstream.close();
    }
});

test('Firefox 159 Standard ETP self-consistency & telemetry classification suppress benign ETP blocks and UDP-unsupported noise while alerting on genuine failures', () => {
    // 1. classifyNetAnomaly treats SOCKS5 UDP ASSOCIATE unsupported as benign noise, but TCP CONNECT failures as error
    const udpNoise = classifyNetAnomaly({
        stage: 'udp_associate',
        reason: 'upstream_udp_unsupported',
        targetHost: '0.0.0.0',
        targetPort: 0,
        repCode: 1,
        error: 'SOCKS5 upstream UDP ASSOCIATE rejected (rep=1)'
    });
    assert.equal(udpNoise.severity, 'noise');
    assert.equal(udpNoise.classification, 'udp_associate_unsupported');
    assert.equal(udpNoise.suppressAlert, true);

    const tcpError = classifyNetAnomaly({
        stage: 'connect',
        reason: 'upstream_socks_rejected',
        targetHost: 'claude.ai',
        targetPort: 443,
        repCode: 1,
        error: 'SOCKS5 upstream CONNECT rejected (rep=1)'
    });
    assert.equal(tcpError.severity, 'error');
    assert.equal(tcpError.suppressAlert, false);

    // 2. ProfileTelemetryObserver suppresses stock Firefox ETP content-blocking on general 3rd-party trackers,
    //    while surfacing unexpected ETP blocks on critical payment/KYC anti-fraud hosts (e.g. m.stripe.network)
    const emitted = [];
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-etp-1',
        profileName: 'claude-jp',
        emitEvent: (ev) => emitted.push(ev)
    });

    const page = Object.assign(new EventEmitter(), {
        url: () => 'https://claude.ai/upgrade',
        isClosed: () => false
    });
    const ctx = Object.assign(new EventEmitter(), {
        pages: () => [page]
    });
    observer.attachPwContext(ctx);

    for (const etpCode of [
        'NS_ERROR_FINGERPRINTING_URI',
        'NS_ERROR_TRACKING_URI',
        'NS_ERROR_CRYPTOMINING_URI',
        'NS_ERROR_SOCIALTRACKING_URI'
    ]) {
        page.emit('requestfailed', {
            url: () => 'https://fp-tracker.example.net/probe.js#secret=tok_123',
            method: () => 'GET',
            resourceType: () => 'document',
            isNavigationRequest: () => true,
            failure: () => ({ errorText: etpCode })
        });
    }

    assert.equal(emitted.length, 0, 'Stock Firefox ETP content-blocking on non-payment 3rd-party trackers must NOT emit error alerts');
    assert.equal(observer.getAnomalyCounts().browserNetErrors, 0);
    const recentAfterEtp = observer.getRecentBuffers().recentBrowserNetErrors;
    assert.equal(recentAfterEtp.length, 4);
    assert.equal(recentAfterEtp[0].level, 'info');
    assert.equal(recentAfterEtp[0].errorCategory, 'etp_content_blocking');
    assert.equal(recentAfterEtp[0].url.includes('tok_123'), false, 'Fragment secrets must still be stripped');

    // If a critical payment/KYC anti-fraud frame (m.stripe.network) is ever blocked by ETP, it MUST surface as a warning!
    page.emit('requestfailed', {
        url: () => 'https://m.stripe.network/inner.html#secret=tok_123',
        method: () => 'GET',
        resourceType: () => 'document',
        isNavigationRequest: () => true,
        failure: () => ({ errorText: 'NS_ERROR_FINGERPRINTING_URI' })
    });
    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].level, 'warn');
    assert.equal(emitted[0].context.errorCategory, 'etp_antifraud_blocked');
    assert.equal(emitted[0].context.url.includes('tok_123'), false);

    // Genuine document proxy/network failure MUST still emit level='error' alert!
    page.emit('requestfailed', {
        url: () => 'https://claude.ai/api/organizations',
        method: () => 'GET',
        resourceType: () => 'document',
        isNavigationRequest: () => true,
        failure: () => ({ errorText: 'NS_ERROR_PROXY_CONNECTION_REFUSED' })
    });
    assert.equal(emitted.length, 2);
    assert.equal(emitted[1].level, 'error');
    assert.equal(emitted[1].category, 'browser-net-error');
    assert.equal(observer.getAnomalyCounts().browserNetErrors, 2);

    // Account ban / checkout fraud-reject / Persona KYC HTTP 403 signals carry 'account_risk_or_kyc_gate'
    page.emit('response', {
        status: () => 403,
        url: () => 'https://claude.ai/api/organizations/cc92bcae/subscription/checkout_session/cs_1/approve?token=tok_secret',
        request: () => ({ method: () => 'POST', resourceType: () => 'fetch' })
    });
    assert.equal(emitted.length, 3);
    assert.equal(emitted[2].level, 'error');
    assert.equal(emitted[2].context.errorCategory, 'account_risk_or_kyc_gate');
    assert.equal(emitted[2].context.url.includes('tok_secret'), false);

    observer.detach();
});

test('macOS headed 1440x900 (mac-mba13-m1-8c-16g) window geometry reserves >=48px outerHeight headroom and aligns Standard ETP bounceTrackingProtection.mode=0', async () => {
    const mbaPreset = hooks.findPreset('mac-mba13-m1-8c-16g');
    assert.ok(mbaPreset, 'Expected mac-mba13-m1-8c-16g preset');
    assert.equal(mbaPreset.screen.width, 1440);
    assert.equal(mbaPreset.screen.height, 900);

    const profile = {
        id: 'geom-mba13-headed',
        name: 'MBA13Headed',
        persona_id: mbaPreset.presetId,
        fp_seed: 987654
    };
    const geoLocale = hooks.resolveProfileGeoAndLocale(profile, mbaPreset, null);
    const bundle = await hooks.buildCamoufoxLaunchBundle({
        profile,
        preset: mbaPreset,
        proxy: null,
        relay: null,
        executablePath: '/nonexistent/firefox',
        browserMajor: '159',
        browserKind: 'firefox',
        geoLocale,
        headless: false,
        cloudMode: false
    });

    // 1. Standard ETP parity + Stripe Radar / Persona KYC URLClassifier MatchPattern exemption
    assert.equal(bundle.firefoxUserPrefs['privacy.bounceTrackingProtection.mode'], 0);
    assert.notEqual(bundle.firefoxUserPrefs['privacy.trackingprotection.fingerprinting.enabled'], false);
    assert.match(
        String(bundle.firefoxUserPrefs['urlclassifier.features.fingerprinting.skipURLs'] || ''),
        /\*:\/\/\*\.stripe\.network\/\*/
    );
    assert.match(
        String(bundle.firefoxUserPrefs['urlclassifier.features.fingerprinting.annotate.skipURLs'] || ''),
        /\*:\/\/\*\.stripe\.network\/\*/
    );

    // 2. Geometry headroom on 1440x900 MBA13: availHeight = 824, outerHeight <= 776, innerHeight + 124 <= 824
    const { screen, window: win } = bundle.geometry;
    assert.equal(screen.width, 1440);
    assert.equal(screen.height, 900);
    assert.equal(screen.availHeight, 824);
    assert.ok(
        win.outerHeight <= screen.availHeight - 48,
        `Expected headed outerHeight (${win.outerHeight}) <= availHeight - 48 (${screen.availHeight - 48})`
    );
    assert.ok(
        win.outerHeight - win.innerHeight >= 86,
        `Expected chrome delta (${win.outerHeight - win.innerHeight}) >= 86px`
    );
    assert.ok(
        win.innerHeight + 124 <= screen.availHeight,
        `Even with 124px live macOS tabs+navbar+bookmarks chrome, innerHeight + 124 (${win.innerHeight + 124}) must stay <= availHeight (${screen.availHeight})`
    );
});

test('vpn1 remaining telemetry gaps: IPv6 rep=4 probe noise, all 18 real self-audit check titles -> 14 non-null vectors, and evaluateIpAdoption ipScore/ipVerdict mapping', async () => {
    // 1. IPv6 probe rep=4 (host_unreachable) on brunhild.challenges.cloudflare.com & IPv6 literal
    const cfIpv6Probe = classifyNetAnomaly({
        stage: 'connect',
        reason: 'socks5_host_unreachable',
        targetHost: 'brunhild.challenges.cloudflare.com',
        targetPort: 443,
        repCode: 4
    });
    assert.equal(cfIpv6Probe.expectedIpv6Probe, true);
    assert.equal(cfIpv6Probe.severity, 'noise');
    assert.equal(cfIpv6Probe.suppressAlert, true);
    assert.equal(cfIpv6Probe.isCriticalDomain, false);

    const literalIpv6Probe = classifyNetAnomaly({
        stage: 'connect',
        reason: 'socks5_host_unreachable',
        targetHost: '2606:4700:0:0:0:0:6812:1192',
        targetPort: 443,
        repCode: 4
    });
    assert.equal(literalIpv6Probe.expectedIpv6Probe, true);
    assert.equal(literalIpv6Probe.severity, 'noise');
    assert.equal(literalIpv6Probe.suppressAlert, true);

    // 2. All 18 real browser-branding.mjs check titles resolve 14/14 non-null vectors (including browserEngine & webdriverHidden)
    const real18Titles = [
        '1. 内核·UA·appVersion 隔离',
        '2. WebIDL 原型链完整性',
        '3. CPU 逻辑核心隔离',
        '4. WebGL & WebGPU 硬件隔离',
        '5. 屏幕几何·DPR·媒体查询',
        '6. Intl 时区与系统时钟对齐',
        '7. 语言区域链与 Intl 对齐',
        '8. Worker 跨线程一致性',
        '9. 动态 iframe 沙箱一致性',
        '10. Canvas 2D · WebGL 像素与浮点指纹',
        '11. AudioContext 与语音库隔离',
        '12. 跨系统与宿主机字体隔离',
        '13. WebRTC 局域网 IP 防泄漏',
        '14. WebIDL 构造器与权限状态',
        '15. 摄像头与媒体设备伪装',
        '16. 隐私外设与音频延迟一致性',
        '17. 硬件 SKU 与跨维硬件自洽',
        '18. Gecko 引擎面·时钟栈与环境自洽'
    ];
    const allPassAudit = hooks.summarizeFingerprintAndVpnAudit({
        passedCount: 18,
        totalCount: 18,
        allPassed: true,
        failedChecks: [],
        checks: real18Titles.map((name) => ({ name, ok: true, detail: 'ok' }))
    }, { proxyBound: true, activeEngine: 'xfrpc-netd', observedExitIp: '149.119.186.14', exitIpVerified: true });
    assert.equal(allPassAudit.status, 'pass');
    for (const [key, val] of Object.entries(allPassAudit.vectors)) {
        assert.equal(val, true, `Expected vector ${key} === true for real 18-check titles, got ${val}`);
    }

    // Secondary check failure (#11 AudioContext fails while #10 Canvas passes) must NOT be masked by #10!
    const audioFailChecks = real18Titles.map((name) => ({
        name,
        ok: !name.startsWith('11.')
    }));
    const audioFailAudit = hooks.summarizeFingerprintAndVpnAudit({
        passedCount: 17,
        totalCount: 18,
        allPassed: false,
        failedChecks: [{ name: '11. AudioContext 与语音库隔离', detail: 'voice leak' }],
        checks: audioFailChecks
    }, {});
    assert.equal(audioFailAudit.vectors.canvasAudio, false);

    // 3. buildVpnEffectiveTelemetrySnapshot maps evaluateIpAdoption() overallScore/recommendation/flags and warns on rejected datacenter IP
    const dcRejectSnap = hooks.buildVpnEffectiveTelemetrySnapshot({
        profile: { id: 'us-test' },
        preset: { presetId: 'mac-mbp16-m4-max-16c-128g', os: 'macos' },
        proxy: { kind: 'socks5', host: '149.119.186.14', port: 1080, last_ip: '149.119.186.14', last_country: 'US', last_timezone: 'America/Chicago' },
        relay: { engine: 'xfrpc-netd', port: 53100, fallbackFromNetd: false },
        launchBundle: { firefoxUserPrefs: { 'network.proxy.failover_direct': false, 'network.proxy.socks_remote_dns': true } },
        geoLocale: { country: 'US', timezone: 'America/Chicago' },
        ipReputation: {
            schemaVersion: 2,
            ip: '149.119.186.14',
            overallScore: 22,
            riskScore: 78,
            grade: 'D',
            recommendation: 'reject',
            shortReasonEn: 'Datacenter · Fraud 78',
            flags: { isDatacenter: true, isResidential: false, isBlacklisted: false }
        },
        ipv4OnlyProxy: true
    });
    assert.equal(dcRejectSnap.level, 'warn', 'Rejected high-risk datacenter IP must elevate vpn-effective telemetry level to warn');
    assert.equal(dcRejectSnap.context.ipScore, 22);
    assert.equal(dcRejectSnap.context.ipRiskScore, 78);
    assert.equal(dcRejectSnap.context.ipVerdict, 'reject');
    assert.equal(dcRejectSnap.context.ipGrade, 'D');
    assert.equal(dcRejectSnap.context.ipDatacenter, true);
    assert.equal(dcRejectSnap.context.ipResidential, false);
});

test('vpn1 telemetry PII & checkout token sanitization: masks profileName emails and cs_live_/sk_live_ tokens in URLs/text', () => {
    // 1. Profile names containing raw or prefixed emails must be masked to [email]
    assert.equal(hooks.sanitizeTelemetryProfileName('jlzefspaft815@gmail.com'), '[email]');
    assert.equal(hooks.sanitizeTelemetryProfileName('14  muoykea64@gmail.com'), '14 [email]');
    assert.equal(hooks.sanitizeTelemetryProfileName('美国测试'), '美国测试');

    // 2. Stripe live/test checkout session IDs in URL paths must be masked while keeping risk classification intact
    const checkoutUrl = 'https://claude.ai/api/organizations/cc92bcae-db2e-4dff-9fa6-e93931d029fe/subscription/checkout_session/cs_live_a0MoeVPaAxgedbRGHKnfPcVTC25PTLoWLFBavqkm6n3TuCtLrh2eT7SUoP/approve?token=secret123';
    const cleaned = sanitizeTelemetryUrl(checkoutUrl);
    assert.equal(cleaned.sanitized.includes('cs_live_'), false, `cs_live_ leaked in sanitized URL: ${cleaned.sanitized}`);
    assert.equal(cleaned.pathname.includes('cs_live_'), false, `cs_live_ leaked in pathname: ${cleaned.pathname}`);
    assert.equal(cleaned.pathname.includes('/subscription/checkout_session/[redacted]/approve'), true);
    assert.equal(cleaned.sanitized.includes('secret123'), false);

    // Observer http_error on masked checkout URL must still classify as account_risk_or_kyc_gate
    const emitted = [];
    const obs = createProfileTelemetryObserver({
        profileId: 'us-test',
        profileName: 'jlzefspaft815@gmail.com',
        emitEvent: (ev) => emitted.push(ev)
    });
    const fakePage = new EventEmitter();
    fakePage.url = () => 'https://claude.ai/upgrade';
    const fakeCtx = new EventEmitter();
    fakeCtx.pages = () => [fakePage];
    obs.attachPwContext(fakeCtx);
    fakePage.emit('response', {
        url: () => checkoutUrl,
        status: () => 403,
        statusText: () => 'Forbidden',
        request: () => ({
            url: () => checkoutUrl,
            method: () => 'POST',
            resourceType: () => 'fetch'
        })
    });
    assert.equal(emitted.length, 1);
    assert.equal(emitted[0].level, 'error');
    assert.equal(emitted[0].context.errorCategory, 'account_risk_or_kyc_gate');
    assert.equal(emitted[0].context.profileName, '[email]');
    assert.equal(JSON.stringify(emitted[0]).includes('cs_live_'), false);
    assert.equal(JSON.stringify(emitted[0]).includes('jlzefspaft815@gmail.com'), false);

    // 3. Payment / webhook / intent tokens in free-form telemetry text
    const rawText = 'Checkout cs_test_b1NpfWQbByhfecSHILogQdWUD36QUMpXMGCbwrlm7o4UvDuMsi3fU8TVpQ failed with pi_3QAbcd1234567890_secret_XYZ9876543210abc and whsec_1234567890abcdefABCDEF';
    const safeText = sanitizeTelemetryText(rawText, 400);
    assert.equal(safeText.includes('cs_test_'), false);
    assert.equal(safeText.includes('_secret_'), false);
    assert.equal(safeText.includes('whsec_'), false);
});
