// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded Chaos Test Suite for vpn1 Telemetry & Fingerprint Audit Fixes:
//   1. xfrpc-ios 0xF1/0xF2 UDP-over-TCP framing, TCP fragmentation/coalescing & loopback/RFC1918 firewall
//   2. startTcp2UdpBridge random chunking, malformed 0xF2 frame resilience & clean socket teardown
//   3. probeSocks5UdpStunExitIpv4 & resolveEffectiveNetworkConfigForProxy fault-injection + live hot-swap
//   4. Passive browser telemetry storm, stock ETP content-blocking, rate-limit & zero-PII redaction
//   5. Cross-preset headed/headless/cloud window geometry headroom & Standard ETP self-consistency
// 100% self-contained on 127.0.0.1 loopback (zero external internet access).

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 0. Strict State/Profile Isolation BEFORE importing ../fingerprint/desktop/server.mjs
// ---------------------------------------------------------------------------
const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-vpn1-chaos-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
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

const {
    createProfileTelemetryObserver
} = await import('../fingerprint/desktop/browser-telemetry.mjs');
const {
    startLocalProxyRelay,
    classifyPrivateOrLoopbackHost
} = await import('../fingerprint/desktop/proxy-relay.mjs');
const {
    startTcp2UdpBridge
} = await import('../fingerprint/desktop/netd-bridge.mjs');
const serverMod = await import('../fingerprint/desktop/server.mjs');
const {
    resolveEffectiveNetworkConfigForProxy,
    __serverTestHooks: hooks
} = serverMod;

// ---------------------------------------------------------------------------
// 1. Deterministic Seeded PRNG (CHAOS_SEED, default 20261216) & Global Guards
// ---------------------------------------------------------------------------
const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261216;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261216;
})();

function createRng(seed) {
    let a = (seed >>> 0) || 1;
    return () => {
        a = (a + 0x6D2B79F5) >>> 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function randInt(rng, min, max) {
    return min + Math.floor(rng() * (max - min + 1));
}

function pick(rng, list) {
    return list[Math.floor(rng() * list.length)];
}

const unhandledRejections = [];
const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
};
process.on('unhandledRejection', onUnhandledRejection);

const globalCleanups = new Set();
function trackCleanup(fn) {
    globalCleanups.add(fn);
    return fn;
}

test.after(async () => {
    for (const fn of [...globalCleanups]) {
        globalCleanups.delete(fn);
        try {
            await fn();
        } catch {
            // best-effort cleanup
        }
    }
    process.off('unhandledRejection', onUnhandledRejection);
    try {
        hooks.flushPendingStateSync();
    } catch {
        // ignore
    }
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
        // ignore
    }
});

// ---------------------------------------------------------------------------
// 2. Wire-Protocol Encoding / Decoding & Random Chunk Writer Helpers
// ---------------------------------------------------------------------------
function encodeSocks5AddrPort(atyp, host, port) {
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(port & 0xffff, 0);
    if (atyp === 0x01) {
        const octets = host.split('.').map((x) => Number.parseInt(x, 10) & 0xff);
        assert.equal(octets.length, 4, `Invalid IPv4: ${host}`);
        return Buffer.concat([Buffer.from([0x01, ...octets]), portBuf]);
    }
    if (atyp === 0x03) {
        const dom = Buffer.from(host, 'utf8');
        return Buffer.concat([Buffer.from([0x03, dom.length]), dom, portBuf]);
    }
    if (atyp === 0x04) {
        let norm = host.replace(/^\[|\]$/g, '');
        const lastColon = norm.lastIndexOf(':');
        if (lastColon !== -1 && norm.slice(lastColon + 1).includes('.')) {
            const v4 = norm.slice(lastColon + 1).split('.').map((n) => Number.parseInt(n, 10) & 0xff);
            const hi = ((v4[0] << 8) | v4[1]).toString(16);
            const lo = ((v4[2] << 8) | v4[3]).toString(16);
            norm = `${norm.slice(0, lastColon)}:${hi}:${lo}`;
        }
        const halves = norm.split('::');
        const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
        const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
        const fill = halves.length === 2 ? 8 - left.length - right.length : 0;
        const words = (halves.length === 2 ? [...left, ...Array(fill).fill('0'), ...right] : left)
            .map((w) => Number.parseInt(w, 16) & 0xffff);
        assert.equal(words.length, 8, `Invalid IPv6: ${host}`);
        const addrBuf = Buffer.alloc(16);
        for (let i = 0; i < 8; i += 1) addrBuf.writeUInt16BE(words[i], i * 2);
        return Buffer.concat([Buffer.from([0x04]), addrBuf, portBuf]);
    }
    throw new Error(`Unsupported ATYP: ${atyp}`);
}

function decodeMuxBody(body) {
    if (!Buffer.isBuffer(body) || body.length < 7) return null;
    const atyp = body[0];
    let host = '';
    let off = 1;
    if (atyp === 0x01) {
        if (body.length < off + 6) return null;
        host = `${body[1]}.${body[2]}.${body[3]}.${body[4]}`;
        off += 4;
    } else if (atyp === 0x03) {
        const dlen = body[1];
        off += 1;
        if (body.length < off + dlen + 2) return null;
        host = body.subarray(off, off + dlen).toString('utf8');
        off += dlen;
    } else if (atyp === 0x04) {
        if (body.length < off + 18) return null;
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(body.readUInt16BE(off + i).toString(16));
        host = parts.join(':');
        off += 16;
    } else {
        return null;
    }
    const port = body.readUInt16BE(off);
    off += 2;
    return {
        atyp,
        host,
        port,
        addrPortHeader: body.subarray(0, off),
        payload: body.subarray(off)
    };
}

function buildMuxFrame(atyp, host, port, payloadBuf) {
    const body = Buffer.concat([encodeSocks5AddrPort(atyp, host, port), payloadBuf]);
    const frame = Buffer.allocUnsafe(2 + body.length);
    frame.writeUInt16BE(body.length, 0);
    body.copy(frame, 2);
    return frame;
}

function buildRfc1928UdpPacket(atyp, host, port, payloadBuf) {
    return Buffer.concat([
        Buffer.from([0x00, 0x00, 0x00]),
        encodeSocks5AddrPort(atyp, host, port),
        payloadBuf
    ]);
}

function buildStunXorMappedIpv4Response(txId, ipv4) {
    const octets = ipv4.split('.').map((x) => Number.parseInt(x, 10) & 0xff);
    const attr = Buffer.alloc(12);
    attr.writeUInt16BE(0x0020, 0); // XOR-MAPPED-ADDRESS
    attr.writeUInt16BE(8, 2);
    attr[4] = 0x00;
    attr[5] = 0x01; // IPv4
    attr.writeUInt16BE(19302 ^ 0x2112, 6);
    attr[8] = octets[0] ^ 0x21;
    attr[9] = octets[1] ^ 0x12;
    attr[10] = octets[2] ^ 0xa4;
    attr[11] = octets[3] ^ 0x42;

    const hdr = Buffer.alloc(20);
    hdr.writeUInt16BE(0x0101, 0);
    hdr.writeUInt16BE(attr.length, 2);
    hdr.writeUInt32BE(0x2112a442, 4);
    txId.copy(hdr, 8);
    return Buffer.concat([hdr, attr]);
}

async function writeRandomChunks(socket, fullBuf, rng, { minChunk = 1, maxChunk = 47, yieldProb = 0.25 } = {}) {
    let offset = 0;
    while (offset < fullBuf.length) {
        if (socket.destroyed) break;
        const take = Math.min(fullBuf.length - offset, randInt(rng, minChunk, maxChunk));
        socket.write(fullBuf.subarray(offset, offset + take));
        offset += take;
        if (offset < fullBuf.length && yieldProb > 0 && rng() < yieldProb) {
            await new Promise((r) => setImmediate(r));
        }
    }
}

function ensureChaosSocketBuffer(socket) {
    if (socket.__chaosBuffered) return;
    socket.__chaosBuffered = true;
    socket.__chaosRx = Buffer.alloc(0);
    socket.__chaosClosed = false;
    socket.__chaosErr = null;
    socket.__chaosWaiters = [];
    const notify = () => {
        const waiters = [...socket.__chaosWaiters];
        for (const fn of waiters) fn();
    };
    socket.on('data', (chunk) => {
        socket.__chaosRx = socket.__chaosRx.length > 0 ? Buffer.concat([socket.__chaosRx, chunk]) : chunk;
        notify();
    });
    socket.on('error', (err) => {
        socket.__chaosErr = err;
        notify();
    });
    socket.on('close', () => {
        socket.__chaosClosed = true;
        notify();
    });
}

function readExactSocket(socket, length, timeoutMs = 4000) {
    ensureChaosSocketBuffer(socket);
    return new Promise((resolve, reject) => {
        if (length <= 0) {
            resolve(Buffer.alloc(0));
            return;
        }
        if (socket.__chaosRx.length >= length) {
            const out = socket.__chaosRx.subarray(0, length);
            socket.__chaosRx = socket.__chaosRx.subarray(length);
            resolve(out);
            return;
        }
        let done = false;
        const finish = (err, buf) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            const idx = socket.__chaosWaiters.indexOf(check);
            if (idx !== -1) socket.__chaosWaiters.splice(idx, 1);
            if (err) reject(err);
            else resolve(buf);
        };
        const check = () => {
            if (socket.__chaosRx.length >= length) {
                const out = socket.__chaosRx.subarray(0, length);
                socket.__chaosRx = socket.__chaosRx.subarray(length);
                finish(null, out);
                return;
            }
            if (socket.__chaosErr) {
                finish(socket.__chaosErr);
                return;
            }
            if (socket.__chaosClosed) {
                finish(new Error('socket closed prematurely'));
            }
        };
        const timer = setTimeout(() => finish(new Error(`readExactSocket timeout (${length}B)`)), timeoutMs);
        timer.unref?.();
        socket.__chaosWaiters.push(check);
        check();
    });
}

/**
 * Full-featured Chaos SOCKS5 Upstream supporting:
 * - RFC 1929 username/password verification
 * - 0x01 TCP echo, 0x03 RFC 1928 UDP ASSOCIATE, 0xF1 S5_UDP_CONN, 0xF2 S5_UDP_MUX
 * - Fault injection per command: 'ok' | 'rep7-fin' | 'rep1-fin' | 'rst' | 'eof'
 * - Randomized downlink TCP chunk fragmentation for 0xF1 / 0xF2 frames
 * - Optional first-packet STUN drop to verify retry logic
 */
async function startChaosSocks5Upstream({
    rng,
    tag = 'UP',
    username = null,
    password = null,
    cmd03Mode = 'rep7-fin',
    cmdF1Mode = 'ok',
    cmdF2Mode = 'ok',
    stunMappedIpv4 = '198.51.100.77',
    dropFirstUdpStunPacket = false,
    fragmentDownlink = false
} = {}) {
    const sockets = new Set();
    const stats = {
        connections: 0,
        authMismatches: [],
        cmdCounts: { 0x01: 0, 0x03: 0, 0xf1: 0, 0xf2: 0 },
        muxFrames: [],
        udpPackets: [],
        f1Targets: [],
        f1Payloads: [],
        leakedPrivateTargets: []
    };

    const recordTarget = (via, host, port) => {
        const priv = classifyPrivateOrLoopbackHost(host);
        if (priv || port === 0) {
            stats.leakedPrivateTargets.push({ via, host, port, reason: priv || 'port-0' });
        }
    };

    let udpServer = null;
    let udpPort = 0;
    let droppedStunOnce = false;
    if (cmd03Mode === 'ok') {
        udpServer = dgram.createSocket('udp4');
        udpServer.on('message', (msg, rinfo) => {
            if (msg.length < 10 || msg[0] !== 0 || msg[1] !== 0 || msg[2] !== 0) return;
            const parsed = decodeMuxBody(msg.subarray(3));
            if (!parsed) return;
            recordTarget('0x03-udp', parsed.host, parsed.port);
            stats.udpPackets.push({ host: parsed.host, port: parsed.port, payload: Buffer.from(parsed.payload) });

            if (
                parsed.payload.length >= 20
                && parsed.payload.readUInt16BE(0) === 0x0001
                && parsed.payload.readUInt32BE(4) === 0x2112a442
            ) {
                if (dropFirstUdpStunPacket && !droppedStunOnce) {
                    droppedStunOnce = true;
                    return;
                }
                if (stunMappedIpv4) {
                    const stunResp = buildStunXorMappedIpv4Response(parsed.payload.subarray(8, 20), stunMappedIpv4);
                    const reply = Buffer.concat([Buffer.from([0x00, 0x00, 0x00]), parsed.addrPortHeader, stunResp]);
                    udpServer.send(reply, rinfo.port, rinfo.address);
                    return;
                }
            }
            const echoed = Buffer.concat([
                Buffer.from([0x00, 0x00, 0x00]),
                parsed.addrPortHeader,
                Buffer.from(`${tag}:03:`),
                parsed.payload
            ]);
            udpServer.send(echoed, rinfo.port, rinfo.address);
        });
        await new Promise((resolve) => udpServer.bind(0, '127.0.0.1', resolve));
        udpPort = udpServer.address().port;
    }

    const applyFaultMode = (sock, mode) => {
        if (mode === 'rst') {
            if (typeof sock.resetAndDestroy === 'function') sock.resetAndDestroy();
            else sock.destroy();
            return true;
        }
        if (mode === 'eof') {
            sock.end();
            return true;
        }
        if (mode === 'rep7-fin') {
            sock.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            sock.end();
            return true;
        }
        if (mode === 'rep1-fin') {
            sock.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            sock.end();
            return true;
        }
        return false;
    };

    const server = net.createServer((sock) => {
        stats.connections += 1;
        sockets.add(sock);
        sock.on('close', () => sockets.delete(sock));
        sock.on('error', () => {});

        void (async () => {
            try {
                const greetHead = await readExactSocket(sock, 2, 4000);
                if (greetHead[0] !== 0x05) {
                    sock.destroy();
                    return;
                }
                const methods = await readExactSocket(sock, greetHead[1], 4000);
                if (username !== null || password !== null) {
                    if (!methods.includes(0x02)) {
                        sock.write(Buffer.from([0x05, 0xff]));
                        sock.end();
                        return;
                    }
                    sock.write(Buffer.from([0x05, 0x02]));
                    const uHead = await readExactSocket(sock, 2, 4000);
                    const gotUser = (await readExactSocket(sock, uHead[1], 4000)).toString('utf8');
                    const pLen = (await readExactSocket(sock, 1, 4000))[0];
                    const gotPass = (await readExactSocket(sock, pLen, 4000)).toString('utf8');
                    if (gotUser !== String(username || '') || gotPass !== String(password || '')) {
                        stats.authMismatches.push({ gotUser, gotPass });
                        sock.write(Buffer.from([0x01, 0x01]));
                        sock.end();
                        return;
                    }
                    sock.write(Buffer.from([0x01, 0x00]));
                } else {
                    sock.write(Buffer.from([0x05, 0x00]));
                }

                const reqHead = await readExactSocket(sock, 3, 4000);
                const cmd = reqHead[1];
                const atyp = (await readExactSocket(sock, 1, 4000))[0];
                let host = '';
                if (atyp === 0x01) {
                    const ip = await readExactSocket(sock, 4, 4000);
                    host = `${ip[0]}.${ip[1]}.${ip[2]}.${ip[3]}`;
                } else if (atyp === 0x03) {
                    const l = (await readExactSocket(sock, 1, 4000))[0];
                    host = (await readExactSocket(sock, l, 4000)).toString('utf8');
                } else if (atyp === 0x04) {
                    const ip6 = await readExactSocket(sock, 16, 4000);
                    const parts = [];
                    for (let i = 0; i < 16; i += 2) parts.push(ip6.readUInt16BE(i).toString(16));
                    host = parts.join(':');
                } else {
                    sock.destroy();
                    return;
                }
                const port = (await readExactSocket(sock, 2, 4000)).readUInt16BE(0);
                stats.cmdCounts[cmd] = (stats.cmdCounts[cmd] || 0) + 1;

                if (cmd === 0x01) {
                    recordTarget('0x01-tcp', host, port);
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    while (!sock.destroyed) {
                        let chunk;
                        try {
                            ensureChaosSocketBuffer(sock);
                            if (sock.__chaosRx.length === 0) {
                                await new Promise((resolve, reject) => {
                                    const check = () => {
                                        if (sock.__chaosRx.length > 0) {
                                            const idx = sock.__chaosWaiters.indexOf(check);
                                            if (idx !== -1) sock.__chaosWaiters.splice(idx, 1);
                                            resolve();
                                        } else if (sock.__chaosErr || sock.__chaosClosed) {
                                            const idx = sock.__chaosWaiters.indexOf(check);
                                            if (idx !== -1) sock.__chaosWaiters.splice(idx, 1);
                                            reject(new Error('closed'));
                                        }
                                    };
                                    sock.__chaosWaiters.push(check);
                                    check();
                                });
                            }
                            chunk = sock.__chaosRx;
                            sock.__chaosRx = Buffer.alloc(0);
                        } catch {
                            break;
                        }
                        if (chunk.length > 0 && !sock.destroyed) {
                            sock.write(Buffer.concat([Buffer.from(`${tag}:TCP:`), chunk]));
                        }
                    }
                    return;
                }

                if (cmd === 0x03) {
                    if (applyFaultMode(sock, cmd03Mode)) return;
                    const reply = Buffer.from([
                        0x05, 0x00, 0x00,
                        0x01, 127, 0, 0, 1,
                        (udpPort >> 8) & 0xff, udpPort & 0xff
                    ]);
                    sock.write(reply);
                    return;
                }

                if (cmd === 0xf1) {
                    recordTarget('0xf1-conn', host, port);
                    if (applyFaultMode(sock, cmdF1Mode)) return;
                    stats.f1Targets.push({ host, port });
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    let writeChain = Promise.resolve();
                    const enqueueDownlink = (frameBuf) => {
                        writeChain = writeChain.then(async () => {
                            if (sock.destroyed) return;
                            if (fragmentDownlink && rng) {
                                await writeRandomChunks(sock, frameBuf, rng, { minChunk: 1, maxChunk: 19, maxJitterMs: 1 });
                            } else {
                                sock.write(frameBuf);
                            }
                        }).catch(() => {});
                    };
                    while (!sock.destroyed) {
                        let lenBuf;
                        try {
                            lenBuf = await readExactSocket(sock, 2, 15000);
                        } catch {
                            break;
                        }
                        const plen = lenBuf.readUInt16BE(0);
                        let payload;
                        try {
                            payload = Buffer.from(await readExactSocket(sock, plen, 15000));
                        } catch {
                            break;
                        }
                        stats.f1Payloads.push(payload);
                        const outPayload = Buffer.concat([Buffer.from(`${tag}:F1:`), payload]);
                        const outFrame = Buffer.allocUnsafe(2 + outPayload.length);
                        outFrame.writeUInt16BE(outPayload.length, 0);
                        outPayload.copy(outFrame, 2);
                        enqueueDownlink(outFrame);
                    }
                    await writeChain;
                    return;
                }

                if (cmd === 0xf2) {
                    if (applyFaultMode(sock, cmdF2Mode)) return;
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    let writeChain = Promise.resolve();
                    const enqueueDownlink = (frameBuf) => {
                        writeChain = writeChain.then(async () => {
                            if (sock.destroyed) return;
                            if (fragmentDownlink && rng) {
                                await writeRandomChunks(sock, frameBuf, rng, { minChunk: 1, maxChunk: 23, maxJitterMs: 1 });
                            } else {
                                sock.write(frameBuf);
                            }
                        }).catch(() => {});
                    };
                    while (!sock.destroyed) {
                        let lenBuf;
                        try {
                            lenBuf = await readExactSocket(sock, 2, 15000);
                        } catch {
                            break;
                        }
                        const flen = lenBuf.readUInt16BE(0);
                        let body;
                        try {
                            body = Buffer.from(await readExactSocket(sock, flen, 15000));
                        } catch {
                            break;
                        }
                        const parsed = decodeMuxBody(body);
                        if (!parsed) continue;
                        recordTarget('0xf2-mux', parsed.host, parsed.port);
                        stats.muxFrames.push({
                            host: parsed.host,
                            port: parsed.port,
                            payload: Buffer.from(parsed.payload)
                        });

                        let replyPayload;
                        if (
                            parsed.payload.length >= 20
                            && parsed.payload.readUInt16BE(0) === 0x0001
                            && parsed.payload.readUInt32BE(4) === 0x2112a442
                            && stunMappedIpv4
                        ) {
                            replyPayload = buildStunXorMappedIpv4Response(parsed.payload.subarray(8, 20), stunMappedIpv4);
                        } else {
                            replyPayload = Buffer.concat([Buffer.from(`${tag}:F2:`), parsed.payload]);
                        }
                        const respBody = Buffer.concat([parsed.addrPortHeader, replyPayload]);
                        const respFrame = Buffer.allocUnsafe(2 + respBody.length);
                        respFrame.writeUInt16BE(respBody.length, 0);
                        respBody.copy(respFrame, 2);
                        enqueueDownlink(respFrame);
                    }
                    await writeChain;
                    return;
                }

                sock.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                sock.end();
            } catch {
                try { sock.destroy(); } catch {}
            }
        })();
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    const close = async () => {
        for (const s of sockets) {
            try { s.destroy(); } catch {}
        }
        if (udpServer) {
            await new Promise((resolve) => {
                try { udpServer.close(() => resolve()); } catch { resolve(); }
            });
        }
        await new Promise((resolve) => server.close(() => resolve()));
    };
    trackCleanup(close);
    return { port, stats, close };
}

// ---------------------------------------------------------------------------
// Chaos Test 1: 0xF2 / 0x03->0xF2 / 0xF1 Fragmentation, Coalescing & Firewall
// ---------------------------------------------------------------------------
test(`Chaos 1 [seed=${CHAOS_SEED}]: proxy-relay 0xF2, 0x03->0xF2 & 0xF1 random TCP chunking + strict private/loopback firewall (with allowLoopbackCallbacks=true)`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1111);
    const upstream = await startChaosSocks5Upstream({
        rng,
        tag: 'MUXUP',
        username: 'vpn1_user',
        password: 'vpn1_pass_!@#',
        cmd03Mode: 'rep7-fin',
        cmdF1Mode: 'ok',
        cmdF2Mode: 'ok',
        fragmentDownlink: true
    });

    const relay = await startLocalProxyRelay(
        {
            kind: 'socks5',
            host: '127.0.0.1',
            port: upstream.port,
            username: 'vpn1_user',
            password: 'vpn1_pass_!@#'
        },
        {
            udpMode: 'socks5-udp',
            tcp2udpFallback: true,
            blockPrivateTargets: true,
            protectedPorts: new Set([43110, 9222]),
            allowLoopbackCallbacks: true // CRITICAL: must NEVER allow UDP loopback forwarding!
        }
    );
    trackCleanup(() => relay.close());

    const publicTargets = [
        { atyp: 0x01, host: '8.8.8.8', port: 53 },
        { atyp: 0x01, host: '1.1.1.1', port: 3478 },
        { atyp: 0x03, host: 'turn.cloudflare.com', port: 5349 },
        { atyp: 0x03, host: 'stun.l.google.com', port: 19302 },
        { atyp: 0x04, host: '2606:4700:4700::1111', port: 443 }
    ];

    const forbiddenTargets = [
        { atyp: 0x01, host: '127.0.0.1', port: 54321 }, // unprivileged loopback (OAuth callback port for TCP, MUST block on UDP!)
        { atyp: 0x01, host: '127.0.0.1', port: 43110 }, // protected Studio port
        { atyp: 0x03, host: 'localhost', port: 45123 },
        { atyp: 0x03, host: 'sub.localhost', port: 3000 },
        { atyp: 0x01, host: '192.168.1.25', port: 53 },
        { atyp: 0x01, host: '10.0.0.8', port: 19302 },
        { atyp: 0x01, host: '172.24.5.9', port: 5000 },
        { atyp: 0x01, host: '100.64.12.34', port: 3478 }, // CGNAT
        { atyp: 0x01, host: '169.254.169.254', port: 80 }, // link-local metadata
        { atyp: 0x01, host: '0.0.0.0', port: 5353 },
        { atyp: 0x01, host: '8.8.8.8', port: 0 }, // port 0
        { atyp: 0x04, host: '::1', port: 54321 },
        { atyp: 0x04, host: 'fc00::1234', port: 53 },
        { atyp: 0x04, host: 'fe80::1', port: 53 },
        { atyp: 0x04, host: '::ffff:127.0.0.1', port: 54321 },
        { atyp: 0x04, host: '::ffff:192.168.1.1', port: 80 }
    ];

    // 1A. Concurrent native 0xF2 streams with extreme 1..61B random TCP chunk fragmentation & coalescing
    const runMuxStreamWorker = async (workerId) => {
        const sock = net.createConnection({ host: relay.host, port: relay.port, noDelay: true });
        await new Promise((resolve, reject) => {
            sock.once('connect', resolve);
            sock.once('error', reject);
        });
        await writeRandomChunks(sock, Buffer.from([0x05, 0x01, 0x00]), rng, { minChunk: 1, maxChunk: 2 });
        const greet = await readExactSocket(sock, 2);
        assert.deepEqual([...greet], [0x05, 0x00]);

        const muxReq = Buffer.from([0x05, 0xf2, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        await writeRandomChunks(sock, muxReq, rng, { minChunk: 1, maxChunk: 4 });
        const rep = await readExactSocket(sock, 10);
        assert.equal(rep[1], 0x00);

        const expectedPayloads = [];
        const wireChunks = [];
        for (let i = 0; i < 24; i += 1) {
            // Interleave 1~2 forbidden frames before every valid public frame
            const bad1 = pick(rng, forbiddenTargets);
            wireChunks.push(buildMuxFrame(bad1.atyp, bad1.host, bad1.port, Buffer.from(`FORBIDDEN_${workerId}_${i}`)));
            if (rng() < 0.6) {
                const bad2 = pick(rng, forbiddenTargets);
                wireChunks.push(buildMuxFrame(bad2.atyp, bad2.host, bad2.port, Buffer.from(`FORBIDDEN2_${workerId}_${i}`)));
            }

            const pub = pick(rng, publicTargets);
            const payload = Buffer.from(`w${workerId}-seq${i}-${crypto.randomBytes(randInt(rng, 4, 96)).toString('hex')}`);
            expectedPayloads.push(Buffer.concat([Buffer.from('MUXUP:F2:'), payload]).toString('utf8'));
            wireChunks.push(buildMuxFrame(pub.atyp, pub.host, pub.port, payload));
        }

        const coalescedStream = Buffer.concat(wireChunks);
        const readerPromise = (async () => {
            const received = [];
            for (let i = 0; i < expectedPayloads.length; i += 1) {
                const lenBuf = await readExactSocket(sock, 2, 6000);
                const body = await readExactSocket(sock, lenBuf.readUInt16BE(0), 6000);
                const parsed = decodeMuxBody(body);
                assert.ok(parsed, 'Downlink 0xF2 frame must decode cleanly');
                received.push(parsed.payload.toString('utf8'));
            }
            return received;
        })();

        await writeRandomChunks(sock, coalescedStream, rng, { minChunk: 1, maxChunk: 61, maxJitterMs: 1 });
        const received = await readerPromise;
        assert.deepEqual(received, expectedPayloads);
        sock.destroy();
    };

    await Promise.all([runMuxStreamWorker(1), runMuxStreamWorker(2), runMuxStreamWorker(3)]);

    // 1B. Standard 0x03 UDP ASSOCIATE session transparently falling back to 0xF2 + blocking 127.0.0.1:54321
    const ctrl = net.createConnection({ host: relay.host, port: relay.port, noDelay: true });
    ctrl.write(Buffer.from([0x05, 0x01, 0x00]));
    await readExactSocket(ctrl, 2);
    ctrl.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    const assocRep = await readExactSocket(ctrl, 10);
    assert.equal(assocRep[1], 0x00);
    const relayUdpPort = assocRep.readUInt16BE(8);
    assert.ok(relayUdpPort > 0);

    const udpClient = dgram.createSocket('udp4');
    await new Promise((resolve) => udpClient.bind(0, '127.0.0.1', resolve));
    try {
        for (const bad of forbiddenTargets) {
            const pkt = buildRfc1928UdpPacket(bad.atyp, bad.host, bad.port, Buffer.from('UDP_FORBIDDEN'));
            udpClient.send(pkt, relayUdpPort, '127.0.0.1');
        }
        for (let i = 0; i < 12; i += 1) {
            const pub = pick(rng, publicTargets);
            const payload = Buffer.from(`udp03-mux-${i}-${randInt(rng, 1000, 9999)}`);
            const pkt = buildRfc1928UdpPacket(pub.atyp, pub.host, pub.port, payload);
            const reply = await new Promise((resolve, reject) => {
                const t = setTimeout(() => reject(new Error(`UDP 0x03->0xF2 timeout at i=${i}`)), 4000);
                udpClient.once('message', (msg) => {
                    clearTimeout(t);
                    resolve(msg);
                });
                udpClient.send(pkt, relayUdpPort, '127.0.0.1');
            });
            assert.deepEqual([...reply.subarray(0, 3)], [0x00, 0x00, 0x00]);
            const decoded = decodeMuxBody(reply.subarray(3));
            assert.ok(decoded);
            assert.equal(decoded.payload.toString('utf8'), `MUXUP:F2:${payload.toString('utf8')}`);
        }
    } finally {
        try { udpClient.close(); } catch {}
        try { ctrl.destroy(); } catch {}
    }

    // 1C. 0xF1 (S5_UDP_CONN) to 127.0.0.1:54321 MUST be rejected with rep=0x02 even when allowLoopbackCallbacks=true!
    for (const blockedF1 of [
        { atyp: 0x01, host: '127.0.0.1', port: 54321 },
        { atyp: 0x03, host: 'localhost', port: 3000 },
        { atyp: 0x01, host: '192.168.0.10', port: 53 },
        { atyp: 0x04, host: '::1', port: 8000 }
    ]) {
        const s = net.createConnection({ host: relay.host, port: relay.port, noDelay: true });
        s.write(Buffer.from([0x05, 0x01, 0x00]));
        await readExactSocket(s, 2);
        s.write(Buffer.concat([Buffer.from([0x05, 0xf1, 0x00]), encodeSocks5AddrPort(blockedF1.atyp, blockedF1.host, blockedF1.port)]));
        const r = await readExactSocket(s, 10);
        assert.equal(r[1], 0x02, `Expected 0xF1 to ${blockedF1.host}:${blockedF1.port} to be blocked with rep=0x02`);
        s.destroy();
    }

    // 1D. Adversarial malformed 0xF2 frames (len=0 and mid-frame EOF) must close cleanly without crashing relay
    for (const badPayload of [
        Buffer.from([0x00, 0x00]), // invalid 0-length frame
        Buffer.from([0x00, 0x20, 0x01, 8, 8]) // truncated mid-frame EOF
    ]) {
        const s = net.createConnection({ host: relay.host, port: relay.port, noDelay: true });
        s.write(Buffer.from([0x05, 0x01, 0x00]));
        await readExactSocket(s, 2);
        s.write(Buffer.from([0x05, 0xf2, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        await readExactSocket(s, 10);
        s.end(badPayload);
        await new Promise((resolve) => s.once('close', resolve));
    }

    // Relay must remain completely healthy after malformed clients, and ZERO private targets may ever leak upstream!
    assert.equal(upstream.stats.leakedPrivateTargets.length, 0, `Private/loopback target leaked upstream: ${JSON.stringify(upstream.stats.leakedPrivateTargets)}`);
    assert.equal(upstream.stats.authMismatches.length, 0);
    assert.equal(unhandledRejections.length, 0);

    relay.close();
    await upstream.close();
});

// ---------------------------------------------------------------------------
// Chaos Test 2: startTcp2UdpBridge Random Chunking & Malformed Frame Fuzzing
// ---------------------------------------------------------------------------
test(`Chaos 2 [seed=${CHAOS_SEED}]: startTcp2UdpBridge random 0xF1/0xF2/0x01 TCP fragmentation, malformed frame drop & zero socket leak`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x2222);
    const upstream = await startChaosSocks5Upstream({
        rng,
        tag: 'BRUP',
        cmd03Mode: 'ok',
        stunMappedIpv4: null
    });

    const relay = await startLocalProxyRelay(
        { kind: 'socks5', host: '127.0.0.1', port: upstream.port },
        { udpMode: 'socks5-udp', blockPrivateTargets: true }
    );
    trackCleanup(() => relay.close());

    const bridge = await startTcp2UdpBridge(relay.host, relay.port);
    trackCleanup(() => bridge.close());

    // 2A. 0xF2 client sending randomly chunked bare xfrpc-ios frames, RFC1928-prefixed frames, and malformed garbage frames
    const muxSock = net.createConnection({ host: bridge.host, port: bridge.port, noDelay: true });
    await writeRandomChunks(muxSock, Buffer.from([0x05, 0x01, 0x00]), rng, { minChunk: 1, maxChunk: 2 });
    await readExactSocket(muxSock, 2);
    await writeRandomChunks(muxSock, Buffer.from([0x05, 0xf2, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), rng, { minChunk: 1, maxChunk: 3 });
    const muxRep = await readExactSocket(muxSock, 10);
    assert.equal(muxRep[1], 0x00);

    const frames = [];
    const expected = [];
    for (let i = 0; i < 20; i += 1) {
        // Inject a malformed inner body (invalid ATYP=0x77 or port=0) -> bridge must drop without sending corrupt UDP
        const garbageBody = Buffer.from([0x77, 0xaa, 0xbb, 0xcc]);
        const garbageFrame = Buffer.allocUnsafe(2 + garbageBody.length);
        garbageFrame.writeUInt16BE(garbageBody.length, 0);
        garbageBody.copy(garbageFrame, 2);
        frames.push(garbageFrame);

        const zeroPortFrame = buildMuxFrame(0x01, '9.9.9.9', 0, Buffer.from('port0'));
        frames.push(zeroPortFrame);

        const msg = Buffer.from(`bridge-mux-${i}-${randInt(rng, 100, 99999)}`);
        expected.push(`BRUP:03:${msg.toString('utf8')}`);
        if (i % 2 === 0) {
            // Bare xfrpc-ios 0xF2 frame: [LEN][ATYP][ADDR][PORT][PAYLOAD]
            frames.push(buildMuxFrame(0x01, '1.0.0.1', 5353, msg));
        } else {
            // Legacy RFC1928-prefixed body: [LEN][0,0,0,ATYP,ADDR,PORT,PAYLOAD]
            const rfcPkt = buildRfc1928UdpPacket(0x03, 'dns.quad9.net', 5353, msg);
            const f = Buffer.allocUnsafe(2 + rfcPkt.length);
            f.writeUInt16BE(rfcPkt.length, 0);
            rfcPkt.copy(f, 2);
            frames.push(f);
        }
    }

    const readMuxReplies = (async () => {
        const got = [];
        for (let i = 0; i < expected.length; i += 1) {
            const l = (await readExactSocket(muxSock, 2, 5000)).readUInt16BE(0);
            const body = await readExactSocket(muxSock, l, 5000);
            // Downlink 0xF2 must NOT start with [0x00, 0x00, 0x00]
            assert.notEqual(body[0], 0x00, 'Downlink 0xF2 frame must strip 3-byte RFC 1928 RSV/FRAG header');
            const parsed = decodeMuxBody(body);
            assert.ok(parsed);
            got.push(parsed.payload.toString('utf8'));
        }
        return got;
    })();

    await writeRandomChunks(muxSock, Buffer.concat(frames), rng, { minChunk: 1, maxChunk: 31, maxJitterMs: 1 });
    assert.deepEqual(await readMuxReplies, expected);
    muxSock.destroy();

    // 2B. 0xF1 single-target length-prefixed UDP-over-TCP stream + 0x01 TCP passthrough stream
    const f1Sock = net.createConnection({ host: bridge.host, port: bridge.port, noDelay: true });
    f1Sock.write(Buffer.from([0x05, 0x01, 0x00]));
    await readExactSocket(f1Sock, 2);
    f1Sock.write(Buffer.concat([Buffer.from([0x05, 0xf1, 0x00]), encodeSocks5AddrPort(0x01, '8.8.4.4', 5353)]));
    const f1Rep = await readExactSocket(f1Sock, 10);
    assert.equal(f1Rep[1], 0x00);

    const f1Payloads = [];
    const f1Frames = [];
    for (let i = 0; i < 10; i += 1) {
        const p = Buffer.from(`f1-pkt-${i}`);
        f1Payloads.push(`BRUP:03:f1-pkt-${i}`);
        const fr = Buffer.allocUnsafe(2 + p.length);
        fr.writeUInt16BE(p.length, 0);
        p.copy(fr, 2);
        f1Frames.push(fr);
    }
    await writeRandomChunks(f1Sock, Buffer.concat(f1Frames), rng, { minChunk: 1, maxChunk: 9 });
    for (const exp of f1Payloads) {
        const l = (await readExactSocket(f1Sock, 2, 4000)).readUInt16BE(0);
        const body = await readExactSocket(f1Sock, l, 4000);
        assert.equal(body.toString('utf8'), exp);
    }
    f1Sock.destroy();

    // 2C. Open an active 0x01 TCP stream and verify bridge.close() tears down both client and upstream sockets cleanly
    const tcpSock = net.createConnection({ host: bridge.host, port: bridge.port, noDelay: true });
    tcpSock.write(Buffer.from([0x05, 0x01, 0x00]));
    await readExactSocket(tcpSock, 2);
    tcpSock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), encodeSocks5AddrPort(0x03, 'example.com', 443)]));
    const tcpRep = await readExactSocket(tcpSock, 10);
    assert.equal(tcpRep[1], 0x00);
    tcpSock.write(Buffer.from('ping'));
    const echoedTcp = await readExactSocket(tcpSock, 13);
    assert.equal(echoedTcp.toString('utf8'), 'BRUP:TCP:ping');

    await bridge.close();
    await new Promise((resolve) => {
        if (tcpSock.destroyed) resolve();
        else tcpSock.once('close', resolve);
    });
    relay.close();
    await upstream.close();
    assert.equal(unhandledRejections.length, 0);
});

// ---------------------------------------------------------------------------
// Chaos Test 3: STUN Fault-Injection Matrix, Deduplication Burst & Hot-Swap
// ---------------------------------------------------------------------------
test(`Chaos 3 [seed=${CHAOS_SEED}]: probeSocks5UdpStunExitIpv4 & resolveEffectiveNetworkConfigForProxy fault matrix, 24x concurrent dedup & live setUpstream/setUdpMode hot-swap`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x3333);
    hooks.socks5UdpStunCache.clear();

    const scenarios = [
        {
            name: '0x03-healthy-match',
            cmd03Mode: 'ok',
            cmdF2Mode: 'ok',
            dropFirstUdpStunPacket: false,
            stunIp: '203.0.113.10',
            lastIp: '203.0.113.10',
            initMode: 'socks5-udp',
            expectedMode: 'socks5-udp'
        },
        {
            name: '0x03-first-stun-packet-lost-retry-recovers',
            cmd03Mode: 'ok',
            cmdF2Mode: 'rep7-fin',
            dropFirstUdpStunPacket: true,
            stunIp: '203.0.113.11',
            lastIp: '203.0.113.11',
            initMode: 'socks5-udp',
            expectedMode: 'socks5-udp'
        },
        {
            name: '0x03-multihop-mismatch-downgrades-block-udp',
            cmd03Mode: 'ok',
            cmdF2Mode: 'ok',
            dropFirstUdpStunPacket: false,
            stunIp: '198.51.100.99',
            lastIp: '203.0.113.12',
            initMode: 'socks5-udp',
            expectedMode: 'block-udp'
        },
        {
            name: '0x03-rep7-fin-0xF2-matches-promotes-udp-over-tcp',
            cmd03Mode: 'rep7-fin',
            cmdF2Mode: 'ok',
            dropFirstUdpStunPacket: false,
            stunIp: '203.0.113.13',
            lastIp: '203.0.113.13',
            initMode: 'socks5-udp',
            expectedMode: 'udp-over-tcp'
        },
        {
            name: '0x03-abrupt-rst-0xF2-matches-promotes-udp-over-tcp',
            cmd03Mode: 'rst',
            cmdF2Mode: 'ok',
            dropFirstUdpStunPacket: false,
            stunIp: '203.0.113.14',
            lastIp: '203.0.113.14',
            initMode: 'socks5-udp',
            expectedMode: 'udp-over-tcp'
        },
        {
            name: '0x03-rep7-0xF2-mismatch-downgrades-block-udp',
            cmd03Mode: 'rep7-fin',
            cmdF2Mode: 'ok',
            dropFirstUdpStunPacket: false,
            stunIp: '198.51.100.200',
            lastIp: '203.0.113.15',
            initMode: 'socks5-udp',
            expectedMode: 'block-udp'
        },
        {
            name: 'tcp-only-proxy-rep1-and-eof-downgrades-block-udp',
            cmd03Mode: 'rep1-fin',
            cmdF2Mode: 'eof',
            dropFirstUdpStunPacket: false,
            stunIp: null,
            lastIp: '203.0.113.16',
            initMode: 'socks5-udp',
            expectedMode: 'block-udp'
        },
        {
            name: 'fake-0x03-udp-blackhole-plus-0xf2-rejected-downgrades-block-udp',
            cmd03Mode: 'ok',
            cmdF2Mode: 'rep7-fin',
            dropFirstUdpStunPacket: false,
            stunIp: null,
            lastIp: '203.0.113.18',
            initMode: 'socks5-udp',
            expectedMode: 'block-udp'
        },
        {
            name: 'explicit-udp-over-tcp-rejected-downgrades-block-udp',
            cmd03Mode: 'rep7-fin',
            cmdF2Mode: 'rep7-fin',
            dropFirstUdpStunPacket: false,
            stunIp: null,
            lastIp: '203.0.113.17',
            initMode: 'udp-over-tcp',
            expectedMode: 'block-udp'
        }
    ];

    for (const sc of scenarios) {
        const up = await startChaosSocks5Upstream({
            rng,
            tag: sc.name,
            cmd03Mode: sc.cmd03Mode,
            cmdF2Mode: sc.cmdF2Mode,
            stunMappedIpv4: sc.stunIp,
            dropFirstUdpStunPacket: sc.dropFirstUdpStunPacket,
            fragmentDownlink: true
        });
        const px = {
            kind: 'socks5',
            host: '127.0.0.1',
            port: up.port,
            last_ip: sc.lastIp,
            last_check_ok: true
        };
        const resolved = await resolveEffectiveNetworkConfigForProxy(
            px,
            { udp_mode: sc.initMode, tcp2udp_enable: true },
            { timeoutMs: 450, stunHost: 'stun.chaos.invalid', stunPort: 19302 }
        );
        assert.equal(resolved.udp_mode, sc.expectedMode, `Scenario ${sc.name} failed`);
        await up.close();
    }

    // 3B. 24-caller concurrent in-flight deduplication burst (mixed returnDetail true/false)
    hooks.socks5UdpStunCache.clear();
    const dedupUp = await startChaosSocks5Upstream({
        rng,
        tag: 'DEDUP',
        cmd03Mode: 'rep7-fin',
        cmdF2Mode: 'ok',
        stunMappedIpv4: '203.0.113.88'
    });
    const dedupProxy = {
        kind: 'socks5',
        host: '127.0.0.1',
        port: dedupUp.port,
        username: 'u_dedup',
        password: 'p_dedup_secret'
    };
    const burstResults = await Promise.all(
        Array.from({ length: 24 }, (_, idx) => hooks.probeSocks5UdpStunExitIpv4(
            dedupProxy,
            600,
            {
                udpMode: 'udp-over-tcp',
                returnDetail: idx % 2 === 0,
                stunHost: 'stun.chaos.invalid',
                stunPort: 19302
            }
        ))
    );
    assert.equal(dedupUp.stats.connections, 1, '24 concurrent probes must coalesce into 1 upstream connection');
    for (let i = 0; i < burstResults.length; i += 1) {
        if (i % 2 === 0) {
            assert.equal(burstResults[i].udpExitIpv4, '203.0.113.88');
            assert.equal(burstResults[i].assocRejected, false);
        } else {
            assert.equal(burstResults[i], '203.0.113.88');
        }
    }
    await dedupUp.close();

    // 3C. Live relay.setUpstream() + relay.setUdpMode() hot-swap resets capability cache cleanly
    const tcpOnlyUp = await startChaosSocks5Upstream({
        rng,
        tag: 'HOT_TCP_ONLY',
        username: 'u1',
        password: 'p1',
        cmd03Mode: 'rep7-fin',
        cmdF2Mode: 'rep7-fin'
    });
    const muxCapableUp = await startChaosSocks5Upstream({
        rng,
        tag: 'HOT_MUX',
        username: 'u2',
        password: 'p2',
        cmd03Mode: 'rep7-fin',
        cmdF2Mode: 'ok'
    });

    const hotRelay = await startLocalProxyRelay(
        { kind: 'socks5', host: '127.0.0.1', port: tcpOnlyUp.port, username: 'u1', password: 'p1' },
        { udpMode: 'socks5-udp', tcp2udpFallback: true }
    );
    trackCleanup(() => hotRelay.close());

    // First UDP ASSOCIATE on tcpOnlyUp rejects both 0x03 and 0xF2 (caching rawUdpRejected & muxUdpRejected)
    const s1 = net.createConnection({ host: hotRelay.host, port: hotRelay.port, noDelay: true });
    s1.write(Buffer.from([0x05, 0x01, 0x00]));
    await readExactSocket(s1, 2);
    s1.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    const r1 = await readExactSocket(s1, 10);
    assert.equal(r1[1], 0x07);
    s1.destroy();

    // Hot-swap to muxCapableUp -> capability box MUST reset so 0xF2 works immediately without restarting relay!
    assert.equal(
        hotRelay.setUpstream({ kind: 'socks5', host: '127.0.0.1', port: muxCapableUp.port, username: 'u2', password: 'p2' }),
        true
    );
    assert.equal(hotRelay.setUdpMode('udp-over-tcp'), true);
    assert.equal(hotRelay.udpMode, 'udp-over-tcp');

    const s2 = net.createConnection({ host: hotRelay.host, port: hotRelay.port, noDelay: true });
    s2.write(Buffer.from([0x05, 0x01, 0x00]));
    await readExactSocket(s2, 2);
    s2.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    const r2 = await readExactSocket(s2, 10);
    assert.equal(r2[1], 0x00, 'After setUpstream hot-swap, fresh capability box must allow 0xF2 UDP-over-TCP');
    s2.destroy();

    assert.equal(tcpOnlyUp.stats.authMismatches.length, 0);
    assert.equal(muxCapableUp.stats.authMismatches.length, 0);
    hotRelay.close();
    await tcpOnlyUp.close();
    await muxCapableUp.close();
});

// ---------------------------------------------------------------------------
// Chaos Test 4: Passive Telemetry Storm, Stock ETP & Zero-PII Redaction Fuzzing
// ---------------------------------------------------------------------------
test(`Chaos 4 [seed=${CHAOS_SEED}]: passive telemetry storm enforces ETP/UDP-unsupported noise suppression, rate-limit cap & zero-PII leak`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x4444);
    let fakeNow = 1_750_000_000_000;
    const emitted = [];

    const observer = createProfileTelemetryObserver({
        profileId: 'chaos-vpn1-prof',
        profileName: 'vpn1-chaos',
        proxySummary: {
            kind: 'socks5',
            host: '156.240.236.16',
            port: 1080,
            udpMode: 'udp-over-tcp'
        },
        burstWindowMs: 60_000,
        maxEmitsPerWindow: 8,
        nowFn: () => fakeNow,
        emitEvent: (ev) => emitted.push(ev)
    });

    // Verify 100% passive Playwright attachment invariant (never touches page execution / routing hooks)
    const forbiddenCalls = [];
    class PassiveCheckPage extends EventEmitter {
        constructor(currentUrl) {
            super();
            this._url = currentUrl;
        }
        url() { return this._url; }
        addInitScript() { forbiddenCalls.push('page.addInitScript'); }
        route() { forbiddenCalls.push('page.route'); }
        exposeFunction() { forbiddenCalls.push('page.exposeFunction'); }
        exposeBinding() { forbiddenCalls.push('page.exposeBinding'); }
        evaluate() { forbiddenCalls.push('page.evaluate'); }
    }
    class PassiveCheckContext extends EventEmitter {
        constructor(pages) {
            super();
            this._pages = pages;
        }
        pages() { return this._pages; }
        addInitScript() { forbiddenCalls.push('ctx.addInitScript'); }
        route() { forbiddenCalls.push('ctx.route'); }
        exposeFunction() { forbiddenCalls.push('ctx.exposeFunction'); }
        exposeBinding() { forbiddenCalls.push('ctx.exposeBinding'); }
    }

    const secretCanaries = [
        'SuperSecretPass123',
        'tok_live_CHAOS_998877',
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjaGFvcy12cG4xIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
        'victim.chaos@gmail.com',
        'SID_SECRET_COOKIE_777'
    ];

    const page = new PassiveCheckPage(
        `https://user:${secretCanaries[0]}@claude.ai/login?access_token=${secretCanaries[1]}&email=${secretCanaries[3]}#jwt=${secretCanaries[2]}`
    );
    const ctx = new PassiveCheckContext([page]);
    observer.attachPwContext(ctx);
    assert.equal(forbiddenCalls.length, 0, 'Telemetry observer must be 100% passive');

    const etpCodes = [
        'NS_ERROR_FINGERPRINTING_URI',
        'NS_ERROR_TRACKING_URI',
        'NS_ERROR_CRYPTOMINING_URI',
        'NS_ERROR_SOCIALTRACKING_URI'
    ];
    const realNetCodes = [
        'NS_ERROR_PROXY_CONNECTION_REFUSED',
        'NS_ERROR_NET_RESET',
        'NS_ERROR_UNKNOWN_HOST',
        'NS_ERROR_NET_TIMEOUT'
    ];

    let injectedNoiseAnomalies = 0;
    for (let i = 0; i < 240; i += 1) {
        fakeNow += randInt(rng, 10, 150);
        const roll = rng();

        if (roll < 0.30) {
            // Stock Firefox 159 Standard ETP block on general 3rd-party tracker (must NEVER emit alert or increment browserNetErrors)
            const code = pick(rng, etpCodes);
            const rType = pick(rng, ['document', 'subframe', 'script', 'xhr']);
            page.emit('requestfailed', {
                url: () => `https://admin:${secretCanaries[0]}@fp-tracker.example.net/probe.js?token=${secretCanaries[1]}#${secretCanaries[2]}`,
                method: () => 'GET',
                resourceType: () => rType,
                failure: () => ({ errorText: code })
            });
        } else if (roll < 0.50) {
            // Benign UDP ASSOCIATE unsupported or IPv6 probe (including rep=4 host_unreachable) net anomaly
            injectedNoiseAnomalies += 1;
            const isIpv6Probe = rng() < 0.45;
            const res = observer.recordNetAnomaly(
                isIpv6Probe
                    ? {
                        source: 'netd',
                        stage: 'connect',
                        targetHost: pick(rng, ['ipv6.google.com', 'brunhild.challenges.cloudflare.com', '2606:4700:0:0:0:0:6812:1192']),
                        targetPort: 443,
                        repCode: pick(rng, [3, 4, 8]),
                        error: `Authorization: Bearer ${secretCanaries[2]} Cookie: SID=${secretCanaries[4]}`
                    }
                    : {
                        source: 'proxy-relay',
                        stage: 'udp_associate',
                        reason: 'upstream_udp_unsupported',
                        targetHost: '0.0.0.0',
                        targetPort: 0,
                        repCode: pick(rng, [1, 2, 7]),
                        error: `socks5://vpnuser:${secretCanaries[0]}@156.240.236.16:1080 rejected UDP`
                    }
            );
            assert.equal(res.emitted, false);
            assert.equal(res.suppressed, true);
            assert.equal(
                res.suppressReason,
                isIpv6Probe ? 'expected_ipv6_probe' : 'udp_associate_unsupported'
            );
        } else if (roll < 0.75) {
            // Genuine proxy/network failure on critical or non-critical host with embedded secrets
            const host = pick(rng, ['claude.ai', 'accounts.google.com', 'cdn.example.org']);
            const code = pick(rng, realNetCodes);
            page.emit('requestfailed', {
                url: () => `https://u:${secretCanaries[0]}@${host}/api/v1/item_${i}?api_key=${secretCanaries[1]}&user=${secretCanaries[3]}`,
                method: () => 'POST',
                resourceType: () => pick(rng, ['document', 'fetch', 'xhr']),
                failure: () => ({ errorText: code })
            });
        } else {
            // Mix of HTTP 502/407, pageerror, console.error, and real SOCKS5 connect failure
            const sub = randInt(rng, 0, 3);
            if (sub === 0) {
                page.emit('response', {
                    status: () => pick(rng, [403, 407, 429, 502, 503]),
                    url: () => `https://claude.ai/api/org_${i}?secret=${secretCanaries[1]}`,
                    request: () => ({ method: () => 'GET', resourceType: () => 'fetch' })
                });
            } else if (sub === 1) {
                const err = new TypeError(`Failed to fetch https://u:${secretCanaries[0]}@claude.ai?jwt=${secretCanaries[2]} for ${secretCanaries[3]}`);
                page.emit('pageerror', err);
            } else if (sub === 2) {
                page.emit('console', {
                    type: () => 'error',
                    text: () => `Cookie: SID=${secretCanaries[4]}; Bearer ${secretCanaries[2]}; email=${secretCanaries[3]}`
                });
            } else {
                observer.recordNetAnomaly({
                    source: 'proxy-relay',
                    stage: 'connect',
                    reason: 'upstream_socks_rejected',
                    targetHost: 'claude.ai',
                    targetPort: 443,
                    repCode: 5,
                    error: `connect failed for ${secretCanaries[3]} token=${secretCanaries[1]}`
                });
            }
        }
    }

    // 1. Sliding window budget strictly caps emitted alerts to <= maxEmitsPerWindow (8)
    assert.ok(emitted.length > 0 && emitted.length <= 8, `Expected 1..8 emitted alerts in 60s window, got ${emitted.length}`);

    // 2. Zero ETP blocks or UDP-unsupported anomalies ever emitted as alerts
    for (const ev of emitted) {
        assert.notEqual(ev.context?.errorCategory, 'etp_content_blocking');
        assert.notEqual(ev.context?.classification, 'udp_associate_unsupported');
    }

    // 3. Noise counter matches injected noise anomalies exactly
    const counts = observer.getAnomalyCounts();
    assert.equal(counts.netAnomalyNoise, injectedNoiseAnomalies);

    // 4. Zero secret canary substrings anywhere in emitted payloads OR internal ring buffers!
    const fullDump = JSON.stringify({
        emitted,
        buffers: observer.getRecentBuffers(),
        counts
    });
    for (const secret of secretCanaries) {
        assert.equal(
            fullDump.includes(secret),
            false,
            `PII/Secret canary leaked into telemetry output: ${secret}`
        );
    }

    observer.detach();
});

// ---------------------------------------------------------------------------
// Chaos Test 5: Cross-Preset Window Geometry & Standard ETP Self-Consistency
// ---------------------------------------------------------------------------
test(`Chaos 5 [seed=${CHAOS_SEED}]: cross-preset headed/headless/cloud window geometry headroom (>=48px headed) & Standard ETP bounceTrackingProtection.mode=0`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x5555);
    const allPresets = hooks.getStudioUsablePresets();
    assert.ok(Array.isArray(allPresets) && allPresets.length >= 5, 'Expected usable SKU presets');

    // Always include mac-mba13-m1-8c-16g (1440x900) plus a deterministic sample across macOS/Windows/Linux presets
    const mba13 = hooks.findPreset('mac-mba13-m1-8c-16g');
    assert.ok(mba13, 'mac-mba13-m1-8c-16g must exist');

    const sampledPresets = [mba13];
    const pool = allPresets.filter((p) => p.presetId !== mba13.presetId);
    for (let i = 0; i < Math.min(11, pool.length); i += 1) {
        sampledPresets.push(pool[(i * 7 + randInt(rng, 0, 3)) % pool.length]);
    }

    for (let idx = 0; idx < sampledPresets.length; idx += 1) {
        const preset = sampledPresets[idx];
        for (const mode of [
            { headless: false, cloudMode: false },
            { headless: true, cloudMode: false },
            { headless: false, cloudMode: true }
        ]) {
            const fpSeed = randInt(rng, 1, 0x7fffffff);
            const profile = {
                id: `chaos-geom-${idx}-${mode.headless ? 'hl' : 'hd'}-${mode.cloudMode ? 'cl' : 'lc'}`,
                name: `ChaosGeom_${idx}`,
                persona_id: preset.presetId,
                fp_seed: fpSeed
            };
            const geoLocale = hooks.resolveProfileGeoAndLocale(profile, preset, null);
            const bundle = await hooks.buildCamoufoxLaunchBundle({
                profile,
                preset,
                proxy: null,
                relay: null,
                executablePath: '/nonexistent/firefox',
                browserMajor: '159',
                browserKind: 'firefox',
                geoLocale,
                headless: mode.headless,
                cloudMode: mode.cloudMode
            });

            // Invariant A: Standard ETP self-consistency
            assert.equal(
                bundle.firefoxUserPrefs['privacy.bounceTrackingProtection.mode'],
                0,
                `Expected bounceTrackingProtection.mode=0 for ${preset.presetId}`
            );
            assert.notEqual(
                bundle.firefoxUserPrefs['privacy.trackingprotection.fingerprinting.enabled'],
                false,
                `Stock ETP fingerprinting protection must not be force-disabled for ${preset.presetId}`
            );
            assert.match(
                String(bundle.firefoxUserPrefs['urlclassifier.features.fingerprinting.skipURLs'] || ''),
                /\*:\/\/\*\.stripe\.network\/\*/,
                `Expected Stripe Radar MatchPattern exemption in skipURLs for ${preset.presetId}`
            );

            // Invariant B: Screen & window geometry bounds self-consistency
            const { screen, window: win } = bundle.geometry;
            assert.ok(screen.availWidth <= screen.width, `${preset.presetId}: availWidth <= width`);
            assert.ok(screen.availHeight <= screen.height, `${preset.presetId}: availHeight <= height`);
            assert.ok(win.outerWidth <= screen.availWidth, `${preset.presetId}: outerWidth (${win.outerWidth}) <= availWidth (${screen.availWidth})`);
            assert.ok(win.outerHeight <= screen.availHeight, `${preset.presetId}: outerHeight (${win.outerHeight}) <= availHeight (${screen.availHeight})`);
            assert.ok(win.innerWidth <= win.outerWidth, `${preset.presetId}: innerWidth (${win.innerWidth}) <= outerWidth (${win.outerWidth})`);
            assert.ok(win.innerHeight <= win.outerHeight, `${preset.presetId}: innerHeight (${win.innerHeight}) <= outerHeight (${win.outerHeight})`);

            // Invariant C: Headed local desktop mode reserves >= 48px outerHeight headroom below availHeight
            if (!mode.headless && !mode.cloudMode && screen.availHeight >= 648) {
                assert.ok(
                    win.outerHeight <= screen.availHeight - 48,
                    `${preset.presetId} (seed=${fpSeed}): headed outerHeight (${win.outerHeight}) must be <= availHeight - 48 (${screen.availHeight - 48})`
                );
            }
        }
    }
    assert.equal(unhandledRejections.length, 0);
});
