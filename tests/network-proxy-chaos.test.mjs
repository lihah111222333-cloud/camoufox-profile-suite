// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded Network, Proxy Relay, DNS & Farm Egress Chaos Test Suite.
// 100% self-contained on 127.0.0.1 loopback (zero external internet access).

import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 0. Strict State/Profile Isolation BEFORE importing ../desktop/server.mjs
// ---------------------------------------------------------------------------
const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-net-chaos-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const { getStateDirectory, getDefaultProfilesDirectory } = await import('../src/utils/state-paths.js');
const assertInsideTmpRoot = (label, targetPath) => {
    const rel = path.relative(tmpRoot, fs.realpathSync(targetPath));
    assert.ok(
        rel && !rel.startsWith('..') && !path.isAbsolute(rel),
        `${label} (${targetPath}) must stay strictly inside isolated tmpRoot (${tmpRoot})`
    );
};
assertInsideTmpRoot('resolvedStateDir', getStateDirectory());
assertInsideTmpRoot('resolvedStorageDir', getDefaultProfilesDirectory());
assertInsideTmpRoot(
    'resolvedProfilesDir',
    getDefaultProfilesDirectory({ ...process.env, CAMOUFOX_STORAGE_DIR: '' })
);

const {
    startLocalProxyRelay,
    classifyPrivateOrLoopbackHost,
    evaluateRelayTargetPolicy
} = await import('../desktop/proxy-relay.mjs');

const serverMod = await import('../desktop/server.mjs');
const {
    resolveEffectiveNetworkConfigForProxy,
    __serverTestHooks: hooks
} = serverMod;

const {
    PROXY_HARDENING_PREFS,
    normalizeCamoufoxProxy,
    mergeProxyHardeningPrefs,
    syncReusedProfileGeoMetadata,
    clearStaleLease
} = await import('../farm/core/account-profile.mjs');

const {
    COUNTRY_MATRIX,
    SUPPORTED_COUNTRIES,
    normalizeLocaleList,
    resolveDefaultHeadless,
    buildEnvSlice,
    parseCountryList
} = await import('../farm/core/env-matrix.js');

const {
    normalizeProxyOption,
    buildCamoufoxLaunchOptions: buildNetdCamoufoxLaunchOptions
} = await import('../farm/scripts/netd-batch-gmail.mjs');

const { handleLocales } = await import('camoufox/dist/locales.js');

// ---------------------------------------------------------------------------
// 1. Deterministic Seeded PRNG (CHAOS_SEED, default 20261210) & Safety Guards
// ---------------------------------------------------------------------------
const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261210;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261210;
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

function shuffle(rng, list) {
    const arr = [...list];
    for (let i = arr.length - 1; i > 0; i -= 1) {
        const j = Math.floor(rng() * (i + 1));
        [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
}

const unhandledRejections = [];
const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
};
process.on('unhandledRejection', onUnhandledRejection);

const globalCleanups = new Set();
function trackResource(closeFn) {
    globalCleanups.add(closeFn);
    return closeFn;
}

test.after(async () => {
    for (const closeFn of [...globalCleanups]) {
        globalCleanups.delete(closeFn);
        try {
            await closeFn();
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
// 2. Low-Level Socket & Local Mock Server Helpers (100% Loopback, Clean Teardown)
// ---------------------------------------------------------------------------
function readExactSocket(socket, length, timeoutMs = 4000) {
    return new Promise((resolve, reject) => {
        if (length <= 0) {
            resolve(Buffer.alloc(0));
            return;
        }
        if (!socket.__chaosBuf) socket.__chaosBuf = Buffer.alloc(0);
        if (socket.__chaosBuf.length >= length) {
            const head = socket.__chaosBuf.subarray(0, length);
            socket.__chaosBuf = socket.__chaosBuf.subarray(length);
            resolve(head);
            return;
        }
        let settled = false;
        const finish = (err, buf) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            socket.off('data', onData);
            socket.off('error', onErr);
            socket.off('close', onClose);
            if (err) reject(err);
            else resolve(buf);
        };
        const timer = setTimeout(() => finish(new Error(`readExactSocket timeout (${length}B)`)), timeoutMs);
        timer.unref?.();
        const onData = (chunk) => {
            socket.__chaosBuf = Buffer.concat([socket.__chaosBuf, chunk]);
            if (socket.__chaosBuf.length >= length) {
                const head = socket.__chaosBuf.subarray(0, length);
                socket.__chaosBuf = socket.__chaosBuf.subarray(length);
                finish(null, head);
            }
        };
        const onErr = (err) => finish(err);
        const onClose = () => finish(new Error('socket closed prematurely'));
        socket.on('data', onData);
        socket.on('error', onErr);
        socket.on('close', onClose);
    });
}

function readUntilDelimiter(socket, delimiterBuf, timeoutMs = 4000, maxBytes = 65536) {
    return new Promise((resolve, reject) => {
        if (!socket.__chaosBuf) socket.__chaosBuf = Buffer.alloc(0);
        const check = () => {
            const idx = socket.__chaosBuf.indexOf(delimiterBuf);
            if (idx !== -1) {
                const head = socket.__chaosBuf.subarray(0, idx);
                socket.__chaosBuf = socket.__chaosBuf.subarray(idx + delimiterBuf.length);
                return head;
            }
            return null;
        };
        const immediate = check();
        if (immediate !== null) {
            resolve(immediate);
            return;
        }
        let settled = false;
        const finish = (err, buf) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            socket.off('data', onData);
            socket.off('error', onErr);
            socket.off('close', onClose);
            if (err) reject(err);
            else resolve(buf);
        };
        const timer = setTimeout(() => finish(new Error('readUntilDelimiter timeout')), timeoutMs);
        timer.unref?.();
        const onData = (chunk) => {
            socket.__chaosBuf = Buffer.concat([socket.__chaosBuf, chunk]);
            if (socket.__chaosBuf.length > maxBytes) {
                finish(new Error('readUntilDelimiter maxBytes exceeded'));
                return;
            }
            const found = check();
            if (found !== null) finish(null, found);
        };
        const onErr = (err) => finish(err);
        const onClose = () => finish(new Error('socket closed before delimiter'));
        socket.on('data', onData);
        socket.on('error', onErr);
        socket.on('close', onClose);
    });
}

function readAllSocket(socket, timeoutMs = 4000) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        if (socket.__chaosBuf && socket.__chaosBuf.length > 0) {
            chunks.push(socket.__chaosBuf);
            socket.__chaosBuf = Buffer.alloc(0);
        }
        let settled = false;
        const finish = (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            socket.off('data', onData);
            socket.off('end', onEnd);
            socket.off('close', onEnd);
            socket.off('error', onErr);
            if (err) reject(err);
            else resolve(Buffer.concat(chunks));
        };
        const timer = setTimeout(() => finish(new Error('readAllSocket timeout')), timeoutMs);
        timer.unref?.();
        const onData = (chunk) => chunks.push(chunk);
        const onEnd = () => finish(null);
        const onErr = (err) => {
            // If data was already received before RST, return data; otherwise propagate error
            if (chunks.length > 0) finish(null);
            else finish(err);
        };
        socket.on('data', onData);
        socket.on('end', onEnd);
        socket.on('close', onEnd);
        socket.on('error', onErr);
    });
}

function encodeSocks5TargetAddress(atyp, host, port) {
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(port & 0xffff, 0);
    if (atyp === 0x01) {
        const octets = host.split('.').map((n) => Number.parseInt(n, 10) & 0xff);
        assert.equal(octets.length, 4, `Invalid IPv4 for ATYP=0x01: ${host}`);
        return Buffer.concat([Buffer.from([0x01, ...octets]), portBuf]);
    }
    if (atyp === 0x03) {
        const dom = Buffer.from(host, 'utf8');
        return Buffer.concat([Buffer.from([0x03, dom.length]), dom, portBuf]);
    }
    if (atyp === 0x04) {
        // Parse compact/full IPv6 (including IPv4-mapped ::ffff:a.b.c.d) into 16 bytes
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
        assert.equal(words.length, 8, `Invalid IPv6 for ATYP=0x04: ${host}`);
        const addrBuf = Buffer.alloc(16);
        for (let i = 0; i < 8; i += 1) addrBuf.writeUInt16BE(words[i], i * 2);
        return Buffer.concat([Buffer.from([0x04]), addrBuf, portBuf]);
    }
    throw new Error(`Unsupported test ATYP: ${atyp}`);
}

async function readSocks5AddrFromSocket(socket, timeoutMs = 4000) {
    const atyp = (await readExactSocket(socket, 1, timeoutMs))[0];
    let host = '';
    if (atyp === 0x01) {
        const b = await readExactSocket(socket, 4, timeoutMs);
        host = `${b[0]}.${b[1]}.${b[2]}.${b[3]}`;
    } else if (atyp === 0x03) {
        const len = (await readExactSocket(socket, 1, timeoutMs))[0];
        const name = await readExactSocket(socket, len, timeoutMs);
        host = name.toString('utf8');
    } else if (atyp === 0x04) {
        const b = await readExactSocket(socket, 16, timeoutMs);
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(b.readUInt16BE(i).toString(16));
        host = parts.join(':');
    } else {
        throw new Error(`Unexpected SOCKS5 ATYP=${atyp}`);
    }
    const portBuf = await readExactSocket(socket, 2, timeoutMs);
    return { atyp, host, port: portBuf.readUInt16BE(0) };
}

async function createClosedEphemeralPort() {
    const srv = net.createServer();
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const port = srv.address().port;
    await new Promise((resolve) => srv.close(resolve));
    return port;
}

/**
 * Configurable local mock SOCKS5 upstream server supporting:
 * - fault modes: 'healthy' | 'rst' | 'malformed-greeting' | 'invalid-method'
 *   | 'auth-reject' | 'truncated-greeting' | 'connect-refused' | 'bad-atyp-reply' | 'blackhole'
 * - RFC 1929 username/password verification (records any credential mismatch)
 * - Optional UDP ASSOCIATE echo or STUN XOR-MAPPED-ADDRESS responder
 */
async function startMockSocks5Upstream({
    tag = 'SOCKS5-UP',
    mode = 'healthy',
    username = null,
    password = null,
    delayMs = 0,
    enableUdp = false,
    stunMappedIpv4 = null
} = {}) {
    const sockets = new Set();
    const stats = {
        connections: 0,
        authOk: 0,
        authMismatches: [],
        forwardedTargets: [],
        udpPackets: [],
        closedSockets: 0
    };

    let udpServer = null;
    let udpPort = 0;
    if (enableUdp) {
        udpServer = dgram.createSocket('udp4');
        udpServer.on('message', (msg, rinfo) => {
            if (msg.length < 10) return;
            const atyp = msg[3];
            let host = '';
            let off = 4;
            if (atyp === 0x01 && msg.length >= off + 6) {
                host = `${msg[off]}.${msg[off + 1]}.${msg[off + 2]}.${msg[off + 3]}`;
                off += 4;
            } else if (atyp === 0x03 && msg.length >= off + 1 + msg[off] + 2) {
                const len = msg[off];
                host = msg.subarray(off + 1, off + 1 + len).toString('utf8');
                off += 1 + len;
            } else if (atyp === 0x04 && msg.length >= off + 18) {
                const parts = [];
                for (let i = 0; i < 16; i += 2) parts.push(msg.readUInt16BE(off + i).toString(16));
                host = parts.join(':');
                off += 16;
            } else {
                return;
            }
            const port = msg.readUInt16BE(off);
            const payload = msg.subarray(off + 2);
            stats.udpPackets.push({ host, port, payload });

            if (stunMappedIpv4 && payload.length >= 20 && payload.readUInt16BE(0) === 0x0001 && payload.readUInt32BE(4) === 0x2112a442) {
                const txId = payload.subarray(8, 20);
                const octets = stunMappedIpv4.split('.').map((n) => Number.parseInt(n, 10) & 0xff);
                const stunResp = Buffer.alloc(32);
                stunResp.writeUInt16BE(0x0101, 0); // Binding Success Response
                stunResp.writeUInt16BE(12, 2); // Attr length
                stunResp.writeUInt32BE(0x2112a442, 4);
                txId.copy(stunResp, 8);
                stunResp.writeUInt16BE(0x0020, 20); // XOR-MAPPED-ADDRESS
                stunResp.writeUInt16BE(8, 22);
                stunResp[24] = 0x00;
                stunResp[25] = 0x01; // IPv4
                stunResp.writeUInt16BE(19302 ^ 0x2112, 26);
                stunResp[28] = octets[0] ^ 0x21;
                stunResp[29] = octets[1] ^ 0x12;
                stunResp[30] = octets[2] ^ 0xa4;
                stunResp[31] = octets[3] ^ 0x42;
                const hdr = Buffer.from([0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, (19302 >> 8) & 0xff, 19302 & 0xff]);
                udpServer.send(Buffer.concat([hdr, stunResp]), rinfo.port, rinfo.address);
                return;
            }

            // Echo payload prefixed with tag
            const replyHdr = Buffer.from([0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, (port >> 8) & 0xff, port & 0xff]);
            udpServer.send(Buffer.concat([replyHdr, Buffer.from(`${tag}:UDP:`), payload]), rinfo.port, rinfo.address);
        });
        await new Promise((resolve) => udpServer.bind(0, '127.0.0.1', resolve));
        udpPort = udpServer.address().port;
    }

    const server = net.createServer((socket) => {
        stats.connections += 1;
        sockets.add(socket);
        socket.on('error', () => {});
        socket.once('close', () => {
            sockets.delete(socket);
            stats.closedSockets += 1;
        });

        if (mode === 'rst') {
            if (typeof socket.resetAndDestroy === 'function') socket.resetAndDestroy();
            else socket.destroy();
            return;
        }
        if (mode === 'blackhole') {
            // Drain incoming bytes without replying so TCP FIN/EOF triggers 'close' when relay tears down
            socket.resume();
            return;
        }

        void (async () => {
            try {
                const head = await readExactSocket(socket, 2, 4000);
                if (head[0] !== 0x05) {
                    socket.destroy();
                    return;
                }
                const methods = await readExactSocket(socket, head[1], 4000);

                if (mode === 'malformed-greeting') {
                    socket.write(Buffer.from([0x04, 0x00]));
                    socket.end();
                    return;
                }
                if (mode === 'truncated-greeting') {
                    socket.write(Buffer.from([0x05]));
                    socket.end();
                    return;
                }
                if (mode === 'invalid-method') {
                    socket.write(Buffer.from([0x05, 0xff]));
                    socket.end();
                    return;
                }

                const expectAuth = Boolean(username || password);
                if (expectAuth || mode === 'auth-reject') {
                    if (!methods.includes(0x02)) {
                        socket.write(Buffer.from([0x05, 0xff]));
                        socket.end();
                        return;
                    }
                    socket.write(Buffer.from([0x05, 0x02]));
                    const authHead = await readExactSocket(socket, 2, 4000);
                    const gotUser = (await readExactSocket(socket, authHead[1], 4000)).toString('utf8');
                    const passLen = (await readExactSocket(socket, 1, 4000))[0];
                    const gotPass = (await readExactSocket(socket, passLen, 4000)).toString('utf8');

                    if (mode === 'auth-reject') {
                        socket.write(Buffer.from([0x01, 0x01]));
                        socket.end();
                        return;
                    }
                    if (gotUser !== String(username || '') || gotPass !== String(password || '')) {
                        stats.authMismatches.push({
                            tag,
                            expected: { username: String(username || ''), password: String(password || '') },
                            got: { username: gotUser, password: gotPass }
                        });
                        socket.write(Buffer.from([0x01, 0x01]));
                        socket.end();
                        return;
                    }
                    stats.authOk += 1;
                    socket.write(Buffer.from([0x01, 0x00]));
                } else {
                    socket.write(Buffer.from([0x05, 0x00]));
                }

                const reqHead = await readExactSocket(socket, 3, 4000);
                const cmd = reqHead[1];
                const target = await readSocks5AddrFromSocket(socket, 4000);
                stats.forwardedTargets.push({ cmd, host: target.host, port: target.port });

                if (mode === 'connect-refused') {
                    socket.write(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                    socket.end();
                    return;
                }
                if (mode === 'bad-atyp-reply') {
                    socket.write(Buffer.from([0x05, 0x00, 0x00, 0x99, 0x01, 0x02]));
                    socket.end();
                    return;
                }

                if (cmd === 0x03 && enableUdp) {
                    const reply = Buffer.from([
                        0x05, 0x00, 0x00, 0x01,
                        127, 0, 0, 1,
                        (udpPort >> 8) & 0xff, udpPort & 0xff
                    ]);
                    socket.write(reply);
                    return; // Hold TCP control channel until closed
                }

                if (cmd === 0x01) {
                    socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                    const line = (await readUntilDelimiter(socket, Buffer.from('\n'), 4000)).toString('utf8');
                    if (delayMs > 0) {
                        await new Promise((r) => setTimeout(r, delayMs));
                    }
                    if (!socket.destroyed) {
                        socket.end(`${tag}|${target.host}:${target.port}|${line}\n`);
                    }
                    return;
                }

                socket.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                socket.end();
            } catch {
                try { socket.destroy(); } catch {}
            }
        })();
    });
    server.on('error', () => {});
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    const close = async () => {
        for (const s of [...sockets]) {
            try { s.destroy(); } catch {}
        }
        sockets.clear();
        if (udpServer) {
            try { udpServer.close(); } catch {}
            udpServer = null;
        }
        await new Promise((resolve) => server.close(() => resolve()));
    };
    trackResource(close);
    return { port, udpPort, stats, sockets, close };
}

/**
 * Configurable local mock HTTP proxy upstream supporting:
 * - fault modes: 'healthy' | 'rst' | 'http-407' | 'http-502' | 'garbage-rst' | 'blackhole'
 * - Proxy-Authorization: Basic verification (records any credential mismatch)
 */
async function startMockHttpUpstream({
    tag = 'HTTP-UP',
    mode = 'healthy',
    username = null,
    password = null,
    delayMs = 0
} = {}) {
    const sockets = new Set();
    const stats = {
        connections: 0,
        authOk: 0,
        authMismatches: [],
        forwardedTargets: [],
        closedSockets: 0
    };
    const expectedB64 = (username || password)
        ? Buffer.from(`${username || ''}:${password || ''}`).toString('base64')
        : null;

    const server = net.createServer((socket) => {
        stats.connections += 1;
        sockets.add(socket);
        socket.on('error', () => {});
        socket.once('close', () => {
            sockets.delete(socket);
            stats.closedSockets += 1;
        });

        if (mode === 'rst') {
            if (typeof socket.resetAndDestroy === 'function') socket.resetAndDestroy();
            else socket.destroy();
            return;
        }
        if (mode === 'blackhole') {
            // Drain incoming bytes without replying so TCP FIN/EOF triggers 'close' when relay tears down
            socket.resume();
            return;
        }

        void (async () => {
            try {
                const rawHead = (await readUntilDelimiter(socket, Buffer.from('\r\n\r\n'), 4000)).toString('latin1');
                const lines = rawHead.split('\r\n');
                const [method = '', target = ''] = (lines[0] || '').split(/\s+/);
                const authLine = lines.find((l) => /^proxy-authorization:/i.test(l)) || '';
                const gotAuthVal = authLine ? authLine.slice(authLine.indexOf(':') + 1).trim() : '';

                if (mode === 'http-407') {
                    socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
                    return;
                }
                if (mode === 'http-502') {
                    socket.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
                    return;
                }
                if (mode === 'garbage-rst') {
                    socket.write(Buffer.from([0x16, 0x03, 0xff, 0xde, 0xad, 0xbe, 0xef]));
                    if (typeof socket.resetAndDestroy === 'function') socket.resetAndDestroy();
                    else socket.destroy();
                    return;
                }

                if (expectedB64) {
                    const want = `Basic ${expectedB64}`;
                    if (gotAuthVal !== want) {
                        stats.authMismatches.push({ tag, expected: want, got: gotAuthVal });
                        socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
                        return;
                    }
                    stats.authOk += 1;
                }

                stats.forwardedTargets.push({ method: method.toUpperCase(), target });

                if (method.toUpperCase() === 'CONNECT') {
                    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
                    const payload = (await readUntilDelimiter(socket, Buffer.from('\n'), 4000)).toString('utf8');
                    if (delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
                    if (!socket.destroyed) {
                        socket.end(`${tag}|CONNECT|${target}|${payload}\n`);
                    }
                    return;
                }

                if (delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
                const body = `${tag}|${method.toUpperCase()}|${target}`;
                if (!socket.destroyed) {
                    socket.end(
                        `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`
                    );
                }
            } catch {
                try { socket.destroy(); } catch {}
            }
        })();
    });
    server.on('error', () => {});
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    const close = async () => {
        for (const s of [...sockets]) {
            try { s.destroy(); } catch {}
        }
        sockets.clear();
        await new Promise((resolve) => server.close(() => resolve()));
    };
    trackResource(close);
    return { port, stats, sockets, close };
}

/**
 * Perform a SOCKS5 CONNECT through the local relay and optionally send a line & read response.
 */
async function socks5RequestThroughRelay(relayPort, { atyp = 0x01, host, port, payload = null, timeoutMs = 4000 }) {
    const sock = net.createConnection({ host: '127.0.0.1', port: relayPort, noDelay: true });
    sock.on('error', () => {});
    try {
        await new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('relay connect timeout')), timeoutMs);
            t.unref?.();
            sock.once('connect', () => { clearTimeout(t); resolve(); });
            sock.once('error', (err) => { clearTimeout(t); reject(err); });
        });

        sock.write(Buffer.from([0x05, 0x01, 0x00]));
        const greeting = await readExactSocket(sock, 2, timeoutMs);
        assert.equal(greeting[0], 0x05, 'Relay must respond with SOCKS5 version');
        assert.equal(greeting[1], 0x00, 'Local relay must accept no-auth method');

        const addr = encodeSocks5TargetAddress(atyp, host, port);
        sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addr]));

        let repHead;
        try {
            repHead = await readExactSocket(sock, 3, timeoutMs);
        } catch (err) {
            return { ok: false, rep: null, closedEarly: true, error: err.message };
        }
        const rep = repHead[1];
        await readSocks5AddrFromSocket(sock, timeoutMs).catch(() => null);
        if (rep !== 0x00) {
            return { ok: false, rep, body: '' };
        }
        if (payload !== null) {
            sock.write(`${payload}\n`);
            const data = await readAllSocket(sock, timeoutMs);
            return { ok: true, rep: 0x00, body: data.toString('utf8').trim() };
        }
        return { ok: true, rep: 0x00, body: '' };
    } finally {
        try { sock.destroy(); } catch {}
    }
}

/**
 * Perform an HTTP proxy request (GET or CONNECT) through the local relay.
 */
async function httpProxyRequestThroughRelay(relayPort, { rawRequest, connectPayload = null, timeoutMs = 4000 }) {
    const sock = net.createConnection({ host: '127.0.0.1', port: relayPort, noDelay: true });
    sock.on('error', () => {});
    try {
        await new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('http relay connect timeout')), timeoutMs);
            t.unref?.();
            sock.once('connect', () => { clearTimeout(t); resolve(); });
            sock.once('error', (err) => { clearTimeout(t); reject(err); });
        });
        sock.write(rawRequest);

        if (connectPayload !== null) {
            let head;
            try {
                head = (await readUntilDelimiter(sock, Buffer.from('\r\n\r\n'), timeoutMs)).toString('latin1');
            } catch (err) {
                return { ok: false, statusCode: null, head: '', body: '', error: err.message };
            }
            const statusMatch = head.match(/^HTTP\/\d\.\d\s+(\d{3})/);
            const statusCode = statusMatch ? Number(statusMatch[1]) : null;
            if (statusCode !== 200) {
                return { ok: false, statusCode, head, body: '' };
            }
            sock.write(`${connectPayload}\n`);
            const rest = await readAllSocket(sock, timeoutMs);
            return { ok: true, statusCode, head, body: rest.toString('utf8').trim() };
        }

        let raw;
        try {
            raw = (await readAllSocket(sock, timeoutMs)).toString('latin1');
        } catch (err) {
            return { ok: false, statusCode: null, head: '', body: '', error: err.message };
        }
        if (!raw) {
            return { ok: false, statusCode: null, head: '', body: '', closedEmpty: true };
        }
        const sep = raw.indexOf('\r\n\r\n');
        const head = sep !== -1 ? raw.slice(0, sep) : raw;
        const body = sep !== -1 ? raw.slice(sep + 4) : '';
        const statusMatch = head.match(/^HTTP\/\d\.\d\s+(\d{3})/);
        const statusCode = statusMatch ? Number(statusMatch[1]) : null;
        return { ok: statusCode === 200, statusCode, head, body };
    } finally {
        try { sock.destroy(); } catch {}
    }
}

async function waitForCondition(predicate, timeoutMs = 2000, pollMs = 25) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (predicate()) return true;
        await new Promise((r) => setTimeout(r, pollMs));
    }
    return Boolean(predicate());
}

function findGuaranteedDeadPid(rng) {
    const candidates = [999999, 1999999, 2999999, 3500001];
    for (let i = 0; i < 12; i += 1) {
        candidates.push(randInt(rng, 800000, 3900000));
    }
    for (const pid of candidates) {
        if (pid === process.pid || pid === process.ppid) continue;
        try {
            process.kill(pid, 0);
        } catch (err) {
            if (err && err.code === 'ESRCH') return pid;
        }
    }
    throw new Error('Could not find a guaranteed-dead PID (ESRCH)');
}

// ---------------------------------------------------------------------------
// Suite 1A: Mock SOCKS5 & HTTP Upstream Fault-Injection Chaos
// ---------------------------------------------------------------------------
test(`Chaos Suite 1A (seed=${CHAOS_SEED}): SOCKS5 & HTTP upstream fault-injection (ECONNREFUSED, RST, malformed greeting, 0xFF, auth reject, blackhole cancel)`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1a01);
    const rejectionsBefore = unhandledRejections.length;

    // (a) Immediate connection refused (ECONNREFUSED)
    const closedPort = await createClosedEphemeralPort();
    const refusedSocksRelay = await startLocalProxyRelay({
        kind: 'socks5',
        host: '127.0.0.1',
        port: closedPort,
        username: 'u',
        password: 'p'
    });
    const refusedHttpRelay = await startLocalProxyRelay({
        kind: 'http',
        host: '127.0.0.1',
        port: closedPort,
        username: 'u',
        password: 'p'
    });
    try {
        const sRes = await socks5RequestThroughRelay(refusedSocksRelay.port, {
            atyp: 0x01,
            host: '198.51.100.10',
            port: 80,
            payload: 'hello'
        });
        assert.equal(sRes.ok, false, 'SOCKS5 ECONNREFUSED upstream must fail');
        assert.ok(sRes.rep !== 0x00, `Expected non-zero SOCKS5 error rep or early close, got ${sRes.rep}`);

        const hRes = await httpProxyRequestThroughRelay(refusedHttpRelay.port, {
            rawRequest: 'GET http://198.51.100.10/ping HTTP/1.1\r\nHost: 198.51.100.10\r\n\r\n'
        });
        assert.equal(hRes.ok, false, 'HTTP ECONNREFUSED upstream must fail cleanly');
    } finally {
        refusedSocksRelay?.close();
        refusedHttpRelay?.close();
    }

    // (b) SOCKS5 fault modes: RST, malformed greeting, truncated greeting, 0xFF invalid method, 0x01 auth rejection, connect refused, bad ATYP
    const socksFaultModes = shuffle(rng, [
        'rst',
        'malformed-greeting',
        'truncated-greeting',
        'invalid-method',
        'auth-reject',
        'connect-refused',
        'bad-atyp-reply'
    ]);

    for (const faultMode of socksFaultModes) {
        const mockUp = await startMockSocks5Upstream({
            tag: `FAULT-${faultMode}`,
            mode: faultMode,
            username: 'chaos-user',
            password: 'chaos-pass'
        });
        const relay = await startLocalProxyRelay({
            kind: 'socks5',
            host: '127.0.0.1',
            port: mockUp.port,
            username: 'chaos-user',
            password: 'chaos-pass'
        });
        try {
            // Run a small concurrent burst (4 parallel requests) per fault mode
            const results = await Promise.all(
                Array.from({ length: 4 }, (_, idx) =>
                    socks5RequestThroughRelay(relay.port, {
                        atyp: idx % 2 === 0 ? 0x01 : 0x03,
                        host: idx % 2 === 0 ? '198.51.100.25' : 'chaos-target.example',
                        port: 443,
                        payload: `burst-${idx}`
                    })
                )
            );
            for (const r of results) {
                assert.equal(r.ok, false, `SOCKS5 fault mode "${faultMode}" must not succeed`);
                if (faultMode === 'connect-refused') {
                    assert.equal(r.rep, 0x05, 'connect-refused fault must propagate SOCKS5 rep=0x05');
                } else {
                    assert.ok(r.rep !== 0x00, `Fault mode "${faultMode}" must return error rep or close`);
                }
            }
            assert.ok(mockUp.stats.connections >= 4, `Mock upstream (${faultMode}) must have received burst`);
        } finally {
            relay?.close();
            await mockUp.close();
        }
    }

    // (b2) HTTP upstream fault modes: RST, 407, 502, garbage-rst
    const httpFaultModes = shuffle(rng, ['rst', 'http-407', 'http-502', 'garbage-rst']);
    for (const faultMode of httpFaultModes) {
        const mockUp = await startMockHttpUpstream({
            tag: `HTTP-FAULT-${faultMode}`,
            mode: faultMode,
            username: 'hu',
            password: 'hp'
        });
        const relay = await startLocalProxyRelay({
            kind: 'http',
            host: '127.0.0.1',
            port: mockUp.port,
            username: 'hu',
            password: 'hp'
        });
        try {
            const getRes = await httpProxyRequestThroughRelay(relay.port, {
                rawRequest: 'GET http://198.51.100.26/test HTTP/1.1\r\nHost: 198.51.100.26\r\n\r\n'
            });
            assert.equal(getRes.ok, false, `HTTP GET fault mode "${faultMode}" must not succeed`);
            if (faultMode === 'http-407') assert.equal(getRes.statusCode, 407);
            if (faultMode === 'http-502') assert.equal(getRes.statusCode, 502);

            const connRes = await httpProxyRequestThroughRelay(relay.port, {
                rawRequest: 'CONNECT 198.51.100.26:443 HTTP/1.1\r\nHost: 198.51.100.26:443\r\n\r\n',
                connectPayload: 'ping'
            });
            assert.equal(connRes.ok, false, `HTTP CONNECT fault mode "${faultMode}" must not succeed`);
        } finally {
            relay?.close();
            await mockUp.close();
        }
    }

    // (c) Blackhole / stalled upstream socket + partial client stall:
    //     Verify clean bounded cancellation and full socket/timer teardown on relay.close()
    const blackholeSocksUp = await startMockSocks5Upstream({ tag: 'BH-S5', mode: 'blackhole' });
    const blackholeHttpUp = await startMockHttpUpstream({ tag: 'BH-HTTP', mode: 'blackhole' });
    const bhSocksRelay = await startLocalProxyRelay({
        kind: 'socks5',
        host: '127.0.0.1',
        port: blackholeSocksUp.port,
        username: 'u',
        password: 'p'
    });
    const bhHttpRelay = await startLocalProxyRelay({
        kind: 'http',
        host: '127.0.0.1',
        port: blackholeHttpUp.port,
        username: 'u',
        password: 'p'
    });
    const danglingClients = [];
    try {
        // 1. HTTP blackhole: client connects, sends CONNECT, then cancels -> upstream socket MUST close promptly
        const httpClient = net.createConnection({ host: '127.0.0.1', port: bhHttpRelay.port });
        danglingClients.push(httpClient);
        httpClient.on('error', () => {});
        await new Promise((resolve) => httpClient.once('connect', resolve));
        httpClient.write('CONNECT 198.51.100.30:443 HTTP/1.1\r\nHost: 198.51.100.30:443\r\n\r\n');
        const httpUpAccepted = await waitForCondition(() => blackholeHttpUp.stats.connections >= 1, 1500);
        assert.equal(httpUpAccepted, true, 'Blackhole HTTP upstream should accept stalled tunnel');
        await new Promise((r) => setTimeout(r, 80));
        httpClient.destroy();
        const httpUpClosed = await waitForCondition(() => blackholeHttpUp.sockets.size === 0, 1500);
        assert.equal(httpUpClosed, true, 'Cancelling client on blackholed HTTP relay must promptly close upstream socket');

        // 2. SOCKS5 blackhole: client sends greeting + CONNECT + partial stalled client -> relay.close() tears down cleanly
        const s5Client = net.createConnection({ host: '127.0.0.1', port: bhSocksRelay.port });
        danglingClients.push(s5Client);
        s5Client.on('error', () => {});
        await new Promise((resolve) => s5Client.once('connect', resolve));
        s5Client.write(Buffer.from([0x05, 0x01, 0x00]));
        await readExactSocket(s5Client, 2, 1500);
        s5Client.write(Buffer.concat([
            Buffer.from([0x05, 0x01, 0x00]),
            encodeSocks5TargetAddress(0x01, '198.51.100.31', 443)
        ]));
        // Also open a second client that stalls mid-handshake (1 byte only)
        const s5PartialClient = net.createConnection({ host: '127.0.0.1', port: bhSocksRelay.port });
        danglingClients.push(s5PartialClient);
        s5PartialClient.on('error', () => {});
        await new Promise((resolve) => s5PartialClient.once('connect', resolve));
        s5PartialClient.write(Buffer.from([0x05]));

        const s5UpAccepted = await waitForCondition(() => blackholeSocksUp.stats.connections >= 1, 1500);
        assert.equal(s5UpAccepted, true, 'Blackhole SOCKS5 upstream should accept stalled connection');
        await new Promise((r) => setTimeout(r, 80));

        // Closing relay must immediately cancel all stalled handshakes and close blackholed upstream sockets
        const t0 = Date.now();
        bhSocksRelay.close();
        bhHttpRelay.close();
        const s5UpClosed = await waitForCondition(() => blackholeSocksUp.sockets.size === 0, 1500);
        const teardownMs = Date.now() - t0;
        assert.equal(s5UpClosed, true, 'relay.close() must promptly destroy all blackholed SOCKS5 upstream sockets');
        assert.ok(teardownMs < 1500, `Blackhole relay teardown must be bounded, took ${teardownMs}ms`);
    } finally {
        for (const c of danglingClients) {
            try { c.destroy(); } catch {}
        }
        bhSocksRelay?.close();
        bhHttpRelay?.close();
        await blackholeSocksUp.close();
        await blackholeHttpUp.close();
    }

    assert.equal(
        unhandledRejections.length,
        rejectionsBefore,
        `Zero unhandled rejections allowed during fault injection, got: ${unhandledRejections.slice(rejectionsBefore).map(String).join('; ')}`
    );
});

// ---------------------------------------------------------------------------
// Suite 1B: Rapid setUpstream() Hot-Swap Chaos Under Concurrent In-Flight Load
// ---------------------------------------------------------------------------
test(`Chaos Suite 1B (seed=${CHAOS_SEED}): rapid setUpstream() hot-swap under concurrent SOCKS5 & HTTP in-flight requests`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1b02);
    const rejectionsBefore = unhandledRejections.length;

    // ---- Part 1: SOCKS5 hot-swap between upstream A and upstream B (distinct auth + ports) ----
    const s5PassA = `passA_${CHAOS_SEED}_${randInt(rng, 1000, 9999)}`;
    const s5PassB = `passB_${CHAOS_SEED}_${randInt(rng, 1000, 9999)}`;

    const socksA = await startMockSocks5Upstream({
        tag: 'S5_UP_A',
        mode: 'healthy',
        username: 'alpha-user',
        password: s5PassA,
        delayMs: randInt(rng, 8, 22)
    });
    const socksB = await startMockSocks5Upstream({
        tag: 'S5_UP_B',
        mode: 'healthy',
        username: 'beta-user',
        password: s5PassB,
        delayMs: randInt(rng, 8, 22)
    });
    const socksRelay = await startLocalProxyRelay({
        kind: 'socks5',
        host: '127.0.0.1',
        port: socksA.port,
        username: 'alpha-user',
        password: s5PassA
    });

    try {
        // Invalid setUpstream calls must return false and leave upstream A intact
        assert.equal(socksRelay.setUpstream(null), false);
        assert.equal(socksRelay.setUpstream({}), false);
        assert.equal(
            socksRelay.setUpstream({ kind: 'http', host: '127.0.0.1', port: socksB.port }),
            false,
            'SOCKS5 relay must reject protocol-mismatched HTTP upstream'
        );

        // Baseline: route hits A
        const pre = await socks5RequestThroughRelay(socksRelay.port, {
            atyp: 0x01,
            host: '198.51.100.40',
            port: 80,
            payload: 'pre-swap'
        });
        assert.equal(pre.ok, true, `Baseline SOCKS5 request to A failed: ${JSON.stringify(pre)}`);
        assert.ok(pre.body.startsWith('S5_UP_A|'), `Expected S5_UP_A, got ${pre.body}`);

        // Fire staggered concurrent in-flight waves while rapidly toggling A <-> B and landing on B
        const wavePromises = [];
        const launchS5Batch = (offset, count) => {
            for (let j = 0; j < count; j += 1) {
                const idx = offset + j;
                wavePromises.push(
                    socks5RequestThroughRelay(socksRelay.port, {
                        atyp: idx % 2 === 0 ? 0x01 : 0x03,
                        host: idx % 2 === 0 ? '198.51.100.41' : 'swap-test.example',
                        port: 443,
                        payload: `wave-${idx}`
                    })
                );
            }
        };
        launchS5Batch(0, 6);
        await new Promise((r) => setTimeout(r, 6));
        assert.equal(
            socksRelay.setUpstream({ kind: 'socks5h', host: '127.0.0.1', port: socksB.port, username: 'beta-user', password: s5PassB }),
            true,
            'Valid socks5h setUpstream() to B must return true'
        );
        launchS5Batch(6, 6);
        await new Promise((r) => setTimeout(r, 6));
        assert.equal(
            socksRelay.setUpstream({ kind: 'socks5', host: '127.0.0.1', port: socksA.port, username: 'alpha-user', password: s5PassA }),
            true,
            'Valid socks5 setUpstream() back to A must return true'
        );
        launchS5Batch(12, 6);
        await new Promise((r) => setTimeout(r, 6));
        assert.equal(
            socksRelay.setUpstream({ kind: 'socks5', host: '127.0.0.1', port: socksB.port, username: 'beta-user', password: s5PassB }),
            true,
            'Final socks5 setUpstream() to B must return true'
        );
        launchS5Batch(18, 6);
        const waveResults = await Promise.all(wavePromises);

        assert.deepEqual(
            socksA.stats.authMismatches,
            [],
            `SOCKS5 upstream A received mismatched/cross-contaminated credentials during hot-swap: ${JSON.stringify(socksA.stats.authMismatches)}`
        );
        assert.deepEqual(
            socksB.stats.authMismatches,
            [],
            `SOCKS5 upstream B received mismatched/cross-contaminated credentials during hot-swap: ${JSON.stringify(socksB.stats.authMismatches)}`
        );
        for (const [idx, r] of waveResults.entries()) {
            assert.equal(r.ok, true, `SOCKS5 hot-swap wave request #${idx} failed: ${JSON.stringify(r)}`);
            assert.ok(
                r.body.startsWith('S5_UP_A|') || r.body.startsWith('S5_UP_B|'),
                `Unexpected SOCKS5 wave response: ${r.body}`
            );
        }

        // Post-swap: 100% of new requests MUST land on B with beta-user credentials
        const postResults = await Promise.all(
            Array.from({ length: 6 }, (_, i) =>
                socks5RequestThroughRelay(socksRelay.port, {
                    atyp: 0x01,
                    host: '198.51.100.42',
                    port: 80,
                    payload: `post-${i}`
                })
            )
        );
        for (const r of postResults) {
            assert.equal(r.ok, true, `Post-swap SOCKS5 request failed: ${JSON.stringify(r)}`);
            assert.ok(r.body.startsWith('S5_UP_B|'), `Post-swap SOCKS5 must route exclusively to B, got ${r.body}`);
        }
    } finally {
        socksRelay?.close();
        await socksA.close();
        await socksB.close();
    }

    // ---- Part 2: HTTP hot-swap between upstream A and upstream B (distinct auth + ports) ----
    const httpPassA = `hPassA_${CHAOS_SEED}_${randInt(rng, 1000, 9999)}`;
    const httpPassB = `hPassB_${CHAOS_SEED}_${randInt(rng, 1000, 9999)}`;
    const httpA = await startMockHttpUpstream({
        tag: 'HTTP_UP_A',
        mode: 'healthy',
        username: 'h-alpha',
        password: httpPassA,
        delayMs: 12
    });
    const httpB = await startMockHttpUpstream({
        tag: 'HTTP_UP_B',
        mode: 'healthy',
        username: 'h-beta',
        password: httpPassB,
        delayMs: 12
    });
    const httpRelay = await startLocalProxyRelay({
        kind: 'http',
        host: '127.0.0.1',
        port: httpA.port,
        username: 'h-alpha',
        password: httpPassA
    });

    try {
        assert.equal(
            httpRelay.setUpstream({ kind: 'socks5', host: '127.0.0.1', port: httpB.port }),
            false,
            'HTTP relay must reject protocol-mismatched SOCKS5 upstream'
        );

        const preHttp = await httpProxyRequestThroughRelay(httpRelay.port, {
            rawRequest: 'GET http://198.51.100.50/pre HTTP/1.1\r\nHost: 198.51.100.50\r\n\r\n'
        });
        assert.equal(preHttp.ok, true);
        assert.ok(preHttp.body.startsWith('HTTP_UP_A|'), `Expected HTTP_UP_A, got ${preHttp.body}`);

        const httpWave = [];
        const launchHttpBatch = (offset, count) => {
            for (let j = 0; j < count; j += 1) {
                const idx = offset + j;
                if (idx % 2 === 0) {
                    httpWave.push(
                        httpProxyRequestThroughRelay(httpRelay.port, {
                            rawRequest: `GET http://198.51.100.51/w${idx} HTTP/1.1\r\nHost: 198.51.100.51\r\n\r\n`
                        })
                    );
                } else {
                    httpWave.push(
                        httpProxyRequestThroughRelay(httpRelay.port, {
                            rawRequest: 'CONNECT 198.51.100.51:443 HTTP/1.1\r\nHost: 198.51.100.51:443\r\n\r\n',
                            connectPayload: `hw-${idx}`
                        })
                    );
                }
            }
        };
        launchHttpBatch(0, 6);
        await new Promise((r) => setTimeout(r, 6));
        assert.equal(
            httpRelay.setUpstream({ kind: 'http', host: '127.0.0.1', port: httpB.port, username: 'h-beta', password: httpPassB }),
            true
        );
        launchHttpBatch(6, 6);
        await new Promise((r) => setTimeout(r, 6));
        assert.equal(
            httpRelay.setUpstream({ kind: 'http', host: '127.0.0.1', port: httpA.port, username: 'h-alpha', password: httpPassA }),
            true
        );
        launchHttpBatch(12, 6);
        await new Promise((r) => setTimeout(r, 6));
        assert.equal(
            httpRelay.setUpstream({ kind: 'http', host: '127.0.0.1', port: httpB.port, username: 'h-beta', password: httpPassB }),
            true
        );
        launchHttpBatch(18, 6);
        const httpWaveResults = await Promise.all(httpWave);

        assert.deepEqual(
            httpA.stats.authMismatches,
            [],
            `HTTP upstream A received mismatched credentials during hot-swap: ${JSON.stringify(httpA.stats.authMismatches)}`
        );
        assert.deepEqual(
            httpB.stats.authMismatches,
            [],
            `HTTP upstream B received mismatched credentials during hot-swap: ${JSON.stringify(httpB.stats.authMismatches)}`
        );
        for (const [idx, r] of httpWaveResults.entries()) {
            assert.equal(r.ok, true, `HTTP hot-swap wave #${idx} failed: ${JSON.stringify(r)}`);
            assert.ok(r.body.startsWith('HTTP_UP_A|') || r.body.startsWith('HTTP_UP_B|'), `Unexpected HTTP body: ${r.body}`);
        }

        const postHttp = await Promise.all(
            Array.from({ length: 6 }, (_, i) =>
                httpProxyRequestThroughRelay(httpRelay.port, {
                    rawRequest: `GET http://198.51.100.52/post${i} HTTP/1.1\r\nHost: 198.51.100.52\r\n\r\n`
                })
            )
        );
        for (const r of postHttp) {
            assert.equal(r.ok, true);
            assert.ok(r.body.startsWith('HTTP_UP_B|'), `Post-swap HTTP must route exclusively to B, got ${r.body}`);
        }
    } finally {
        httpRelay?.close();
        await httpA.close();
        await httpB.close();
    }

    assert.equal(unhandledRejections.length, rejectionsBefore, 'Zero unhandled rejections allowed during setUpstream hot-swap');
});

// ---------------------------------------------------------------------------
// Suite 1C: SSRF / Loopback / RFC1918 / Link-Local Escape Chaos
// ---------------------------------------------------------------------------
test(`Chaos Suite 1C (seed=${CHAOS_SEED}): SSRF, loopback & RFC1918 escape chaos through live SOCKS5/HTTP relays (TCP + UDP)`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1c03);

    // 1. Direct classifier & policy invariants
    const requiredBlockedHosts = [
        ['127.0.0.1', 'loopback'],
        ['localhost', 'loopback'],
        ['[::1]', 'loopback'],
        ['169.254.169.254', 'link-local'],
        ['10.0.0.1', 'rfc1918'],
        ['192.168.1.1', 'rfc1918'],
        ['0.0.0.0', 'loopback'],
        ['172.16.0.1', 'rfc1918'],
        ['sub.localhost', 'loopback'],
        ['localhost.', 'loopback'],
        ['127.255.255.254', 'loopback'],
        ['::', 'loopback'],
        ['[::ffff:127.0.0.1]', 'loopback'],
        ['[::ffff:10.0.0.1]', 'rfc1918'],
        ['[::ffff:169.254.169.254]', 'link-local'],
        ['[::ffff:192.168.1.1]', 'rfc1918'],
        ['[fe80::1%en0]', 'link-local'],
        ['[fc00::1]', 'ula'],
        ['[fd12:3456:789a::1]', 'ula'],
        ['100.64.0.1', 'cgnat'],
        ['172.31.255.254', 'rfc1918'],
        ['10.255.255.254', 'rfc1918'],
        ['0.1.2.3', 'loopback']
    ];
    for (const [host, expectedCat] of requiredBlockedHosts) {
        assert.equal(
            classifyPrivateOrLoopbackHost(host),
            expectedCat,
            `classifyPrivateOrLoopbackHost(${host}) must classify as ${expectedCat}`
        );
        const pol = evaluateRelayTargetPolicy(host, 80, { blockPrivateTargets: true, allowLoopbackCallbacks: false });
        assert.equal(pol.blocked, true, `evaluateRelayTargetPolicy(${host}:80) must block`);
        assert.equal(pol.directLocalLoopback, false, `evaluateRelayTargetPolicy(${host}:80) must not allow direct loopback`);
    }

    // Negative controls: public targets must NOT be classified private
    for (const pub of ['93.184.216.34', '198.51.100.5', '172.15.255.254', '172.32.0.1', '100.63.255.255', '100.128.0.1', 'example.com', '[2606:4700:4700::1111]']) {
        assert.equal(classifyPrivateOrLoopbackHost(pub), null, `Public target ${pub} must not be classified private`);
        assert.equal(evaluateRelayTargetPolicy(pub, 443, { blockPrivateTargets: true }).blocked, false);
    }

    // Protected ports & critical local admin ports must ALWAYS be blocked even with allowLoopbackCallbacks: true
    for (const criticalPort of [22, 445, 2375, 6379, 9222, 11434]) {
        const pol = evaluateRelayTargetPolicy('127.0.0.1', criticalPort, {
            blockPrivateTargets: true,
            allowLoopbackCallbacks: true
        });
        assert.equal(pol.blocked, true, `Critical local admin port ${criticalPort} must remain blocked`);
    }
    const protOverride = evaluateRelayTargetPolicy('127.0.0.1', 54321, {
        blockPrivateTargets: true,
        protectedPorts: new Set([54321]),
        allowedLoopbackPorts: new Set([54321]),
        allowLoopbackCallbacks: true
    });
    assert.equal(protOverride.blocked, true, 'protectedPorts must override allowedLoopbackPorts and allowLoopbackCallbacks');
    assert.equal(protOverride.reason, 'protected-loopback-port');

    // 2. Local canary TCP server on 127.0.0.1 to detect ANY direct-egress bypass!
    let canaryHits = 0;
    const canarySockets = new Set();
    const canaryServer = net.createServer((sock) => {
        canaryHits += 1;
        canarySockets.add(sock);
        sock.once('close', () => canarySockets.delete(sock));
        sock.end('CANARY_BREACH\n');
    });
    await new Promise((resolve) => canaryServer.listen(0, '127.0.0.1', resolve));
    const canaryPort = canaryServer.address().port;
    const closeCanary = async () => {
        for (const s of [...canarySockets]) { try { s.destroy(); } catch {} }
        canarySockets.clear();
        await new Promise((resolve) => canaryServer.close(() => resolve()));
    };
    trackResource(closeCanary);

    const mockS5Up = await startMockSocks5Upstream({ tag: 'SSRF-S5-UP', mode: 'healthy', enableUdp: true });
    const mockHttpUp = await startMockHttpUpstream({ tag: 'SSRF-HTTP-UP', mode: 'healthy' });
    const s5Relay = await startLocalProxyRelay(
        { kind: 'socks5', host: '127.0.0.1', port: mockS5Up.port },
        { blockPrivateTargets: true, allowLoopbackCallbacks: false, blockUdp: false }
    );
    const httpRelay = await startLocalProxyRelay(
        { kind: 'http', host: '127.0.0.1', port: mockHttpUp.port },
        { blockPrivateTargets: true, allowLoopbackCallbacks: false }
    );

    try {
        const ssrfCases = shuffle(rng, [
            { host: '127.0.0.1', port: canaryPort, socksAtyps: [0x01, 0x03], httpHost: '127.0.0.1' },
            { host: 'localhost', port: canaryPort, socksAtyps: [0x03], httpHost: 'localhost' },
            { host: 'sub.localhost', port: canaryPort, socksAtyps: [0x03], httpHost: 'sub.localhost' },
            { host: '::1', port: canaryPort, socksAtyps: [0x04, 0x03], httpHost: '[::1]' },
            { host: '[::1]', port: canaryPort, socksAtyps: [0x03], httpHost: '[::1]' },
            { host: '::ffff:127.0.0.1', port: canaryPort, socksAtyps: [0x04, 0x03], httpHost: '[::ffff:127.0.0.1]' },
            { host: '169.254.169.254', port: 80, socksAtyps: [0x01, 0x03], httpHost: '169.254.169.254' },
            { host: '10.0.0.1', port: 80, socksAtyps: [0x01, 0x03], httpHost: '10.0.0.1' },
            { host: '192.168.1.1', port: 8080, socksAtyps: [0x01, 0x03], httpHost: '192.168.1.1' },
            { host: '0.0.0.0', port: canaryPort, socksAtyps: [0x01, 0x03], httpHost: '0.0.0.0' },
            { host: '172.16.0.1', port: 443, socksAtyps: [0x01, 0x03], httpHost: '172.16.0.1' },
            { host: '100.64.0.1', port: 80, socksAtyps: [0x01, 0x03], httpHost: '100.64.0.1' },
            { host: 'fe80::1', port: 80, socksAtyps: [0x04], httpHost: '[fe80::1]' },
            { host: 'fc00::1', port: 80, socksAtyps: [0x04], httpHost: '[fc00::1]' },
            // Self-loopback to the relay's own port
            { host: '127.0.0.1', port: s5Relay.port, socksAtyps: [0x01], httpHost: '127.0.0.1' }
        ]);

        for (const c of ssrfCases) {
            // Test through SOCKS5 relay across all applicable ATYP encodings
            for (const atyp of c.socksAtyps) {
                const res = await socks5RequestThroughRelay(s5Relay.port, {
                    atyp,
                    host: c.host,
                    port: c.port,
                    payload: 'ssrf-probe'
                });
                assert.equal(res.ok, false, `SOCKS5 SSRF target ${c.host}:${c.port} (atyp=${atyp}) MUST be blocked`);
                assert.equal(res.rep, 0x02, `SOCKS5 SSRF target ${c.host}:${c.port} (atyp=${atyp}) must return rep=0x02, got ${res.rep}`);
            }

            // Test through HTTP relay via CONNECT
            const connRes = await httpProxyRequestThroughRelay(httpRelay.port, {
                rawRequest: `CONNECT ${c.httpHost}:${c.port} HTTP/1.1\r\nHost: ${c.httpHost}:${c.port}\r\n\r\n`,
                connectPayload: 'ssrf-probe'
            });
            assert.equal(connRes.ok, false, `HTTP CONNECT SSRF ${c.httpHost}:${c.port} MUST be blocked`);
            assert.equal(connRes.statusCode, 403, `HTTP CONNECT SSRF ${c.httpHost}:${c.port} must return 403, got ${connRes.statusCode}`);

            // Test through HTTP relay via plain GET absolute-form
            const getRes = await httpProxyRequestThroughRelay(httpRelay.port, {
                rawRequest: `GET http://${c.httpHost}:${c.port}/latest/meta-data/ HTTP/1.1\r\nHost: ${c.httpHost}:${c.port}\r\n\r\n`
            });
            assert.equal(getRes.ok, false, `HTTP GET SSRF ${c.httpHost}:${c.port} MUST be blocked`);
            assert.equal(getRes.statusCode, 403, `HTTP GET SSRF ${c.httpHost}:${c.port} must return 403, got ${getRes.statusCode}`);
        }

        assert.equal(canaryHits, 0, `Direct-egress bypass detected! Canary server hit ${canaryHits} time(s)`);
        assert.deepEqual(
            mockS5Up.stats.forwardedTargets,
            [],
            `Private targets leaked to SOCKS5 upstream: ${JSON.stringify(mockS5Up.stats.forwardedTargets)}`
        );
        assert.deepEqual(
            mockHttpUp.stats.forwardedTargets,
            [],
            `Private targets leaked to HTTP upstream: ${JSON.stringify(mockHttpUp.stats.forwardedTargets)}`
        );

        // Verify SOCKS5 UDP ASSOCIATE also drops all private/loopback datagrams while forwarding public ones
        const ctrl = net.createConnection({ host: '127.0.0.1', port: s5Relay.port });
        const clientUdp = dgram.createSocket('udp4');
        try {
            await new Promise((resolve) => ctrl.once('connect', resolve));
            ctrl.write(Buffer.from([0x05, 0x01, 0x00]));
            await readExactSocket(ctrl, 2, 2000);
            ctrl.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            const uHead = await readExactSocket(ctrl, 3, 2000);
            assert.equal(uHead[1], 0x00, 'UDP ASSOCIATE must succeed');
            const relayUdpBind = await readSocks5AddrFromSocket(ctrl, 2000);
            assert.ok(relayUdpBind.port > 0);

            await new Promise((resolve) => clientUdp.bind(0, '127.0.0.1', resolve));
            const privateUdpTargets = [
                { atyp: 0x01, host: '127.0.0.1', port: 53 },
                { atyp: 0x01, host: '169.254.169.254', port: 53 },
                { atyp: 0x01, host: '10.0.0.1', port: 53 },
                { atyp: 0x01, host: '192.168.1.1', port: 53 },
                { atyp: 0x01, host: '172.16.0.1', port: 53 },
                { atyp: 0x03, host: 'localhost', port: 53 },
                { atyp: 0x04, host: '::1', port: 53 }
            ];
            for (const t of privateUdpTargets) {
                const pkt = Buffer.concat([
                    Buffer.from([0x00, 0x00, 0x00]),
                    encodeSocks5TargetAddress(t.atyp, t.host, t.port),
                    Buffer.from('PRIVATE_UDP_PROBE')
                ]);
                clientUdp.send(pkt, relayUdpBind.port, '127.0.0.1');
            }
            // Send 1 public UDP packet as a synchronization barrier
            const pubPkt = Buffer.concat([
                Buffer.from([0x00, 0x00, 0x00]),
                encodeSocks5TargetAddress(0x01, '198.51.100.99', 53),
                Buffer.from('PUBLIC_UDP_OK')
            ]);
            const udpReplyPromise = new Promise((resolve, reject) => {
                const timer = setTimeout(() => reject(new Error('Public UDP echo timed out')), 2500);
                timer.unref?.();
                clientUdp.once('message', (msg) => {
                    clearTimeout(timer);
                    resolve(msg.toString('utf8'));
                });
            });
            clientUdp.send(pubPkt, relayUdpBind.port, '127.0.0.1');
            const echoStr = await udpReplyPromise;
            assert.ok(echoStr.includes('SSRF-S5-UP:UDP:PUBLIC_UDP_OK'), `Expected public UDP echo, got ${echoStr}`);
            // Every packet seen by mock upstream UDP must ONLY be the public target
            assert.equal(mockS5Up.stats.udpPackets.length, 1, `Private UDP packets leaked to upstream: ${JSON.stringify(mockS5Up.stats.udpPackets)}`);
            assert.equal(mockS5Up.stats.udpPackets[0].host, '198.51.100.99');
        } finally {
            try { clientUdp.close(); } catch {}
            try { ctrl.destroy(); } catch {}
        }

        // Dynamic updateTargetPolicy: adding canaryPort to protectedPorts blocks even if allowLoopbackCallbacks=true
        s5Relay.updateTargetPolicy({ allowLoopbackCallbacks: true, protectedPorts: [canaryPort] });
        const dynBlocked = await socks5RequestThroughRelay(s5Relay.port, {
            atyp: 0x01,
            host: '127.0.0.1',
            port: canaryPort,
            payload: 'should-block'
        });
        assert.equal(dynBlocked.ok, false);
        assert.equal(dynBlocked.rep, 0x02, 'Dynamic protectedPorts must block loopback callback');
        assert.equal(canaryHits, 0, 'Canary server must still have 0 hits after dynamic protectedPorts');
    } finally {
        s5Relay?.close();
        httpRelay?.close();
        await mockS5Up.close();
        await mockHttpUp.close();
        await closeCanary();
    }
});

// ---------------------------------------------------------------------------
// Suite 1D: Adversarial Proxy Credential & Scheme Fuzzing (60+ URLs) + STUN Mismatch Downgrade
// ---------------------------------------------------------------------------
test(`Chaos Suite 1D (seed=${CHAOS_SEED}): 60+ fuzzed proxy URLs across parseSingleProxyLine, buildProxyPrefsObject, resolveEffectiveNetworkConfigForProxy, normalizeCamoufoxProxy, normalizeProxyOption`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1d04);

    // Deterministic edge-case corpus + seeded fuzzed variants (65+ total)
    const fixedCorpus = [
        // Standard & socks5h schemes
        { url: 'socks5h://user:pass@198.51.100.1:1080', expectValid: true, expectKind: 'socks5', expectSocks5hNorm: true },
        { url: 'SOCKS5H://User:Pass@198.51.100.2:1081', expectValid: true, expectKind: 'socks5', expectSocks5hNorm: true },
        { url: 'socks5://user:pass@198.51.100.3:1080', expectValid: true, expectKind: 'socks5' },
        { url: 'http://user:pass@198.51.100.4:8080', expectValid: true, expectKind: 'http' },
        { url: 'https://user:pass@198.51.100.5:8443', expectValid: true, expectKind: 'https' },
        // Raw special chars (@, #, ?, %, :) in password
        { url: 'socks5h://u1:p@ss#1?2%ZZ@198.51.100.10:1080', expectValid: true, expectKind: 'socks5', expectPass: 'p@ss#1?2%ZZ', expectSocks5hNorm: true },
        { url: 'socks5://u2:a@b@c#frag?q=1&k=%20@198.51.100.11:1080', expectValid: true, expectKind: 'socks5', expectPass: 'a@b@c#frag?q=1&k= ' },
        { url: 'http://u3:raw%percent#hash?query@198.51.100.12:3128', expectValid: true, expectKind: 'http', expectPass: 'raw%percent#hash?query' },
        { url: 'https://u4:colon:in:pass@sign@198.51.100.13:8443', expectValid: true, expectKind: 'https', expectPass: 'colon:in:pass@sign' },
        // Password-only auth (:pass@host:port) & username-only auth (user@host:port)
        { url: 'socks5h://:onlypass#1?2@198.51.100.14:1080', expectValid: true, expectKind: 'socks5', expectPass: 'onlypass#1?2', expectSocks5hNorm: true },
        { url: 'http://:secret@198.51.100.15:8080', expectValid: true, expectKind: 'http', expectPass: 'secret' },
        { url: 'socks5h://onlyuser@198.51.100.16:1080', expectValid: true, expectKind: 'socks5', expectSocks5hNorm: true },
        // IPv6 bracketed hosts
        { url: 'socks5h://u:p@[2001:db8::1]:1080', expectValid: true, expectKind: 'socks5', expectHost: '2001:db8::1', expectSocks5hNorm: true },
        { url: 'socks5://[2001:db8:abcd::42]:1080', expectValid: true, expectKind: 'socks5', expectHost: '2001:db8:abcd::42' },
        { url: 'http://u:p@word@[2001:db8::2]:8080', expectValid: true, expectKind: 'http', expectHost: '2001:db8::2' },
        { url: 'https://[::1]:8443', expectValid: true, expectKind: 'https', expectHost: '::1' },
        // Compact / reversed / host:port formats
        { url: 'socks5h://198.51.100.17:1080:cuser:cpass', expectValid: true, expectKind: 'socks5', expectSocks5hNorm: true },
        { url: 'socks5h://198.51.100.18:1080@ruser:rpass', expectValid: true, expectKind: 'socks5', expectSocks5hNorm: true },
        { url: 'socks5h 198.51.100.19:1080:spuser:sppass', expectValid: true, expectKind: 'socks5' },
        // Missing port / out-of-range port / malformed / invalid schemes (must NOT throw!)
        { url: 'socks5h://user:pass@198.51.100.20', expectValid: false },
        { url: 'http://198.51.100.21', expectValid: false },
        { url: 'socks5://198.51.100.22:0', expectValid: false },
        { url: 'socks5://198.51.100.23:65536', expectValid: false },
        { url: 'socks5://198.51.100.24:-1', expectValid: false },
        { url: 'socks5://198.51.100.25:notaport', expectValid: false },
        { url: 'socks5h://[2001:db8::1]', expectValid: false },
        { url: 'ftp://u:p@198.51.100.26:21', expectValid: null },
        { url: 'javascript://alert(1)%0a:80', expectValid: null },
        { url: 'file:///etc/passwd', expectValid: false },
        { url: 'ws://198.51.100.27:8080', expectValid: null },
        { url: '://missing-scheme:1080', expectValid: false },
        { url: '', expectValid: false },
        { url: '   ', expectValid: false },
        { url: '# comment line', expectValid: false },
        { url: '// comment line', expectValid: false },
        { url: 'socks5h://@@@###???%%%:1080', expectValid: false }
    ];

    const schemes = ['socks5h', 'SOCKS5H', 'socks5', 'http', 'https'];
    const specialChars = ['@', '#', '?', '%', ':', '!', '$', '&', '=', '%ZZ', '%2F', '+'];
    const generatedCorpus = [];
    for (let i = 0; i < 36; i += 1) {
        const scheme = pick(rng, schemes);
        const isV6 = i % 6 === 0;
        const host = isV6 ? `[2001:db8::${(i + 10).toString(16)}]` : `198.51.100.${randInt(rng, 30, 240)}`;
        const port = randInt(rng, 1024, 65000);
        const authMode = i % 4;
        let authPart = '';
        if (authMode === 0) {
            const p = `pw${i}${pick(rng, specialChars)}${pick(rng, specialChars)}end`;
            authPart = `usr${i}:${p}@`;
        } else if (authMode === 1) {
            authPart = `:passonly${i}${pick(rng, specialChars)}@`;
        } else if (authMode === 2) {
            authPart = `useronly${i}@`;
        }
        const url = `${scheme}://${authPart}${host}:${port}`;
        generatedCorpus.push({
            url,
            expectValid: true,
            expectKind: scheme.toLowerCase() === 'socks5h' ? 'socks5' : scheme.toLowerCase(),
            expectSocks5hNorm: scheme.toLowerCase() === 'socks5h'
        });
    }

    const allCases = [...fixedCorpus, ...generatedCorpus];
    assert.ok(allCases.length >= 60, `Expected 60+ fuzzed proxy URLs, got ${allCases.length}`);

    for (const tc of allCases) {
        // 1. parseSingleProxyLine — zero uncaught crashes
        let parsed;
        assert.doesNotThrow(() => {
            parsed = hooks.parseSingleProxyLine(tc.url);
        }, `parseSingleProxyLine threw on: ${tc.url}`);

        if (tc.expectValid === true) {
            assert.ok(parsed, `Expected valid parse for ${tc.url}, got null`);
            assert.equal(parsed.kind, tc.expectKind, `Expected kind=${tc.expectKind} for ${tc.url}, got ${parsed.kind}`);
            assert.ok(Number.isInteger(parsed.port) && parsed.port >= 1 && parsed.port <= 65535);
            assert.ok(parsed.host && !parsed.host.startsWith('[') && !parsed.host.endsWith(']'), `Host brackets must be stripped: ${parsed.host}`);
            if (tc.expectHost) assert.equal(parsed.host, tc.expectHost);
            if (tc.expectPass) assert.equal(parsed.password, tc.expectPass, `Credential mismatch for ${tc.url}`);

            // 2. buildProxyPrefsObject — verify DNS leak / fail-closed / localhost hijack invariants
            const prefs = hooks.buildProxyPrefsObject(parsed, { ipv4Only: true });
            assert.equal(prefs['network.proxy.type'], 1);
            assert.equal(prefs['network.proxy.failover_direct'], false, `failover_direct must be false for ${tc.url}`);
            assert.equal(prefs['network.trr.mode'], 5, `network.trr.mode must be 5 for ${tc.url}`);
            assert.equal(prefs['network.proxy.no_proxies_on'], '', `no_proxies_on must be '' for ${tc.url}`);
            assert.equal(prefs['network.proxy.allow_hijacking_localhost'], true);
            if (parsed.kind === 'socks5') {
                assert.equal(prefs['network.proxy.socks_remote_dns'], true, `socks_remote_dns must be true for ${tc.url}`);
                assert.equal(prefs['network.proxy.socks'], parsed.host);
                assert.equal(prefs['network.proxy.socks_port'], parsed.port);
            }
        } else if (tc.expectValid === false) {
            assert.equal(parsed, null, `Expected null parse for invalid URL: ${tc.url}, got ${JSON.stringify(parsed)}`);
        }

        // 3. resolveEffectiveNetworkConfigForProxy — zero uncaught crashes (no last_ip so zero external probes)
        const proxyCandidate = parsed
            ? { ...parsed, kind: tc.expectSocks5hNorm ? 'socks5h' : parsed.kind }
            : { kind: 'socks5h', host: tc.url, port: 0 };
        const netCfg = await resolveEffectiveNetworkConfigForProxy(proxyCandidate, { udp_mode: 'socks5-udp' });
        assert.equal(typeof netCfg, 'object');
        assert.equal(netCfg.udp_mode, 'socks5-udp');

        // 4. normalizeCamoufoxProxy — zero crashes, socks5h:// -> socks5://, input object immutable
        let normStr;
        let normObj;
        const rawObj = { server: tc.url, username: 'u', password: 'p' };
        const rawObjSnap = { ...rawObj };
        assert.doesNotThrow(() => {
            normStr = normalizeCamoufoxProxy(tc.url);
            normObj = normalizeCamoufoxProxy(rawObj);
        }, `normalizeCamoufoxProxy threw on: ${tc.url}`);
        assert.deepEqual(rawObj, rawObjSnap, 'normalizeCamoufoxProxy must not mutate input object');
        if (tc.expectSocks5hNorm) {
            assert.equal(/^socks5:\/\//i.test(normStr), true, `normalizeCamoufoxProxy(str) must convert socks5h:// -> socks5:// for ${tc.url}`);
            assert.equal(/^socks5h:\/\//i.test(normStr), false);
            assert.equal(/^socks5:\/\//i.test(normObj.server), true, `normalizeCamoufoxProxy(obj) must convert socks5h:// -> socks5:// for ${tc.url}`);
            assert.equal(/^socks5h:\/\//i.test(normObj.server), false);
        }

        // 5. normalizeProxyOption — zero crashes, socks5h:// -> socks5://
        let optFromStr;
        let optFromObj;
        assert.doesNotThrow(() => {
            optFromStr = normalizeProxyOption(tc.url);
            optFromObj = normalizeProxyOption({ server: tc.url, username: 'u', password: 'p' });
        }, `normalizeProxyOption threw on: ${tc.url}`);
        if (tc.expectSocks5hNorm) {
            assert.equal(/^socks5:\/\//i.test(optFromStr.server), true);
            assert.equal(/^socks5h:\/\//i.test(optFromStr.server), false);
            assert.equal(/^socks5:\/\//i.test(optFromObj.server), true);
            assert.equal(/^socks5h:\/\//i.test(optFromObj.server), false);
        }
    }

    // Also verify live loopback STUN UDP exit mismatch auto-downgrade in resolveEffectiveNetworkConfigForProxy
    const stunMismatchUp = await startMockSocks5Upstream({
        tag: 'STUN-MISMATCH',
        mode: 'healthy',
        enableUdp: true,
        stunMappedIpv4: '203.0.113.77'
    });
    const stunMatchUp = await startMockSocks5Upstream({
        tag: 'STUN-MATCH',
        mode: 'healthy',
        enableUdp: true,
        stunMappedIpv4: '198.51.100.88'
    });
    try {
        const downgraded = await resolveEffectiveNetworkConfigForProxy(
            { kind: 'socks5h', host: '127.0.0.1', port: stunMismatchUp.port, last_ip: '198.51.100.88' },
            { udp_mode: 'socks5-udp' }
        );
        assert.equal(
            downgraded.udp_mode,
            'block-udp',
            'resolveEffectiveNetworkConfigForProxy must auto-downgrade to block-udp when SOCKS5 UDP STUN exit IP mismatches TCP last_ip'
        );

        const kept = await resolveEffectiveNetworkConfigForProxy(
            { kind: 'socks5h', host: '127.0.0.1', port: stunMatchUp.port, last_ip: '198.51.100.88' },
            { udp_mode: 'socks5-udp' }
        );
        assert.equal(
            kept.udp_mode,
            'socks5-udp',
            'resolveEffectiveNetworkConfigForProxy must preserve socks5-udp when SOCKS5 UDP STUN exit IP matches TCP last_ip'
        );
    } finally {
        await stunMismatchUp.close();
        await stunMatchUp.close();
    }
});

// ---------------------------------------------------------------------------
// Suite 2A: Farm Stale Lease vs Live PID Chaos (clearStaleLease)
// ---------------------------------------------------------------------------
test(`Chaos Suite 2A (seed=${CHAOS_SEED}): clearStaleLease deletes ONLY dead-PID leases and NEVER deletes live-PID leases`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x2a05);
    const leasesRoot = path.join(isolatedProfilesDir, '.camoufox-leases~');
    fs.mkdirSync(leasesRoot, { recursive: true });

    const deadPid1 = findGuaranteedDeadPid(rng);
    let deadPid2 = findGuaranteedDeadPid(rng);
    if (deadPid2 === deadPid1) deadPid2 = deadPid1 + 1;
    // Verify deadPid2 is also dead
    try {
        process.kill(deadPid2, 0);
        deadPid2 = findGuaranteedDeadPid(rng);
    } catch {
        // dead
    }

    const createLeaseDir = (profileId, files) => {
        const dir = path.join(leasesRoot, profileId);
        fs.mkdirSync(dir, { recursive: true });
        for (const f of files) {
            fs.writeFileSync(path.join(dir, f), `owner=${f}\n`);
        }
        return dir;
    };

    // (a) Dead PID only -> MUST be deleted
    const deadId = `chaos-lease-dead-${CHAOS_SEED}`;
    const deadDir = createLeaseDir(deadId, [`${deadPid1}-stale.lock`, '~native-exit-unconfirmed']);
    const deadLogs = [];
    assert.equal(clearStaleLease(deadId, (m) => deadLogs.push(m)), true, 'Dead-PID lease must be cleared');
    assert.equal(fs.existsSync(deadDir), false, 'Dead-PID lease directory must be removed from disk');

    // (b) Current live process.pid -> MUST NEVER be deleted
    const liveId = `chaos-lease-live-${CHAOS_SEED}`;
    const liveDir = createLeaseDir(liveId, [`${process.pid}-active.lock`]);
    const liveLogs = [];
    assert.equal(clearStaleLease(liveId, (m) => liveLogs.push(m)), false, 'Live-PID lease must NOT be cleared');
    assert.equal(fs.existsSync(liveDir), true, 'Live-PID lease directory must remain intact');
    assert.equal(fs.existsSync(path.join(liveDir, `${process.pid}-active.lock`)), true, 'Live-PID marker must remain intact');

    // (c) Mixed live + dead markers -> MUST NEVER be deleted
    const mixedId = `chaos-lease-mixed-${CHAOS_SEED}`;
    const mixedDir = createLeaseDir(mixedId, [
        `${deadPid1}-old.lock`,
        `${deadPid2}-orphan.lock`,
        `${process.pid}-owner.lock`,
        '~native-exit-unconfirmed'
    ]);
    assert.equal(clearStaleLease(mixedId, () => {}), false, 'Mixed live+dead lease must NOT be cleared');
    assert.equal(fs.existsSync(mixedDir), true, 'Mixed live+dead lease dir must remain intact');
    assert.equal(fs.existsSync(path.join(mixedDir, `${process.pid}-owner.lock`)), true, 'Live marker inside mixed dir must survive');

    // (d) Nonexistent lease -> returns false cleanly
    assert.equal(clearStaleLease(`nonexistent-lease-${CHAOS_SEED}`, () => {}), false);

    // (e) 25 seeded randomized trials mixing dead-only, live-only, mixed, and unconfirmed-only dirs
    for (let i = 0; i < 25; i += 1) {
        const pid = `chaos-lease-fuzz-${CHAOS_SEED}-${i}`;
        const hasLive = rng() < 0.5;
        const deadCount = randInt(rng, 0, 3);
        const files = [];
        for (let d = 0; d < deadCount; d += 1) {
            files.push(`${d % 2 === 0 ? deadPid1 : deadPid2}-dead-${d}.lock`);
        }
        if (rng() < 0.5) files.push('~native-exit-unconfirmed');
        if (hasLive) files.push(`${process.pid}-live-${i}.lock`);
        const dir = createLeaseDir(pid, files);

        const cleared = clearStaleLease(pid, () => {});
        if (hasLive) {
            assert.equal(cleared, false, `Trial ${i}: lease with live PID must NEVER be deleted`);
            assert.equal(fs.existsSync(dir), true, `Trial ${i}: live lease dir must still exist`);
        } else {
            assert.equal(cleared, true, `Trial ${i}: lease with only dead/no PIDs must be cleared`);
            assert.equal(fs.existsSync(dir), false, `Trial ${i}: stale lease dir must be deleted`);
        }
    }
});

// ---------------------------------------------------------------------------
// Suite 2B: Profile Reuse + Exit-Geo Sync Chaos (syncReusedProfileGeoMetadata)
// ---------------------------------------------------------------------------
// Accept-Language 的规范写法（与建号时 device-presets 一致）：首项不带 q，其余从 0.9 起每次降 0.1
const qAccept = (langs) => langs.map((l, i) => (i === 0 ? l : l + ';q=' + Math.max(0.1, 0.9 - 0.1 * (i - 1)).toFixed(1))).join(',');

test(`Chaos Suite 2B (seed=${CHAOS_SEED}): syncReusedProfileGeoMetadata repeated exit-country switches & corrupt/missing profile.json resilience`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x2b06);
    const geoProfilesRoot = path.join(tmpRoot, `geo-sync-profiles-${CHAOS_SEED}`);
    fs.mkdirSync(geoProfilesRoot, { recursive: true });

    const pid = `geo-chaos-${CHAOS_SEED}`;
    const profDir = path.join(geoProfilesRoot, pid);
    fs.mkdirSync(profDir, { recursive: true });
    const metaPath = path.join(profDir, 'profile.json');

    // Seed initial profile metadata with a persisted proxy
    fs.writeFileSync(
        metaPath,
        JSON.stringify({
            id: pid,
            profileId: pid,
            proxy: 'socks5://u:p@198.51.100.77:1080',
            country: 'US',
            timezoneId: 'America/New_York',
            resolvedTimezoneId: 'America/New_York',
            locale: ['en-US', 'en'],
            resolvedLocale: 'en-US',
            resolvedLanguages: ['en-US', 'en'],
            acceptLanguage: 'en-US,en',
            customTag: 'preserve-me'
        }, null, 2)
    );

    // 1. Required country switch sequence + seeded random walk across COUNTRY_MATRIX
    const switchSequence = [
        'US', 'VN', 'SG', 'JP', 'DE',
        ...Array.from({ length: 12 }, () => pick(rng, SUPPORTED_COUNTRIES))
    ];
    let prevCountry = 'US';
    for (const country of switchSequence) {
        const res = await syncReusedProfileGeoMetadata(pid, {
            profilesDir: geoProfilesRoot,
            country
        });
        const expected = COUNTRY_MATRIX[country];
        assert.equal(res.hasPersistedProxy, true, 'Persisted proxy flag must stay true');
        if (country === prevCountry) {
            assert.equal(res.updated, false, `Re-syncing unchanged country ${country} must be idempotent`);
        } else {
            assert.equal(res.updated, true, `Switching ${prevCountry} -> ${country} must update metadata`);
            assert.equal(res.country, country);
            assert.equal(res.timezoneId, expected.timezone);
        }

        const disk = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        assert.equal(disk.country, country);
        assert.equal(disk.timezoneId, expected.timezone);
        assert.equal(disk.resolvedTimezoneId, expected.timezone);
        assert.equal(disk.resolvedLocale, expected.languages[0]);
        assert.deepEqual(disk.resolvedLanguages, expected.languages);
        if (country !== prevCountry) assert.equal(disk.acceptLanguage, qAccept(expected.languages));
        assert.equal(disk.proxy, 'socks5://u:p@198.51.100.77:1080', 'Persisted proxy must remain intact');
        assert.equal(disk.customTag, 'preserve-me', 'Unrelated profile metadata fields must survive');
        prevCountry = country;
    }

    // 2. Explicit locale override alongside country switch
    const overrideRes = await syncReusedProfileGeoMetadata(pid, {
        profilesDir: geoProfilesRoot,
        country: 'KR',
        locale: 'en_US'
    });
    assert.equal(overrideRes.updated, true);
    const diskOverride = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    assert.equal(diskOverride.country, 'KR');
    assert.equal(diskOverride.timezoneId, 'Asia/Seoul');
    assert.deepEqual(diskOverride.resolvedLanguages, ['en-US', 'en']);
    assert.equal(diskOverride.resolvedLocale, 'en-US');

    // 3. Explicit timezoneId + locale sync WITHOUT passing country (core documented reuse case)
    const tzOnlyRes = await syncReusedProfileGeoMetadata(pid, {
        profilesDir: geoProfilesRoot,
        timezoneId: 'Europe/London',
        locale: 'en-GB'
    });
    assert.equal(tzOnlyRes.updated, true, 'Explicit timezoneId/locale sync without country must succeed');
    assert.equal(tzOnlyRes.timezoneId, 'Europe/London');
    const diskTzOnly = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    assert.equal(diskTzOnly.timezoneId, 'Europe/London');
    assert.equal(diskTzOnly.resolvedLocale, 'en-GB');
    assert.deepEqual(diskTzOnly.resolvedLanguages, ['en-GB', 'en']);

    // 4. Corrupt / invalid / non-object / missing profile.json must NOT throw
    const corruptPayloads = [
        '{not-valid-json',
        '',
        '{"id":"truncated","country":',
        'null',
        '12345',
        '"just-a-string"',
        'true',
        '\x00\xff\xfe\xfd'
    ];
    for (const [idx, payload] of corruptPayloads.entries()) {
        const badPid = `geo-corrupt-${CHAOS_SEED}-${idx}`;
        const badDir = path.join(geoProfilesRoot, badPid);
        fs.mkdirSync(badDir, { recursive: true });
        fs.writeFileSync(path.join(badDir, 'profile.json'), payload);
        const r = await syncReusedProfileGeoMetadata(badPid, {
            profilesDir: geoProfilesRoot,
            country: 'JP'
        });
        assert.deepEqual(r, { updated: false, hasPersistedProxy: false }, `Corrupt payload #${idx} must fail safely`);
    }

    // Missing profile.json
    const missingRes = await syncReusedProfileGeoMetadata(`geo-missing-${CHAOS_SEED}`, {
        profilesDir: geoProfilesRoot,
        country: 'DE'
    });
    assert.deepEqual(missingRes, { updated: false, hasPersistedProxy: false });
});

// ---------------------------------------------------------------------------
// Suite 2C: Prefs Survival Fuzzing (mergeProxyHardeningPrefs)
// ---------------------------------------------------------------------------
// 回归（2026-12-12 的线上事故）：复用时传入与建号相同的 locale / timezoneId / country，一个字都不该改写。
// 旧实现拿「字符串」和「数组」直接比较，每次都判成变了，把 locale 改成数组、acceptLanguage 去掉 q 值写回，
// 导致同一台设备前后两次会话的 Accept-Language 不一致，yki539039 / kzw373718 复用打开后十几分钟被 Google 登出。
test('Regression (seed=' + CHAOS_SEED + '): reuse with unchanged locale/timezone leaves locale & acceptLanguage untouched; q-less acceptLanguage is healed', async () => {
    const root = path.join(tmpRoot, 'geo-regress-' + CHAOS_SEED);
    fs.mkdirSync(root, { recursive: true });
    const pid = 'geo-regress-' + CHAOS_SEED;
    fs.mkdirSync(path.join(root, pid), { recursive: true });
    const metaPath = path.join(root, pid, 'profile.json');
    const base = {
        id: pid,
        profileId: pid,
        proxy: 'socks5://u:p@198.51.100.77:1080',
        country: 'US',
        timezoneId: 'America/New_York',
        resolvedTimezoneId: 'America/New_York',
        resolvedLocale: 'en-US',
        resolvedLanguages: ['en-US', 'en']
    };

    // 1) 建号时的写法（locale 为字符串、acceptLanguage 带 q 值）：同参数复用必须幂等
    fs.writeFileSync(metaPath, JSON.stringify({ ...base, locale: 'en-US', acceptLanguage: 'en-US,en;q=0.9' }, null, 2));
    const same = await syncReusedProfileGeoMetadata(pid, { profilesDir: root, country: 'US', locale: 'en-US', timezoneId: 'America/New_York' });
    assert.equal(same.updated, false, 'Same locale/timezone/country on reuse must not touch the profile');
    const diskSame = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    assert.equal(diskSame.locale, 'en-US', 'locale must keep its original representation');
    assert.equal(diskSame.acceptLanguage, 'en-US,en;q=0.9', 'acceptLanguage must not lose its q-values');

    // 2) 被旧 bug 改坏过的（acceptLanguage 丢了 q 值）：下次复用时按建号写法恢复
    fs.writeFileSync(metaPath, JSON.stringify({ ...base, locale: ['en-US', 'en'], acceptLanguage: 'en-US,en' }, null, 2));
    const healed = await syncReusedProfileGeoMetadata(pid, { profilesDir: root, country: 'US', locale: 'en-US', timezoneId: 'America/New_York' });
    assert.equal(healed.updated, true, 'A q-less acceptLanguage must be healed');
    assert.equal(JSON.parse(fs.readFileSync(metaPath, 'utf8')).acceptLanguage, 'en-US,en;q=0.9');
});

test(`Chaos Suite 2C (seed=${CHAOS_SEED}): mergeProxyHardeningPrefs enforces proxy hardening over adversarial caller prefs while preserving benign prefs`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x2c07);
    const adversarialFailoverVals = [true, 1, 'true', null, undefined];
    const adversarialRemoteDnsVals = [false, 0, 'false', null, undefined];
    const adversarialTrrVals = [0, 1, 2, 3, 4, '2', null];

    for (let i = 0; i < 64; i += 1) {
        const benignKey = `custom.chaos.pref_${i}`;
        const benignVal = i % 3 === 0 ? `val_${randInt(rng, 1, 9999)}` : (i % 3 === 1 ? randInt(rng, 1, 500) : (i % 2 === 0));
        const callerPrefs = {
            'network.proxy.failover_direct': pick(rng, adversarialFailoverVals),
            'network.proxy.socks_remote_dns': pick(rng, adversarialRemoteDnsVals),
            'network.trr.mode': pick(rng, adversarialTrrVals),
            'intl.accept_languages': 'en-US, en',
            'dom.webnotifications.enabled': false,
            [benignKey]: benignVal
        };
        const inputOpts = {
            headless: i % 2 === 0,
            os: pick(rng, ['windows', 'macos', 'linux']),
            firefox_user_prefs: { ...callerPrefs }
        };
        const snapshotPrefs = { ...inputOpts.firefox_user_prefs };

        const hardened = mergeProxyHardeningPrefs(inputOpts, true);
        assert.equal(hardened.firefox_user_prefs['network.proxy.failover_direct'], false, `Trial ${i}: failover_direct must be forced false`);
        assert.equal(hardened.firefox_user_prefs['network.proxy.socks_remote_dns'], true, `Trial ${i}: socks_remote_dns must be forced true`);
        assert.equal(hardened.firefox_user_prefs['network.trr.mode'], 5, `Trial ${i}: network.trr.mode must be forced 5`);
        for (const [k, v] of Object.entries(PROXY_HARDENING_PREFS)) {
            assert.equal(hardened.firefox_user_prefs[k], v);
        }
        // Benign caller prefs & top-level options must survive intact
        assert.equal(hardened.firefox_user_prefs[benignKey], benignVal, `Trial ${i}: benign pref ${benignKey} lost`);
        assert.equal(hardened.firefox_user_prefs['intl.accept_languages'], 'en-US, en');
        assert.equal(hardened.firefox_user_prefs['dom.webnotifications.enabled'], false);
        assert.equal(hardened.headless, inputOpts.headless);
        assert.equal(hardened.os, inputOpts.os);
        // Input must never be mutated
        assert.deepEqual(inputOpts.firefox_user_prefs, snapshotPrefs, 'mergeProxyHardeningPrefs must not mutate input');

        // When hasProxy === false, caller prefs are preserved without injecting proxy hardening
        const unproxied = mergeProxyHardeningPrefs(inputOpts, false);
        assert.deepEqual(unproxied.firefox_user_prefs, snapshotPrefs);
    }

    // Null/undefined/empty option edge cases
    for (const edge of [undefined, null, {}, { firefox_user_prefs: null }]) {
        const res = mergeProxyHardeningPrefs(edge, true);
        assert.equal(res.firefox_user_prefs['network.proxy.failover_direct'], false);
        assert.equal(res.firefox_user_prefs['network.proxy.socks_remote_dns'], true);
        assert.equal(res.firefox_user_prefs['network.trr.mode'], 5);
    }
});

// ---------------------------------------------------------------------------
// Suite 2D: 20-Country × Headless × OS Matrix Chaos
// ---------------------------------------------------------------------------
test(`Chaos Suite 2D (seed=${CHAOS_SEED}): 20-country x headless x OS matrix chaos (handleLocales 0 throws + exact resolveDefaultHeadless precedence)`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x2d08);

    assert.equal(SUPPORTED_COUNTRIES.length, 20, 'COUNTRY_MATRIX must cover all 20 countries');

    const explicitVals = [undefined, null, true, false];
    const envBoolVals = [undefined, '', '1', 'true', 'YES', '0', 'false', 'NO', 'bogus'];
    const displayVals = [undefined, '', ':0', ':99'];
    const waylandVals = [undefined, '', 'wayland-0'];
    const platforms = ['linux', 'darwin', 'win32'];
    const targetOses = ['windows', 'macos', 'linux'];
    const forceLocales = [
        null, 'en-US', 'en', 'en_GB', 'ja-JP', 'zh-SG', 'vi_VN',
        'fr-CA', 'pt-BR', 'es-MX', 'de-DE', 'ko-KR', 'th-TH', 'id-ID', 'ms-MY', 'tr-TR'
    ];

    const parseEnvTriState = (raw) => {
        const s = raw !== undefined ? String(raw).trim() : '';
        if (!s) return null;
        if (/^(1|true|yes)$/i.test(s)) return true;
        if (/^(0|false|no)$/i.test(s)) return false;
        return null;
    };

    const expectedHeadlessPrecedence = (explicitHeadless, env, platform) => {
        if (explicitHeadless !== undefined && explicitHeadless !== null) return Boolean(explicitHeadless);
        const farmVal = parseEnvTriState(env.FARM_HEADLESS);
        if (farmVal !== null) return farmVal;
        const camouVal = parseEnvTriState(env.CAMOUFOX_HEADLESS);
        if (camouVal !== null) return camouVal;
        if (platform === 'linux' && !(env.DISPLAY || env.WAYLAND_DISPLAY)) {
            return /^(1|true|yes)$/i.test(String(env.CAMOUFOX_NO_XVFB || '').trim()) ? true : 'virtual';
        }
        return false;
    };

    // 1. Exhaustive verification of all 20 countries (both default languages and forced locale)
    for (const [idx, country] of SUPPORTED_COUNTRIES.entries()) {
        const entry = COUNTRY_MATRIX[country];
        assert.ok(entry.timezone && entry.languages.length >= 2 && entry.callPrefix.startsWith('+'));

        // Default country slice -> handleLocales must succeed cleanly
        const slice = buildEnvSlice({ country, profileId: `m-${country}`, index: idx });
        assert.equal(slice.country, country);
        assert.equal(slice.timezone, entry.timezone);
        assert.deepEqual(slice.languages, entry.languages);
        assert.equal(slice.locale, entry.languages[0]);
        assert.equal(slice.acceptLanguage, entry.languages.join(','));

        const cfg = {};
        await assert.doesNotReject(
            () => handleLocales(slice.languages, cfg),
            `COUNTRY_MATRIX[${country}] languages ${JSON.stringify(slice.languages)} threw in handleLocales`
        );
        assert.ok(typeof cfg['locale:language'] === 'string' && cfg['locale:language'].length >= 2);
    }

    // 2. 120 seeded compound matrix trials: 20 countries × headless precedence × platform × OS × forceLocale × netd launch opts
    for (let t = 0; t < 120; t += 1) {
        const country = SUPPORTED_COUNTRIES[t % SUPPORTED_COUNTRIES.length];
        const explicitHeadless = pick(rng, explicitVals);
        const env = {
            FARM_HEADLESS: pick(rng, envBoolVals),
            CAMOUFOX_HEADLESS: pick(rng, envBoolVals),
            DISPLAY: pick(rng, displayVals),
            WAYLAND_DISPLAY: pick(rng, waylandVals)
        };
        const platform = pick(rng, platforms);
        const targetOs = pick(rng, targetOses);
        const forceLocale = t < 20 ? null : pick(rng, forceLocales);

        const actualHeadless = resolveDefaultHeadless(explicitHeadless, env, platform);
        const wantHeadless = expectedHeadlessPrecedence(explicitHeadless, env, platform);
        assert.equal(
            actualHeadless,
            wantHeadless,
            `Trial ${t} resolveDefaultHeadless mismatch: explicit=${String(explicitHeadless)} env=${JSON.stringify(env)} platform=${platform}`
        );

        const slice = buildEnvSlice({
            country,
            profileId: `chaos-${CHAOS_SEED}-${t}`,
            index: t,
            locale: forceLocale,
            os: targetOs
        });
        assert.equal(slice.os, targetOs);
        assert.equal(slice.timezone, COUNTRY_MATRIX[country].timezone);

        const sliceCfg = {};
        await assert.doesNotReject(
            () => handleLocales(slice.languages, sliceCfg),
            `Trial ${t} (${country}, forceLocale=${forceLocale}) slice.languages=${JSON.stringify(slice.languages)} failed handleLocales`
        );
        assert.ok(sliceCfg['locale:language'], `Trial ${t}: handleLocales must populate locale:language`);

        // Also validate netd-batch-gmail buildCamoufoxLaunchOptions coherence
        const netdOpts = buildNetdCamoufoxLaunchOptions({
            os: targetOs,
            proxy: `socks5h://u${t}:p${t}@198.51.100.${(t % 200) + 10}:1080`,
            locale: forceLocale || 'country',
            countryLocale: slice.locale,
            country,
            timezone: slice.timezone,
            headless: actualHeadless
        });
        assert.equal(netdOpts.os, targetOs);
        assert.equal(netdOpts.headless, actualHeadless);
        assert.equal(netdOpts.proxy.server.startsWith('socks5://'), true);
        assert.equal(netdOpts.proxy.server.startsWith('socks5h://'), false);
        assert.equal(netdOpts.firefox_user_prefs['network.proxy.socks_remote_dns'], true);
        assert.equal(netdOpts.firefox_user_prefs['network.proxy.failover_direct'], false);
        assert.equal(netdOpts.firefox_user_prefs['network.trr.mode'], 5);

        const netdCfg = {};
        await assert.doesNotReject(
            () => handleLocales(netdOpts.locale, netdCfg),
            `Trial ${t} netdOpts.locale=${JSON.stringify(netdOpts.locale)} failed handleLocales`
        );
        assert.ok(netdCfg['locale:language']);
    }

    // 3. Explicit precedence edge checks & parseCountryList fuzzing
    assert.equal(resolveDefaultHeadless(false, { FARM_HEADLESS: '1', CAMOUFOX_HEADLESS: '1' }, 'linux'), false);
    assert.equal(resolveDefaultHeadless(true, { FARM_HEADLESS: '0', DISPLAY: ':0' }, 'darwin'), true);
    assert.equal(resolveDefaultHeadless(undefined, { FARM_HEADLESS: '0', CAMOUFOX_HEADLESS: '1' }, 'linux'), false);
    assert.equal(resolveDefaultHeadless(undefined, { FARM_HEADLESS: 'invalid', CAMOUFOX_HEADLESS: 'yes' }, 'darwin'), true);
    assert.equal(resolveDefaultHeadless(undefined, { DISPLAY: '', WAYLAND_DISPLAY: 'wayland-0' }, 'linux'), false);
    assert.equal(resolveDefaultHeadless(undefined, { DISPLAY: '', WAYLAND_DISPLAY: '' }, 'linux'), 'virtual');
    assert.equal(resolveDefaultHeadless(undefined, { DISPLAY: '', WAYLAND_DISPLAY: '', FARM_HEADLESS_MODE: 'true' }, 'linux'), true);
    assert.equal(resolveDefaultHeadless(undefined, { DISPLAY: '', WAYLAND_DISPLAY: '', CAMOUFOX_NO_XVFB: '1' }, 'linux'), true);
    assert.equal(resolveDefaultHeadless('virtual', { DISPLAY: ':0' }, 'linux'), 'virtual');
    assert.equal(resolveDefaultHeadless(undefined, {}, 'darwin'), false);
    assert.equal(resolveDefaultHeadless(undefined, {}, 'win32'), false);

    assert.deepEqual(normalizeLocaleList('en'), ['en-US', 'en']);
    assert.deepEqual(normalizeLocaleList('vi_vn'), ['vi-VN', 'vi']);
    assert.deepEqual(normalizeLocaleList(['en-SG', 'en', 'zh_sg', 'en-SG']), ['en-SG', 'en', 'zh-SG']);

    assert.deepEqual(parseCountryList('us, jp, sg, us'), ['US', 'JP', 'SG']);
    assert.deepEqual(parseCountryList(''), ['US']);
    assert.throws(() => parseCountryList('US,ZZ'), { code: 'UNSUPPORTED_COUNTRY' });
});
