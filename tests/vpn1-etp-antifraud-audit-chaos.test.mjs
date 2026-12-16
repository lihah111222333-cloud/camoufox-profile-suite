// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-Seeded Chaos Test Suite for v1.0.138 Anti-Ban, ETP, UDP Blackhole & Telemetry Fixes:
//   Chaos 1: 96-trial SOCKS5 0x03/0xF2 UDP blackhole, corrupt STUN, wrong-txId, multi-hop srflx mismatch & downgrade oracle
//   Chaos 2: 500-iteration IPv6 probe rep=3/4/8 & dual-stack vs IPv4-only SOCKS5 classification + PII redaction fuzzing
//   Chaos 3: 400-event 6-session passive telemetry storm (ETP tracker noise vs Stripe/Persona anti-fraud warning + account_risk_or_kyc_gate)
//   Chaos 4: Live browser-branding.mjs 18-check source-extracted subset-failure matrix (zero null vectors, zero masked check failures)
//   Chaos 5: 300-iteration 9-source evaluateIpAdoption() -> buildVpnEffectiveTelemetrySnapshot() end-to-end risk & datacenter elevation fuzzing
//   Chaos 6: 150-iteration adversarial prefs.js fuzzer for stripStaleFirefoxPrefsSource (stale urlclassifier/ETP cleanup vs escaped user prefs)
//   Chaos 7: Live headless Camoufox 159 Gecko C++ UrlClassifierExceptionListService multi-origin verification (Stripe/Persona allowed, trackers blocked)
// 100% self-contained on 127.0.0.1 loopback (zero external internet access).

import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------------------
// 0. Strict State/Profile Isolation BEFORE importing server.mjs
// ---------------------------------------------------------------------------
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-v138-chaos-')));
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
    classifyNetAnomaly,
    createProfileTelemetryObserver
} = await import('../fingerprint/desktop/browser-telemetry.mjs');
const serverMod = await import('../fingerprint/desktop/server.mjs');
const {
    resolveEffectiveNetworkConfigForProxy,
    __serverTestHooks: hooks
} = serverMod;

// ---------------------------------------------------------------------------
// 1. Deterministic Seeded PRNG (CHAOS_SEED, default 20261217) & Global Cleanup
// ---------------------------------------------------------------------------
const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261217;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261217;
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
// 2. Wire-Protocol & Fault-Injecting SOCKS5 / STUN Upstream Helpers
// ---------------------------------------------------------------------------
function decodeSocks5AddrBody(body) {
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

function buildStunXorMappedIpv4Response(txId, ipv4, { corruptMagic = false, flipTxId = false } = {}) {
    const octets = ipv4.split('.').map((x) => Number.parseInt(x, 10) & 0xff);
    const attr = Buffer.alloc(12);
    attr.writeUInt16BE(0x0020, 0);
    attr.writeUInt16BE(8, 2);
    attr[4] = 0x00;
    attr[5] = 0x01;
    attr.writeUInt16BE(19302 ^ 0x2112, 6);
    attr[8] = octets[0] ^ 0x21;
    attr[9] = octets[1] ^ 0x12;
    attr[10] = octets[2] ^ 0xa4;
    attr[11] = octets[3] ^ 0x42;

    const hdr = Buffer.alloc(20);
    hdr.writeUInt16BE(0x0101, 0);
    hdr.writeUInt16BE(attr.length, 2);
    hdr.writeUInt32BE(corruptMagic ? 0xdeadbeef : 0x2112a442, 4);
    txId.copy(hdr, 8);
    if (flipTxId) {
        hdr[8] ^= 0xff;
    }
    return Buffer.concat([hdr, attr]);
}

function readExactSocket(socket, length, timeoutMs = 3000) {
    return new Promise((resolve, reject) => {
        if (length <= 0) {
            resolve(Buffer.alloc(0));
            return;
        }
        if (!socket.__rxBuf) socket.__rxBuf = Buffer.alloc(0);
        if (socket.__rxBuf.length >= length) {
            const out = socket.__rxBuf.subarray(0, length);
            socket.__rxBuf = socket.__rxBuf.subarray(length);
            resolve(out);
            return;
        }
        let done = false;
        const finish = (err, buf) => {
            if (done) return;
            done = true;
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
            socket.__rxBuf = Buffer.concat([socket.__rxBuf, chunk]);
            if (socket.__rxBuf.length >= length) {
                const out = socket.__rxBuf.subarray(0, length);
                socket.__rxBuf = socket.__rxBuf.subarray(length);
                finish(null, out);
            }
        };
        const onErr = (err) => finish(err);
        const onClose = () => finish(new Error('socket closed prematurely'));
        socket.on('data', onData);
        socket.on('error', onErr);
        socket.on('close', onClose);
    });
}

/**
 * Fault-injecting SOCKS5 upstream supporting fine-grained 0x03 & 0xF2 failure modes:
 *   mode in:
 *     'ok'             -> handshake 0x00 + valid STUN response for mappedIpv4
 *     'drop-first'     -> handshake 0x00 + drops 1st STUN packet, answers 2nd retry
 *     'blackhole'      -> handshake 0x00 + silently drops all UDP/mux STUN packets (firewall blackhole)
 *     'corrupt-magic'  -> handshake 0x00 + answers STUN with invalid magic cookie
 *     'wrong-txid'     -> handshake 0x00 + answers STUN with mismatched transaction ID
 *     'rep1-fin'       -> rejects command with rep=0x01 + TCP FIN
 *     'rep7-fin'       -> rejects command with rep=0x07 + TCP FIN
 *     'rst'            -> immediate TCP RST on command
 *     'eof'            -> immediate TCP FIN (0 bytes) on command
 */
async function startAdversarialUdpSocksServer({
    rng,
    cmd03Mode = 'blackhole',
    cmd03Ip = '203.0.113.10',
    cmdF2Mode = 'rep7-fin',
    cmdF2Ip = '203.0.113.10',
    fragmentF2Reply = false
} = {}) {
    const sockets = new Set();
    let udpServer = null;
    let udpPort = 0;
    let dropped03Once = false;
    let droppedF2Once = false;

    const needsUdpSocket = ['ok', 'drop-first', 'blackhole', 'corrupt-magic', 'wrong-txid'].includes(cmd03Mode);
    if (needsUdpSocket) {
        udpServer = dgram.createSocket('udp4');
        udpServer.on('message', (msg, rinfo) => {
            if (cmd03Mode === 'blackhole') return;
            if (msg.length < 10 || msg[0] !== 0 || msg[1] !== 0 || msg[2] !== 0) return;
            const parsed = decodeSocks5AddrBody(msg.subarray(3));
            if (!parsed || parsed.payload.length < 20) return;
            if (parsed.payload.readUInt16BE(0) !== 0x0001 || parsed.payload.readUInt32BE(4) !== 0x2112a442) return;
            if (cmd03Mode === 'drop-first' && !dropped03Once) {
                dropped03Once = true;
                return;
            }
            const stunResp = buildStunXorMappedIpv4Response(parsed.payload.subarray(8, 20), cmd03Ip, {
                corruptMagic: cmd03Mode === 'corrupt-magic',
                flipTxId: cmd03Mode === 'wrong-txid'
            });
            const pkt = Buffer.concat([Buffer.from([0x00, 0x00, 0x00]), parsed.addrPortHeader, stunResp]);
            udpServer.send(pkt, rinfo.port, rinfo.address);
        });
        await new Promise((resolve) => udpServer.bind(0, '127.0.0.1', resolve));
        udpPort = udpServer.address().port;
    }

    const rejectOrClose = (sock, mode) => {
        if (mode === 'rst') {
            if (typeof sock.resetAndDestroy === 'function') sock.resetAndDestroy();
            else sock.destroy();
            return true;
        }
        if (mode === 'eof') {
            sock.end();
            return true;
        }
        if (mode === 'rep1-fin') {
            sock.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            sock.end();
            return true;
        }
        if (mode === 'rep7-fin') {
            sock.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            sock.end();
            return true;
        }
        return false;
    };

    const server = net.createServer((sock) => {
        sockets.add(sock);
        sock.on('close', () => sockets.delete(sock));
        sock.on('error', () => {});

        void (async () => {
            try {
                const g = await readExactSocket(sock, 2, 2500);
                if (g[0] !== 0x05) {
                    sock.destroy();
                    return;
                }
                await readExactSocket(sock, g[1], 2500);
                sock.write(Buffer.from([0x05, 0x00]));

                const reqHead = await readExactSocket(sock, 4, 2500);
                if (reqHead[0] !== 0x05) {
                    sock.destroy();
                    return;
                }
                const cmd = reqHead[1];
                const atyp = reqHead[3];
                if (atyp === 0x01) await readExactSocket(sock, 6, 2500);
                else if (atyp === 0x03) {
                    const dl = await readExactSocket(sock, 1, 2500);
                    await readExactSocket(sock, dl[0] + 2, 2500);
                } else if (atyp === 0x04) await readExactSocket(sock, 18, 2500);
                else {
                    sock.destroy();
                    return;
                }

                if (cmd === 0x03) {
                    if (rejectOrClose(sock, cmd03Mode)) return;
                    const rep = Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
                    rep.writeUInt16BE(udpPort, 8);
                    sock.write(rep);
                    return;
                }

                if (cmd === 0xf2) {
                    if (rejectOrClose(sock, cmdF2Mode)) return;
                    sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                    let muxBuf = sock.__rxBuf || Buffer.alloc(0);
                    sock.__rxBuf = Buffer.alloc(0);

                    const processFrames = () => {
                        while (muxBuf.length >= 2) {
                            const flen = muxBuf.readUInt16BE(0);
                            if (muxBuf.length < 2 + flen) break;
                            const body = muxBuf.subarray(2, 2 + flen);
                            muxBuf = muxBuf.subarray(2 + flen);
                            if (cmdF2Mode === 'blackhole') continue;
                            const parsed = decodeSocks5AddrBody(body);
                            if (!parsed || parsed.payload.length < 20) continue;
                            if (parsed.payload.readUInt16BE(0) !== 0x0001 || parsed.payload.readUInt32BE(4) !== 0x2112a442) continue;
                            if (cmdF2Mode === 'drop-first' && !droppedF2Once) {
                                droppedF2Once = true;
                                continue;
                            }
                            const stunResp = buildStunXorMappedIpv4Response(parsed.payload.subarray(8, 20), cmdF2Ip, {
                                corruptMagic: cmdF2Mode === 'corrupt-magic',
                                flipTxId: cmdF2Mode === 'wrong-txid'
                            });
                            const respBody = Buffer.concat([parsed.addrPortHeader, stunResp]);
                            const outFrame = Buffer.allocUnsafe(2 + respBody.length);
                            outFrame.writeUInt16BE(respBody.length, 0);
                            respBody.copy(outFrame, 2);
                            if (fragmentF2Reply && rng) {
                                let off = 0;
                                while (off < outFrame.length && !sock.destroyed) {
                                    const step = Math.min(outFrame.length - off, randInt(rng, 1, 7));
                                    sock.write(outFrame.subarray(off, off + step));
                                    off += step;
                                }
                            } else if (!sock.destroyed) {
                                sock.write(outFrame);
                            }
                        }
                    };
                    processFrames();
                    sock.on('data', (chunk) => {
                        muxBuf = Buffer.concat([muxBuf, chunk]);
                        processFrames();
                    });
                    return;
                }

                sock.write(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                sock.end();
            } catch {
                sock.destroy();
            }
        })();
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    const close = async () => {
        for (const s of sockets) {
            try { s.destroy(); } catch {}
        }
        sockets.clear();
        await Promise.all([
            new Promise((resolve) => server.close(() => resolve())),
            udpServer ? new Promise((resolve) => udpServer.close(() => resolve())) : Promise.resolve()
        ]);
    };
    trackCleanup(close);
    return { port, close };
}

// ---------------------------------------------------------------------------
// Chaos 1: 96-Trial SOCKS5 UDP Blackhole, Corrupt STUN & Downgrade Oracle
// ---------------------------------------------------------------------------
test(`Chaos 1 [seed=${CHAOS_SEED}]: 96-trial SOCKS5 0x03/0xF2 UDP blackhole, corrupt STUN, wrong-txId & multi-hop mismatch oracle`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1101);
    const modes03 = ['ok', 'drop-first', 'blackhole', 'corrupt-magic', 'wrong-txid', 'rep1-fin', 'rep7-fin', 'rst', 'eof'];
    const modesF2 = ['ok', 'drop-first', 'blackhole', 'corrupt-magic', 'wrong-txid', 'rep1-fin', 'rep7-fin', 'rst', 'eof'];
    const initModes = ['socks5-udp', 'udp-over-tcp', 'block-udp'];

    // proxy-relay.mjs translates post-greeting command-stage RST/EOF on unknown 0x03/0xF2 commands into rep=0x07 (assocRejected=true),
    // whereas STUN blackhole / corrupt-magic / wrong-txid complete the command with rep=0x00 and time out with assocRejected=false.
    const isAssocRejectedMode = (m) => ['rep1-fin', 'rep7-fin', 'rst', 'eof'].includes(m);
    const producesValidStun = (m) => m === 'ok' || m === 'drop-first';

    for (let trial = 0; trial < 96; trial += 1) {
        hooks.socks5UdpStunCache.clear();
        const expectedIp = `203.0.113.${(trial % 240) + 1}`;
        const mismatchIp = `198.51.100.${(trial % 240) + 1}`;

        // Ensure high coverage of the tricky "fake 0x03 blackhole + rejected 0xF2" & "rejected 0x03 + blackhole 0xF2" cases
        let cmd03Mode = pick(rng, modes03);
        let cmdF2Mode = pick(rng, modesF2);
        if (trial % 6 === 0) {
            cmd03Mode = pick(rng, ['blackhole', 'corrupt-magic', 'wrong-txid']);
            cmdF2Mode = pick(rng, ['rep1-fin', 'rep7-fin']);
        } else if (trial % 6 === 1) {
            cmd03Mode = pick(rng, ['rep1-fin', 'rep7-fin']);
            cmdF2Mode = pick(rng, ['blackhole', 'corrupt-magic', 'wrong-txid']);
        }

        const match03 = rng() < 0.72;
        const matchF2 = rng() < 0.72;
        const cmd03Ip = match03 ? expectedIp : mismatchIp;
        const cmdF2Ip = matchF2 ? expectedIp : mismatchIp;
        const initMode = trial % 9 === 8 ? 'block-udp' : pick(rng, initModes.slice(0, 2));
        const tcp2udpEnable = rng() < 0.82;

        const up = await startAdversarialUdpSocksServer({
            rng,
            cmd03Mode,
            cmd03Ip,
            cmdF2Mode,
            cmdF2Ip,
            fragmentF2Reply: rng() < 0.5
        });

        const proxy = {
            kind: pick(rng, ['socks5', 'socks5h']),
            host: '127.0.0.1',
            port: up.port,
            last_ip: expectedIp,
            last_country: 'US',
            last_timezone: 'America/New_York',
            last_check_ok: true
        };

        // probeSocks5UdpStunExitIpv4 clamps retryDelayMs >= 150ms, so timeoutMs must exceed 150ms for drop-first retries
        const resolved = await resolveEffectiveNetworkConfigForProxy(
            proxy,
            { udp_mode: initMode, tcp2udp_enable: tcp2udpEnable },
            { timeoutMs: 240, stunHost: 'stun.v138.chaos.invalid', stunPort: 19302 }
        );

        // Compute exact specification oracle
        let expectedMode = initMode;
        const rawGotIp = producesValidStun(cmd03Mode) ? cmd03Ip : null;
        const rawRejected = isAssocRejectedMode(cmd03Mode);
        const muxGotIp = producesValidStun(cmdF2Mode) ? cmdF2Ip : null;
        const muxRejected = isAssocRejectedMode(cmdF2Mode);

        if (initMode === 'udp-over-tcp') {
            if (muxGotIp && muxGotIp !== expectedIp) expectedMode = 'block-udp';
            else if (!muxGotIp && muxRejected) expectedMode = 'block-udp';
        } else if (initMode === 'socks5-udp') {
            if (rawGotIp && rawGotIp !== expectedIp) {
                expectedMode = 'block-udp';
            } else if (!rawGotIp) {
                if (tcp2udpEnable !== false) {
                    if (muxGotIp) {
                        expectedMode = muxGotIp === expectedIp ? 'udp-over-tcp' : 'block-udp';
                    } else if (rawRejected || muxRejected) {
                        expectedMode = 'block-udp';
                    }
                } else if (rawRejected) {
                    expectedMode = 'block-udp';
                }
            }
        }

        assert.equal(
            resolved.udp_mode,
            expectedMode,
            `Trial #${trial} mismatch (init=${initMode}, tcp2udp=${tcp2udpEnable}, 0x03=${cmd03Mode}[${cmd03Ip}], 0xF2=${cmdF2Mode}[${cmdF2Ip}], expectedExit=${expectedIp})`
        );
        await up.close();
    }
    assert.equal(unhandledRejections.length, 0);
});

// ---------------------------------------------------------------------------
// Chaos 2: 500-Iteration IPv6 Probe rep=3/4/8 & Dual-Stack Fuzzing
// ---------------------------------------------------------------------------
test(`Chaos 2 [seed=${CHAOS_SEED}]: 500-iteration IPv6 probe rep=3/4/8 vs real IPv4 critical host failure & PII redaction fuzzing`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x2202);
    const ipv6ProbeTargets = [
        'brunhild.challenges.cloudflare.com',
        'BRUNHILD.CHALLENGES.CLOUDFLARE.COM.',
        'https://user:SecretPass99@brunhild.challenges.cloudflare.com:443/turnstile?token=tok_secret_123',
        'ipv6.google.com',
        'v6.ipv6-test.com',
        'probe.ipv6-literal.net',
        '2606:4700:0:0:0:0:6812:1192',
        '[2606:4700::6812:1192]:443',
        '[fe80::1%25en0]:443',
        '2001:4860:4860::8888'
    ];
    const ipv4CriticalTargets = [
        'claude.ai',
        'api.anthropic.com',
        'm.stripe.network',
        'js.stripe.com',
        'inquiry.withpersona.com',
        'challenges.cloudflare.com',
        'accounts.google.com'
    ];
    const secretCanaries = [
        'SecretPass99',
        'tok_secret_123',
        'victim.ipv6@gmail.com',
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJpcHY2LWNoYW9zIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
    ];

    for (let i = 0; i < 500; i += 1) {
        const useIpv6Target = rng() < 0.6;
        const targetHost = useIpv6Target ? pick(rng, ipv6ProbeTargets) : pick(rng, ipv4CriticalTargets);
        const repCode = pick(rng, [1, 2, 3, 4, 5, 6, 7, 8, null]);
        const proxyKind = pick(rng, ['socks5', 'socks5h', 'ipv4', null, 'dual-stack', 'ipv6']);
        const reason = pick(rng, [
            'socks5_host_unreachable',
            'socks5_network_unreachable',
            'ehostunreach',
            'enetunreach',
            'upstream_socks_rejected',
            null
        ]);

        const res = classifyNetAnomaly({
            stage: 'connect',
            reason: reason ? `${reason} user=${secretCanaries[2]} Authorization: Bearer ${secretCanaries[3]}` : null,
            targetHost,
            targetPort: 443,
            repCode,
            proxyKind
        });

        const proxyIsV6 = proxyKind === 'dual-stack' || proxyKind === 'ipv6';
        const unreachableRepOrReason = (
            repCode === 3
            || repCode === 4
            || repCode === 8
            || (reason && ['socks5_host_unreachable', 'socks5_network_unreachable', 'ehostunreach', 'enetunreach'].includes(reason))
        );

        if (useIpv6Target && !proxyIsV6 && unreachableRepOrReason) {
            assert.equal(res.expectedIpv6Probe, true, `Iter ${i}: expected IPv6 probe for target=${targetHost} rep=${repCode} reason=${reason}`);
            assert.equal(res.severity, 'noise');
            assert.equal(res.suppressAlert, true);
            assert.equal(res.isCriticalDomain, false, 'brunhild.challenges.cloudflare.com must NOT mark critical when expectedIpv6Probe=true');
        } else if (proxyIsV6 && useIpv6Target) {
            assert.equal(res.expectedIpv6Probe, false, 'Dual-stack/IPv6 proxy must not mask IPv6 failures as expected noise');
        } else if (!useIpv6Target) {
            assert.equal(res.expectedIpv6Probe, false);
            assert.equal(res.isCriticalDomain, true, `Expected ${targetHost} to be recognized as critical domain`);
            assert.equal(res.severity, 'error');
            assert.equal(res.suppressAlert, false);
        }

        const serialized = JSON.stringify(res);
        for (const canary of secretCanaries) {
            assert.equal(serialized.includes(canary), false, `Canary leaked in classifyNetAnomaly: ${canary}`);
        }
    }
});

// ---------------------------------------------------------------------------
// Chaos 3: 400-Event 6-Session Passive Telemetry Storm (ETP Anti-Fraud vs Tracker + Account Ban Gate)
// ---------------------------------------------------------------------------
test(`Chaos 3 [seed=${CHAOS_SEED}]: 6-session 400-event passive telemetry storm isolates ETP anti-fraud blocks, tracker noise & account_risk_or_kyc_gate`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x3303);
    let fakeNow = 1_765_000_000_000;

    const canaries = [
        'StripeSecretTok_9911',
        'ClaudeSessionKey_sk_ant_8822',
        'banned.operator@gmail.com',
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJiYW4tZ2F0ZSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
    ];
    const etpCodes = [
        'NS_ERROR_FINGERPRINTING_URI',
        'NS_ERROR_TRACKING_URI',
        'NS_ERROR_CRYPTOMINING_URI',
        'NS_ERROR_SOCIALTRACKING_URI'
    ];
    const benignTrackerHosts = [
        'fp-tracker.example.net',
        'securepubads.g.doubleclick.net',
        'pagead2.googlesyndication.com',
        'analytics.tiktok.com'
    ];
    const criticalAntiFraudHosts = [
        'm.stripe.network',
        'js.stripe.com',
        'inquiry.withpersona.com',
        'challenges.cloudflare.com',
        'hcaptcha.com',
        'client-api.arkoselabs.com'
    ];

    const sessions = Array.from({ length: 6 }, (_, idx) => {
        const emitted = [];
        const observer = createProfileTelemetryObserver({
            profileId: `prof-storm-${idx}`,
            profileName: `session-${idx}-${canaries[2]}`,
            nowFn: () => fakeNow,
            burstWindowMs: 1000,
            maxEmitsPerWindow: 30,
            emitEvent: (ev) => emitted.push(ev)
        });
        const page = Object.assign(new EventEmitter(), {
            url: () => `https://u:${canaries[0]}@claude.ai/checkout?jwt=${canaries[3]}`,
            isClosed: () => false
        });
        const ctx = Object.assign(new EventEmitter(), {
            pages: () => [page]
        });
        observer.attachPwContext(ctx);
        return { observer, page, emitted, antiFraudInjected: 0, accountGateInjected: 0 };
    });

    for (let step = 0; step < 400; step += 1) {
        fakeNow += randInt(rng, 25, 400);
        const sess = pick(rng, sessions);
        const roll = rng();

        if (roll < 0.30) {
            // 1. Benign 3rd-party tracker ETP block -> MUST NEVER emit!
            const host = pick(rng, benignTrackerHosts);
            sess.page.emit('requestfailed', {
                url: () => `https://u:${canaries[0]}@${host}/track_${step}.js?token=${canaries[1]}#${canaries[3]}`,
                method: () => 'GET',
                resourceType: () => pick(rng, ['document', 'subframe', 'script']),
                failure: () => ({ errorText: pick(rng, etpCodes) })
            });
        } else if (roll < 0.50) {
            // 2. Critical payment/KYC/challenge anti-fraud ETP block -> MUST surface as etp_antifraud_blocked ('warn')!
            const host = pick(rng, criticalAntiFraudHosts);
            sess.antiFraudInjected += 1;
            sess.page.emit('requestfailed', {
                url: () => `https://u:${canaries[0]}@${host}/inner_${step}.html?secret=${canaries[1]}#${canaries[3]}`,
                method: () => 'GET',
                resourceType: () => 'document',
                failure: () => ({ errorText: 'NS_ERROR_FINGERPRINTING_URI' })
            });
        } else if (roll < 0.75) {
            // 3. Claude checkout/bootstrap HTTP 403 or Persona KYC HTTP error -> account_risk_or_kyc_gate ('error')!
            sess.accountGateInjected += 1;
            const gateUrl = pick(rng, [
                `https://claude.ai/edge-api/bootstrap/org_${step}/app_start?email=${canaries[2]}&key=${canaries[1]}`,
                `https://claude.ai/api/organizations/org_${step}/subscription/checkout_session/cs_${step}/approve#${canaries[3]}`,
                `https://inquiry.withpersona.com/api/v1/inquiries/inq_${step}?token=${canaries[0]}`
            ]);
            const status = gateUrl.includes('withpersona.com') ? pick(rng, [401, 403, 422, 429]) : 403;
            sess.page.emit('response', {
                status: () => status,
                url: () => gateUrl,
                request: () => ({ method: () => 'POST', resourceType: () => 'fetch' })
            });
        } else {
            // 4. IPv6 rep=4 probe noise vs ordinary HTTP 404 on non-gate path
            if (rng() < 0.5) {
                const res = sess.observer.recordNetAnomaly({
                    source: 'proxy-relay',
                    stage: 'connect',
                    reason: 'socks5_host_unreachable',
                    targetHost: 'brunhild.challenges.cloudflare.com',
                    targetPort: 443,
                    repCode: 4,
                    error: `Cookie: sessionKey=${canaries[1]}`
                });
                assert.equal(res.emitted, false);
                assert.equal(res.suppressReason, 'expected_ipv6_probe');
            } else {
                sess.page.emit('response', {
                    status: () => 404,
                    url: () => `https://claude.ai/api/non_gate_item_${step}?token=${canaries[0]}`,
                    request: () => ({ method: () => 'GET', resourceType: () => 'fetch' })
                });
            }
        }
    }

    for (const sess of sessions) {
        // Zero benign ETP tracker blocks ever emitted
        for (const ev of sess.emitted) {
            assert.notEqual(ev.context?.errorCategory, 'etp_content_blocking');
            if (ev.context?.errorCategory === 'etp_antifraud_blocked') {
                assert.equal(ev.level, 'warn');
            }
            if (ev.context?.errorCategory === 'account_risk_or_kyc_gate') {
                assert.equal(ev.level, 'error');
            }
            if (ev.context?.status === 404 && String(ev.context?.pathname || '').includes('/api/non_gate_item_')) {
                assert.notEqual(ev.context?.errorCategory, 'account_risk_or_kyc_gate');
            }
        }
        if (sess.antiFraudInjected > 0) {
            assert.ok(
                sess.emitted.some((e) => e.context?.errorCategory === 'etp_antifraud_blocked'),
                'Expected at least one etp_antifraud_blocked warning emitted'
            );
        }
        if (sess.accountGateInjected > 0) {
            assert.ok(
                sess.emitted.some((e) => e.context?.errorCategory === 'account_risk_or_kyc_gate'),
                'Expected at least one account_risk_or_kyc_gate error emitted'
            );
        }

        const dump = JSON.stringify({
            emitted: sess.emitted,
            buffers: sess.observer.getRecentBuffers()
        });
        for (const canary of canaries) {
            assert.equal(dump.includes(canary), false, `Secret canary leaked into telemetry: ${canary}`);
        }
        sess.observer.detach();
    }
});

// ---------------------------------------------------------------------------
// Chaos 4: Source-Extracted Real 18-Check Subset-Failure Matrix (Zero Drift / Zero Masked Failures)
// ---------------------------------------------------------------------------
test(`Chaos 4 [seed=${CHAOS_SEED}]: live source-extracted browser-branding.mjs 18-check subset-failure matrix guarantees 0 null vectors and 0 masked failures`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x4404);
    const brandingPath = path.join(REPO_ROOT, 'fingerprint/desktop/browser-branding.mjs');
    const brandingSrc = fs.readFileSync(brandingPath, 'utf8');

    // Extract actual pushCheck('N. ...', ...) titles directly from browser-branding.mjs source
    const pushCheckTitleRe = /pushCheck\(\s*['"](\d+\.\s*[^'"]+)['"]/g;
    const extractedTitles = [];
    let match;
    while ((match = pushCheckTitleRe.exec(brandingSrc)) !== null) {
        extractedTitles.push(match[1]);
    }
    assert.equal(
        extractedTitles.length,
        18,
        `Expected 18 pushCheck titles in browser-branding.mjs, found ${extractedTitles.length}: ${JSON.stringify(extractedTitles)}`
    );

    const EXPECTED_14_VECTOR_KEYS = [
        'browserEngine',
        'uaPlatform',
        'hardware',
        'webgl',
        'screenGeometry',
        'timezoneLocale',
        'webrtcNoLeak',
        'canvasAudio',
        'fonts',
        'workerParity',
        'iframeParity',
        'prototypeClean',
        'mediaDevices',
        'webdriverHidden'
    ];

    // 4A. All 18 real checks PASS -> all 14 vectors MUST be strictly true (zero nulls!)
    const fullPass = hooks.summarizeFingerprintAndVpnAudit({
        passedCount: 18,
        totalCount: 18,
        allPassed: true,
        failedChecks: [],
        checks: extractedTitles.map((name) => ({ name, ok: true, detail: 'ok' }))
    }, { proxyBound: true, activeEngine: 'xfrpc-netd', observedExitIp: '198.51.100.10', exitIpVerified: true });
    assert.equal(fullPass.status, 'pass');
    assert.equal(fullPass.fingerprintEffective, true);
    for (const k of EXPECTED_14_VECTOR_KEYS) {
        assert.equal(fullPass.vectors[k], true, `Real 18-check all-pass left vector "${k}" as ${fullPass.vectors[k]} instead of true`);
    }

    // 4B. Exhaustive single-check failure test (1..18): flipping ANY single check MUST flip >=1 vector to false!
    for (let idx = 0; idx < extractedTitles.length; idx += 1) {
        const failedTitle = extractedTitles[idx];
        const checks = extractedTitles.map((name, j) => ({ name, ok: j !== idx, detail: j === idx ? 'injected_fail' : 'ok' }));
        const summary = hooks.summarizeFingerprintAndVpnAudit({
            passedCount: 17,
            totalCount: 18,
            allPassed: false,
            failedChecks: [{ name: failedTitle, detail: 'injected_fail' }],
            checks
        }, { proxyBound: true });

        const falseVectors = EXPECTED_14_VECTOR_KEYS.filter((k) => summary.vectors[k] === false);
        assert.ok(
            falseVectors.length >= 1,
            `Single-check failure on "${failedTitle}" was MASKED: all 14 vectors stayed true/null (${JSON.stringify(summary.vectors)})`
        );
        for (const k of EXPECTED_14_VECTOR_KEYS) {
            assert.notEqual(summary.vectors[k], null, `Vector "${k}" became null when "${failedTitle}" failed`);
        }
        if (/WebRTC/i.test(failedTitle)) {
            assert.equal(summary.status, 'webrtc_leak');
            assert.equal(summary.webrtcLeakDetected, true);
        } else {
            assert.equal(summary.status, 'partial_fail');
            assert.equal(summary.webrtcLeakDetected, false);
        }
    }

    // 4C. 500 randomized multi-check failure & shuffled-order permutations
    for (let iter = 0; iter < 500; iter += 1) {
        const failSet = new Set();
        const failCount = randInt(rng, 0, 6);
        for (let f = 0; f < failCount; f += 1) {
            failSet.add(randInt(rng, 0, extractedTitles.length - 1));
        }

        // Randomly shuffle check order to prove order-independence (filter+every vs find)
        const indices = extractedTitles.map((_, idx) => idx);
        for (let j = indices.length - 1; j > 0; j -= 1) {
            const swapIdx = randInt(rng, 0, j);
            [indices[j], indices[swapIdx]] = [indices[swapIdx], indices[j]];
        }

        const checks = indices.map((origIdx) => ({
            name: extractedTitles[origIdx],
            ok: !failSet.has(origIdx),
            detail: failSet.has(origIdx) ? 'chaos_fail' : 'ok'
        }));
        const failedChecks = [...failSet].map((origIdx) => ({
            name: extractedTitles[origIdx],
            detail: 'chaos_fail'
        }));

        const sum = hooks.summarizeFingerprintAndVpnAudit({
            passedCount: 18 - failSet.size,
            totalCount: 18,
            allPassed: failSet.size === 0,
            failedChecks,
            checks
        }, { proxyBound: true });

        for (const k of EXPECTED_14_VECTOR_KEYS) {
            assert.equal(typeof sum.vectors[k], 'boolean', `Iter ${iter}: vector ${k} must be boolean, got ${sum.vectors[k]}`);
        }
        if (failSet.size === 0) {
            assert.equal(sum.status, 'pass');
            assert.equal(sum.fingerprintEffective, true);
        } else {
            assert.equal(sum.fingerprintEffective, false);
            assert.ok(
                EXPECTED_14_VECTOR_KEYS.some((k) => sum.vectors[k] === false),
                `Iter ${iter}: ${failSet.size} failed checks produced zero false vectors`
            );
        }
    }
});

// ---------------------------------------------------------------------------
// Chaos 5: 300-Iteration 9-Source evaluateIpAdoption -> buildVpnEffectiveTelemetrySnapshot Fuzzing
// ---------------------------------------------------------------------------
test(`Chaos 5 [seed=${CHAOS_SEED}]: 300-iteration live evaluateIpAdoption() -> buildVpnEffectiveTelemetrySnapshot() schema & high-risk elevation fuzzing`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x5505);

    for (let i = 0; i < 300; i += 1) {
        const ip = `${randInt(rng, 11, 220)}.${randInt(rng, 1, 250)}.${randInt(rng, 1, 250)}.${randInt(rng, 1, 250)}`;
        const isDatacenter = rng() < 0.35;
        const spamhausListed = rng() < 0.15;
        const scamRisk = isDatacenter ? randInt(rng, 45, 98) : randInt(rng, 0, 55);
        const ippureRisk = isDatacenter ? randInt(rng, 50, 95) : randInt(rng, 0, 50);
        const ping0Risk = isDatacenter ? randInt(rng, 60, 96) : randInt(rng, 5, 60);

        const report = hooks.evaluateIpAdoption({
            ip,
            providers: {
                ippure: {
                    status: 'ok',
                    score: 100 - ippureRisk,
                    riskScore: ippureRisk,
                    details: {
                        ip,
                        isResidential: !isDatacenter,
                        isBroadcast: isDatacenter ? (rng() < 0.5) : false
                    }
                },
                ping0: {
                    status: 'ok',
                    score: 100 - ping0Risk,
                    riskScore: ping0Risk,
                    details: {
                        ip,
                        ipType: isDatacenter ? 'IDC机房IP' : '家庭宽带IP',
                        isNative: !isDatacenter,
                        riskPct: ping0Risk
                    }
                },
                scamalytics: {
                    status: 'ok',
                    score: 100 - scamRisk,
                    riskScore: scamRisk,
                    details: {
                        isBlacklistedExternal: spamhausListed,
                        flags: {
                            datacenter: isDatacenter,
                            vpn: isDatacenter && rng() < 0.5,
                            tor: rng() < 0.04,
                            publicProxy: rng() < 0.04
                        }
                    }
                },
                spamhaus: {
                    status: 'ok',
                    score: spamhausListed ? 0 : 100,
                    riskScore: spamhausListed ? 100 : 0,
                    details: { listed: spamhausListed }
                },
                whoer: {
                    status: 'ok',
                    score: 100,
                    riskScore: 0,
                    details: { timezoneMismatch: false }
                },
                skk: {
                    status: 'ok',
                    score: 100,
                    riskScore: 0,
                    details: { skkIp: ip, googleReachable: true, splitRoutingMismatch: false }
                }
            }
        });

        const snap = hooks.buildVpnEffectiveTelemetrySnapshot({
            profile: { id: `prof-ip-${i}`, name: 'ip-chaos' },
            preset: { presetId: 'mac-mbp16-m4-max-16c-128g', os: 'macos' },
            proxy: {
                kind: 'socks5',
                host: ip,
                port: 1080,
                username: `u_${i}`,
                password: `SuperSecretIpPass_${i}`,
                last_ip: ip,
                last_country: 'US',
                last_timezone: 'America/Chicago'
            },
            relay: {
                engine: 'xfrpc-netd',
                port: 51000 + (i % 1000),
                dnsStubPort: 52000,
                dohPort: 53000,
                udpMode: 'udp-over-tcp',
                udpSupported: true,
                fallbackFromNetd: false
            },
            launchBundle: {
                firefoxUserPrefs: {
                    'network.proxy.failover_direct': false,
                    'network.proxy.socks_remote_dns': true
                }
            },
            geoLocale: { country: 'US', timezone: 'America/Chicago' },
            ipReputation: report,
            ipv4OnlyProxy: true
        });

        assert.equal(snap.context.ipScore, report.overallScore, `Iter ${i}: ipScore must match report.overallScore`);
        assert.equal(snap.context.ipRiskScore, report.riskScore, `Iter ${i}: ipRiskScore must match report.riskScore`);
        assert.equal(snap.context.ipVerdict, report.recommendation, `Iter ${i}: ipVerdict must match report.recommendation`);
        assert.equal(snap.context.ipGrade, report.grade);
        assert.equal(snap.context.ipDatacenter, report.flags.isDatacenter);
        assert.equal(snap.context.ipResidential, report.flags.isResidential);
        assert.equal(snap.context.ipBlacklisted, report.flags.isBlacklisted);
        assert.equal(typeof snap.context.ipScore, 'number', 'ipScore must never be null when evaluateIpAdoption has providers');

        if (report.recommendation === 'reject' || report.flags.isBlacklisted === true) {
            assert.equal(
                snap.level,
                'warn',
                `Iter ${i}: high-risk rejected/blacklisted IP (verdict=${report.recommendation}, score=${report.overallScore}) must elevate level to warn`
            );
        } else {
            assert.equal(snap.level, 'info');
        }
        assert.equal(JSON.stringify(snap).includes(`SuperSecretIpPass_${i}`), false);
    }
});

// ---------------------------------------------------------------------------
// Chaos 6: 150-Iteration Adversarial prefs.js Fuzzer for stripStaleFirefoxPrefsSource
// ---------------------------------------------------------------------------
test(`Chaos 6 [seed=${CHAOS_SEED}]: 150-iteration adversarial prefs.js fuzzer strips stale urlclassifier/ETP prefs while preserving complex escaped user prefs`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x6606);
    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint/desktop/server.mjs'), 'utf8');
    const regexMatch = serverSrc.match(/const stalePrefRegex = (\/[^\r\n]+\/);/);
    assert.ok(regexMatch, 'Expected to locate stalePrefRegex in fingerprint/desktop/server.mjs');
    // Evaluate the exact literal regex from server.mjs so test stays locked to production regex
    const prodStalePrefRegex = new RegExp(regexMatch[1].slice(1, -1));

    const staleEntries = [
        ['urlclassifier.features.fingerprinting.skipURLs', '"*.stripe.network"'],
        ['urlclassifier.features.fingerprinting.annotate.skipURLs', '"*.stripe.network,*.stripe.com"'],
        ['privacy.bounceTrackingProtection.mode', '1'],
        ['privacy.purge_trackers.enabled', 'true'],
        ['privacy.partition.network_state', 'false'],
        ['network.proxy.socks_port', '54321'],
        ['general.useragent.override', '"Mozilla/5.0 (Fake; Old) Firefox/120.0"']
    ];
    const preservedEntries = [
        ['browser.uiCustomization.state', '"{\\"placements\\":{\\"nav-bar\\":[\\"back-button\\",\\"urlbar-container\\"]},\\"currentVersion\\":20}"'],
        ['extensions.webextensions.uuids', '"{\\"helper@example.org\\":\\"12345678-1234-5678-9abc-def012345678\\"}"'],
        ['signon.rememberSignons', 'true'],
        ['devtools.toolbox.host', '"bottom"'],
        ['privacy.trackingprotection.fingerprinting.enabled', 'true']
    ];

    for (let i = 0; i < 150; i += 1) {
        const lines = [];
        if (rng() < 0.3) lines.push('\uFEFF// Mozilla User Preferences\n/* block comment with user_pref("fake", 1); */');

        const chosenStale = staleEntries.filter(() => rng() < 0.75);
        if (chosenStale.length === 0) chosenStale.push(staleEntries[0]);

        const allPairs = [
            ...chosenStale.map(([k, v]) => ({ k, v, stale: true })),
            ...preservedEntries.map(([k, v]) => ({ k, v, stale: false }))
        ];
        // Shuffle lines
        for (let j = allPairs.length - 1; j > 0; j -= 1) {
            const s = randInt(rng, 0, j);
            [allPairs[j], allPairs[s]] = [allPairs[s], allPairs[j]];
        }

        for (const item of allPairs) {
            const ws = rng() < 0.4 ? '  ' : '';
            const trailingComment = rng() < 0.35 ? ` // comment ; "quote" ${i}` : '';
            lines.push(`${ws}user_pref("${item.k}", ${item.v});${trailingComment}`);
        }

        const rawPrefs = lines.join(rng() < 0.5 ? '\n' : '\r\n') + '\n';
        const cleaned = hooks.stripStaleFirefoxPrefsSource(rawPrefs, prodStalePrefRegex);

        for (const [staleKey] of chosenStale) {
            assert.equal(
                cleaned.includes(`"${staleKey}"`),
                false,
                `Iter ${i}: stale pref "${staleKey}" was NOT stripped from prefs.js`
            );
        }
        for (const [keepKey, keepVal] of preservedEntries) {
            assert.equal(
                cleaned.includes(`user_pref("${keepKey}", ${keepVal});`),
                true,
                `Iter ${i}: preserved pref "${keepKey}" was corrupted or lost`
            );
        }
    }
});

// ---------------------------------------------------------------------------
// Chaos 7: Live Real Camoufox 159 Headless ETP UrlClassifierExceptionListService Verification
// ---------------------------------------------------------------------------
test('Chaos 7: live Camoufox 159 Gecko C++ URLClassifier unblocks Stripe Radar & Persona KYC while still blocking 3rd-party fingerprinters', async (t) => {
    const candidates = hooks.discoverInstalledCamoufoxCandidates?.() || [];
    const fallbackLinuxPath = '/root/.cache/camoufox/browsers/official/159.0-beta.43-9315ff33/camoufox';
    const executablePath = candidates.find((p) => p && fs.existsSync(p))
        || (fs.existsSync(fallbackLinuxPath) ? fallbackLinuxPath : null);

    if (!executablePath) {
        t.skip('Camoufox 159 binary not installed on this host');
        return;
    }

    const { firefox } = await import('playwright-core');

    const proxyConnectTargets = [];
    const proxyHttpRequests = [];
    const mockProxy = http.createServer((req, res) => {
        proxyHttpRequests.push(req.url);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end([
            '<!doctype html><html><body><h1>Checkout Anti-Fraud Chaos</h1>',
            '<iframe src="https://m.stripe.network/inner.html#muid=chaos_secret_1"></iframe>',
            '<script src="https://js.stripe.com/v3/"></script>',
            '<iframe src="https://inquiry.withpersona.com/verify"></iframe>',
            '<script src="https://fp-tracker-alpha.example.net/probe.js"></script>',
            '<iframe src="https://fp-tracker-beta.example.org/canvas.html"></iframe>',
            '</body></html>'
        ].join(''));
    });
    mockProxy.on('connect', (req, clientSock) => {
        proxyConnectTargets.push(req.url);
        clientSock.write('HTTP/1.1 502 MockProxyReached\r\n\r\n');
        clientSock.end();
    });
    await new Promise((resolve) => mockProxy.listen(0, '127.0.0.1', resolve));
    const proxyPort = mockProxy.address().port;
    trackCleanup(() => new Promise((resolve) => mockProxy.close(() => resolve())));

    // Build real Studio launch bundle prefs so we test the exact production firefoxUserPrefs
    const preset = hooks.findPreset('mac-mba13-m1-8c-16g');
    const profile = { id: 'live-etp-chaos', name: 'LiveEtpChaos', persona_id: preset.presetId, fp_seed: 20261217 };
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
        headless: true,
        cloudMode: false
    });

    const emittedAlerts = [];
    const observer = createProfileTelemetryObserver({
        profileId: profile.id,
        profileName: profile.name,
        emitEvent: (ev) => emittedAlerts.push(ev)
    });
    trackCleanup(() => observer.detach());

    const browser = await firefox.launch({
        executablePath,
        headless: true,
        proxy: { server: `http://127.0.0.1:${proxyPort}` },
        firefoxUserPrefs: {
            'network.proxy.allow_hijacking_localhost': true,
            'privacy.trackingprotection.fingerprinting.enabled': true,
            'privacy.bounceTrackingProtection.mode': bundle.firefoxUserPrefs['privacy.bounceTrackingProtection.mode'],
            'urlclassifier.features.fingerprinting.skipURLs': bundle.firefoxUserPrefs['urlclassifier.features.fingerprinting.skipURLs'],
            'urlclassifier.features.fingerprinting.annotate.skipURLs': bundle.firefoxUserPrefs['urlclassifier.features.fingerprinting.annotate.skipURLs'],
            // Deterministically simulate Shavar base-fingerprinting-track-digest256 listing BOTH payment/KYC providers AND 3rd-party trackers:
            'urlclassifier.features.fingerprinting.blacklistHosts': [
                'stripe.network',
                'm.stripe.network',
                'stripe.com',
                'js.stripe.com',
                'withpersona.com',
                'inquiry.withpersona.com',
                'fp-tracker-alpha.example.net',
                'fp-tracker-beta.example.org'
            ].join(','),
            'urlclassifier.features.fingerprinting.annotate.blacklistHosts': [
                'stripe.network',
                'm.stripe.network',
                'stripe.com',
                'js.stripe.com',
                'withpersona.com',
                'inquiry.withpersona.com',
                'fp-tracker-alpha.example.net',
                'fp-tracker-beta.example.org'
            ].join(',')
        }
    });
    trackCleanup(() => browser.close().catch(() => {}));

    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    observer.attachPwContext(context);
    const page = await context.newPage();

    const rawFailures = new Map();
    page.on('requestfailed', (req) => {
        rawFailures.set(req.url(), req.failure()?.errorText || 'unknown');
    });

    await page.goto('http://claude-checkout-chaos.invalid/upgrade', { waitUntil: 'load' }).catch(() => {});
    await new Promise((resolve) => setTimeout(resolve, 1000));

    await browser.close();

    // 1. All 3 payment/KYC anti-fraud origins MUST bypass NS_ERROR_FINGERPRINTING_URI and reach the proxy!
    for (const allowedHost of ['m.stripe.network:443', 'js.stripe.com:443', 'inquiry.withpersona.com:443']) {
        assert.ok(
            proxyConnectTargets.includes(allowedHost),
            `Expected Gecko 159 skipURLs to allow CONNECT ${allowedHost}, saw: ${JSON.stringify(proxyConnectTargets)}`
        );
    }
    for (const [failedUrl, errCode] of rawFailures.entries()) {
        if (failedUrl.includes('stripe.network') || failedUrl.includes('stripe.com') || failedUrl.includes('withpersona.com')) {
            assert.notEqual(
                errCode,
                'NS_ERROR_FINGERPRINTING_URI',
                `Anti-fraud URL ${failedUrl} was STILL blocked by NS_ERROR_FINGERPRINTING_URI!`
            );
        }
    }

    // 2. Both non-exempted 3rd-party fingerprinters MUST be blocked by Gecko 159 Standard ETP BEFORE hitting the proxy!
    assert.equal(rawFailures.get('https://fp-tracker-alpha.example.net/probe.js'), 'NS_ERROR_FINGERPRINTING_URI');
    assert.equal(rawFailures.get('https://fp-tracker-beta.example.org/canvas.html'), 'NS_ERROR_FINGERPRINTING_URI');
    assert.equal(proxyConnectTargets.some((h) => h.includes('fp-tracker-')), false, 'Blocked trackers must never reach proxy');

    // 3. Telemetry observer classified all tracker ETP blocks as benign info noise (0 false ETP alerts) and stripped #muid secret!
    const etpAlerts = emittedAlerts.filter((e) => /NS_ERROR_FINGERPRINTING_URI/.test(e.message || ''));
    assert.equal(etpAlerts.length, 0, 'Benign 3rd-party tracker ETP blocks must emit 0 alerts');
    const netRing = observer.getRecentBuffers().recentBrowserNetErrors;
    const trackerEntries = netRing.filter((e) => e.errorCategory === 'etp_content_blocking');
    assert.ok(trackerEntries.length >= 2, `Expected >=2 tracker ETP entries, got ${trackerEntries.length}`);
    assert.ok(trackerEntries.some((e) => String(e.url || '').includes('fp-tracker-alpha.example.net')));
    assert.ok(trackerEntries.some((e) => String(e.url || '').includes('fp-tracker-beta.example.org')));
    assert.equal(
        trackerEntries.some((e) => /stripe\.network|stripe\.com|withpersona\.com/i.test(String(e.url || ''))),
        false,
        'Exempted Stripe/Persona anti-fraud URLs must never appear in etp_content_blocking'
    );
    assert.equal(JSON.stringify(netRing).includes('chaos_secret_1'), false);
});
