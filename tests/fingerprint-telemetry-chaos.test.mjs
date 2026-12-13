// SPDX-License-Identifier: AGPL-3.0-or-later
// High-Intensity Deterministic Chaos Suite for Device Fingerprint + VPN Full-Chain Telemetry
// & HUD Live Diagnostic Snapshots (covering v1.0.105, v1.0.106, v1.0.108 + #7/#8 hardening):
//
//   Surface 1 (Chaos 1..4):
//     - Multi-session out-of-order full-chain telemetry state storm (session isolation, ring-buffer
//       & burst-bucket caps, sliding-window rate limits, IPv6 probe noise suppression)
//     - 300-iteration VPN effectiveness & 18-vector fingerprint self-audit state machine
//       (anti-false-red & anti-false-green)
//     - Live proxy-relay + startProfileNetworkEngine concurrent SOCKS5 storm, hot-switch,
//       auth failures, and mid-handshake client aborts
//     - cloud-bridge probeCloudHealth & createPinnedHttpsAgent chaos storm under TLS tarpits,
//       pin mismatches, mid-stream drops, and corrupted payloads
//
//   Surface 2 (Chaos 5..7):
//     - 300-iteration adversarial credential bypass fuzzing (@ in proxy password, :pass@host,
//       percent-encoded userinfo, underscore-prefixed schemes, Set-Cookie JSON, SAPISIDHASH / custom
//       Authorization headers, wss/socks5h query & fragment secrets)
//     - Deep structural & exotic JS type adversarial sanitization (circular graphs, deep arrays,
//       Object.create(null), prototype-chain / __proto__ injection, throwing getters/toJSON,
//       Symbol, BigInt, camelCase/header/plural sensitive keys, recordNetAnomaly raw.errno)
//     - Oversized string anti-ReDoS (< 150ms on 80KB base64-like strings) & < 64KB HUD snapshot cap
//
//   Surface 3 (Chaos 8..10):
//     - Sub-probe timeouts, hung tab pools, and corrupted bridge/observer/DOM return payloads
//     - 50-way concurrent rapid-click HUD snapshot storm wired to real createDesktopTelemetry
//       with flaky local gateway
//     - Session close / process exit boundary races during in-flight HUD captures & timer/handle
//       leak audit
//
// 100% self-contained on isolated temp directories and 127.0.0.1 ephemeral ports (zero WAN access).

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// Strict Environment & Filesystem Isolation (Saved & Restored in test.after)
// ---------------------------------------------------------------------------
const SAVED_ENV_KEYS = [
    'NODE_ENV',
    'PING0_GATE',
    'CAMOUFOX_TEST_MODE',
    'CAMOUFOX_TELEMETRY_DISABLED',
    'CAMOUFOX_DISABLE_TELEMETRY',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'CAMOUFOX_STATE_DIR',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_PROFILES_DIR'
];
const ORIGINAL_ENV = new Map(
    SAVED_ENV_KEYS.map((k) => [k, Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined])
);

const tmpRoot = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-fp-tel-chaos-'))
);
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_TEST_MODE = '1';
process.env.CAMOUFOX_TELEMETRY_DISABLED = '1';
process.env.CAMOUFOX_DISABLE_TELEMETRY = '1';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.CAMOUFOX_STATE_DIR = isolatedStateDir;
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const {
    SOCKS5_REP_CODES,
    classifyNetAnomaly,
    createProfileTelemetryObserver,
    isInternalTelemetryUrl,
    parseNetdLogLine,
    sanitizeTelemetryText,
    sanitizeTelemetryUrl
} = await import('../fingerprint/desktop/browser-telemetry.mjs');
const {
    createNetdStderrTracker,
    startProfileNetworkEngine
} = await import('../fingerprint/desktop/netd-bridge.mjs');
const { startLocalProxyRelay } = await import('../fingerprint/desktop/proxy-relay.mjs');
const {
    createPinnedHttpsAgent,
    probeCloudHealth
} = await import('../fingerprint/desktop/cloud-bridge.mjs');
const { createDesktopTelemetry } = await import('../fingerprint/desktop/telemetry.mjs');
const { __serverTestHooks: H } = await import('../fingerprint/desktop/server.mjs');

test.after(() => {
    try { H.flushPendingStateSync?.(); } catch {}
    for (const [k, v] of ORIGINAL_ENV.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
    }
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

// ---------------------------------------------------------------------------
// Deterministic Mulberry32 PRNG & Chaos Helpers
// ---------------------------------------------------------------------------
function createRng(seed = 0x5EEDBEEF) {
    let a = seed >>> 0;
    return () => {
        a |= 0;
        a = (a + 0x6D2B79F5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function pick(rng, arr) {
    return arr[Math.floor(rng() * arr.length)];
}

function randInt(rng, min, max) {
    return min + Math.floor(rng() * (max - min + 1));
}

function randToken(rng, len) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let out = '';
    for (let i = 0; i < len; i += 1) {
        out += chars[Math.floor(rng() * chars.length)];
    }
    return out;
}

function createChaosMockPage(initialUrl = 'https://claude.ai/login', evaluateImpl = null) {
    const emitter = new EventEmitter();
    let currentUrl = initialUrl;
    let closed = false;
    let urlThrows = false;
    let isClosedThrows = false;

    const forbidAntiDetectViolation = (methodName) => () => {
        throw new Error(`ANTI-DETECT VIOLATION: ${methodName} must NEVER be called`);
    };

    return Object.assign(emitter, {
        url: () => {
            if (urlThrows) throw new Error('page.url() bridge corrupted');
            return currentUrl;
        },
        setUrl: (next) => { currentUrl = next; },
        setUrlThrows: (flag) => { urlThrows = Boolean(flag); },
        setIsClosedThrows: (flag) => { isClosedThrows = Boolean(flag); },
        isClosed: () => {
            if (isClosedThrows) throw new Error('page.isClosed() bridge corrupted');
            return closed;
        },
        closePage: () => {
            if (closed) return;
            closed = true;
            emitter.emit('close');
        },
        evaluate: async (fn, ...args) => {
            if (closed) {
                throw new Error('page.evaluate: Target page, context or browser has been closed');
            }
            if (typeof evaluateImpl === 'function') {
                return await evaluateImpl(fn, ...args);
            }
            return {
                url: currentUrl,
                title: 'Claude Login',
                readyState: 'complete',
                visibilityState: 'visible',
                hasFocus: true,
                viewport: { innerWidth: 1440, innerHeight: 900, devicePixelRatio: 2 },
                activeElement: null,
                iframes: [],
                challengeSignals: {
                    hasCloudflareChallenge: false,
                    hasTurnstile: false,
                    hasGoogleOneTap: false,
                    matchedSelectors: []
                },
                interactiveButtons: [],
                fixedOverlays: []
            };
        },
        addInitScript: forbidAntiDetectViolation('page.addInitScript'),
        route: forbidAntiDetectViolation('page.route'),
        exposeFunction: forbidAntiDetectViolation('page.exposeFunction'),
        exposeBinding: forbidAntiDetectViolation('page.exposeBinding')
    });
}

function createChaosMockPwContext(initialPages = []) {
    const emitter = new EventEmitter();
    const pages = [...initialPages];
    const forbidAntiDetectViolation = (methodName) => () => {
        throw new Error(`ANTI-DETECT VIOLATION: ${methodName} must NEVER be called`);
    };

    return Object.assign(emitter, {
        pages: () => pages.slice(),
        addPage: (page) => {
            pages.push(page);
            emitter.emit('page', page);
            return page;
        },
        closeContext: () => {
            for (const p of pages.slice()) {
                p.closePage?.();
            }
            emitter.emit('close');
        },
        addInitScript: forbidAntiDetectViolation('context.addInitScript'),
        route: forbidAntiDetectViolation('context.route'),
        exposeFunction: forbidAntiDetectViolation('context.exposeFunction'),
        exposeBinding: forbidAntiDetectViolation('context.exposeBinding')
    });
}

async function startChaosUpstreamSocks5({
    requireAuth = true,
    expectedUser = 'up-user',
    expectedPass = 'up-pass',
    onTarget = () => ({ rep: 0x00, echo: true })
} = {}) {
    const sockets = new Set();
    let acceptedAuthUsers = 0;

    const server = net.createServer((sock) => {
        sockets.add(sock);
        sock.on('error', () => {});
        sock.once('close', () => sockets.delete(sock));

        let buf = Buffer.alloc(0);
        let state = 'greeting';

        const step = () => {
            while (true) {
                if (state === 'greeting') {
                    if (buf.length < 2) return;
                    const nMethods = buf[1];
                    if (buf.length < 2 + nMethods) return;
                    const methods = buf.subarray(2, 2 + nMethods);
                    buf = buf.subarray(2 + nMethods);
                    if (requireAuth) {
                        if (!methods.includes(0x02)) {
                            sock.write(Buffer.from([0x05, 0xff]));
                            sock.end();
                            state = 'done';
                            return;
                        }
                        sock.write(Buffer.from([0x05, 0x02]));
                        state = 'auth';
                    } else {
                        sock.write(Buffer.from([0x05, 0x00]));
                        state = 'request';
                    }
                    continue;
                }
                if (state === 'auth') {
                    if (buf.length < 2) return;
                    const uLen = buf[1];
                    if (buf.length < 2 + uLen + 1) return;
                    const user = buf.subarray(2, 2 + uLen).toString('utf8');
                    const pLen = buf[2 + uLen];
                    if (buf.length < 3 + uLen + pLen) return;
                    const pass = buf.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
                    buf = buf.subarray(3 + uLen + pLen);
                    if (user === expectedUser && pass === expectedPass) {
                        acceptedAuthUsers += 1;
                        sock.write(Buffer.from([0x01, 0x00]));
                        state = 'request';
                        continue;
                    }
                    sock.write(Buffer.from([0x01, 0x01]));
                    sock.end();
                    state = 'done';
                    return;
                }
                if (state === 'request') {
                    if (buf.length < 4) return;
                    const atyp = buf[3];
                    let host = '';
                    let need = 0;
                    if (atyp === 0x01) {
                        need = 4 + 4 + 2;
                        if (buf.length < need) return;
                        host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
                    } else if (atyp === 0x03) {
                        if (buf.length < 5) return;
                        const dLen = buf[4];
                        need = 5 + dLen + 2;
                        if (buf.length < need) return;
                        host = buf.subarray(5, 5 + dLen).toString('utf8');
                    } else if (atyp === 0x04) {
                        need = 4 + 16 + 2;
                        if (buf.length < need) return;
                        const parts = [];
                        for (let i = 0; i < 16; i += 2) {
                            parts.push(buf.readUInt16BE(4 + i).toString(16));
                        }
                        host = parts.join(':');
                    } else {
                        sock.end();
                        state = 'done';
                        return;
                    }
                    const port = buf.readUInt16BE(need - 2);
                    const rest = buf.subarray(need);
                    buf = Buffer.alloc(0);

                    const action = onTarget(host, port);
                    if (action.drop) {
                        sock.destroy();
                        state = 'done';
                        return;
                    }
                    const rep = action.rep ?? 0x00;
                    sock.write(Buffer.from([0x05, rep, 0x00, 0x01, 127, 0, 0, 1, 0, 80]));
                    if (rep !== 0x00) {
                        sock.end();
                        state = 'done';
                        return;
                    }
                    state = 'tunnel';
                    if (action.tag && rest.length > 0) {
                        sock.write(Buffer.from(`${action.tag}:${rest.toString('utf8')}`, 'utf8'));
                    }
                    sock.on('data', (d) => {
                        if (action.echo !== false && !sock.destroyed) {
                            const prefix = action.tag ? `${action.tag}:` : '';
                            sock.write(Buffer.from(`${prefix}${d.toString('utf8')}`, 'utf8'));
                        }
                    });
                    return;
                }
                return;
            }
        };

        sock.on('data', (chunk) => {
            if (state === 'tunnel') return;
            buf = Buffer.concat([buf, chunk]);
            step();
        });
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    return {
        port,
        getAcceptedAuthCount: () => acceptedAuthUsers,
        close: () => new Promise((resolve) => {
            for (const s of sockets) {
                try { s.destroy(); } catch {}
            }
            sockets.clear();
            server.close(() => resolve());
        })
    };
}

function socks5HandshakeAndPing(relayPort, targetHost, targetPort, { abortAfterGreeting = false, payload = null } = {}) {
    return new Promise((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port: relayPort });
        let buf = Buffer.alloc(0);
        let stage = 'greeting';
        let repCode = null;
        const timer = setTimeout(() => {
            try { sock.destroy(); } catch {}
            reject(new Error('SOCKS5 client helper timeout'));
        }, 4000);

        const finish = (err, val) => {
            clearTimeout(timer);
            try { sock.destroy(); } catch {}
            if (err) reject(err);
            else resolve(val);
        };

        sock.once('connect', () => {
            sock.write(Buffer.from([0x05, 0x01, 0x00]));
        });
        sock.on('data', (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            if (stage === 'greeting' && buf.length >= 2) {
                if (buf[0] !== 0x05 || buf[1] !== 0x00) {
                    finish(new Error(`Bad greeting: ${buf[0]},${buf[1]}`));
                    return;
                }
                buf = buf.subarray(2);
                if (abortAfterGreeting) {
                    finish(null, { aborted: true });
                    return;
                }
                stage = 'connect';
                const hostBuf = Buffer.from(targetHost, 'utf8');
                sock.write(Buffer.concat([
                    Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
                    hostBuf,
                    Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff])
                ]));
            }
            if (stage === 'connect' && buf.length >= 10) {
                repCode = buf[1];
                buf = buf.subarray(10);
                if (repCode !== 0x00 || !payload) {
                    finish(null, { rep: repCode, echoed: null });
                    return;
                }
                stage = 'echo';
                sock.write(Buffer.from(payload, 'utf8'));
            }
            if (stage === 'echo' && buf.length > 0) {
                finish(null, { rep: repCode, echoed: buf.toString('utf8') });
            }
        });
        sock.once('error', (err) => finish(err));
        sock.once('close', () => {
            if (stage === 'connect' && repCode === null) {
                finish(null, { rep: -1, closed: true });
            }
        });
    });
}

function generateSelfSignedCertInDir(dir) {
    const keyPath = path.join(dir, 'chaos-tls-key.pem');
    const certPath = path.join(dir, 'chaos-tls-cert.pem');
    const cnfPath = path.join(dir, 'chaos-openssl.cnf');
    fs.writeFileSync(cnfPath, [
        '[req]',
        'prompt=no',
        'distinguished_name=dn',
        'x509_extensions=ext',
        '[dn]',
        'CN=127.0.0.1',
        '[ext]',
        'subjectAltName=DNS:localhost,IP:127.0.0.1'
    ].join('\n') + '\n', { mode: 0o600 });
    execFileSync('openssl', [
        'req', '-new', '-x509',
        '-newkey', 'ec',
        '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-days', '2',
        '-config', cnfPath,
        '-keyout', keyPath,
        '-out', certPath
    ], { stdio: 'pipe' });
    const key = fs.readFileSync(keyPath, 'utf8');
    const cert = fs.readFileSync(certPath, 'utf8');
    const x509 = new crypto.X509Certificate(cert);
    return {
        key,
        cert,
        fingerprint256: x509.fingerprint256
    };
}

// ===========================================================================
// Chaos 1 [Surface 1]: Multi-Session Out-of-Order Full-Chain State Storm
// ===========================================================================
test('Chaos 1 [Surface 1]: 8-session 480-event out-of-order full-chain telemetry storm enforces session isolation, burst/rate caps, and ring-buffer bounds', async () => {
    const rng = createRng(0xFA11C001);
    let fakeNow = 1_710_000_000_000;
    const SESSION_COUNT = 8;
    const MAX_RECENT = 12;
    const MAX_NETD_LINES = 15;
    const MAX_EMITS_PER_WIN = 7;
    const BURST_WIN_MS = 10_000;

    const allEmittedBySession = new Map();
    const secretLedger = [];
    const sessions = [];

    for (let s = 0; s < SESSION_COUNT; s += 1) {
        const profileId = `prof-storm-${s}`;
        const rawSecretUser = `stormUser_${s}_${randToken(rng, 8)}`;
        const rawSecretPass = `stormPass_${s}_${randToken(rng, 8)}`;
        const rawProfileEmail = `operator.${s}.${randToken(rng, 5)}@corp.example`;
        secretLedger.push(rawSecretUser, rawSecretPass, rawProfileEmail);

        const rawProfileName = `${rawProfileEmail} socks5h://${rawSecretUser}:${rawSecretPass}@133.169.2.${10 + s}:7108`;
        const safeName = H.sanitizeTelemetryProfileName(rawProfileName);
        const proxyObj = {
            id: `px-storm-${s}`,
            name: `Proxy ${s}`,
            kind: 'socks5h',
            host: `133.169.2.${10 + s}`,
            port: 7108 + s,
            username: rawSecretUser,
            password: rawSecretPass,
            last_country: s % 2 === 0 ? 'JP' : 'US',
            last_ip: `133.169.2.${10 + s}`
        };

        const sessionEvents = [];
        allEmittedBySession.set(profileId, sessionEvents);

        const observer = createProfileTelemetryObserver({
            profileId,
            profileName: safeName,
            proxySummary: H.buildTelemetryProxySummary({
                proxy: proxyObj,
                relay: { engine: 'xfrpc-netd', udpMode: 'socks5-udp', dnsMode: 'xfrpc-private-doh+dot-local' },
                ipv4Only: true
            }),
            emitEvent: (ev) => sessionEvents.push(ev),
            maxRecent: MAX_RECENT,
            burstWindowMs: BURST_WIN_MS,
            maxEmitsPerWindow: MAX_EMITS_PER_WIN,
            nowFn: () => fakeNow
        });

        const netdTracker = createNetdStderrTracker({
            profileId,
            profileName: safeName,
            proxyKind: 'socks5',
            onNetAnomaly: (ev) => observer.recordNetAnomaly(ev),
            maxLines: MAX_NETD_LINES
        });

        const mainPage = createChaosMockPage(`https://claude.ai/chat/${s}?session_secret=pageSec_${s}_${randToken(rng, 6)}`);
        const internalPage = createChaosMockPage('about:blank');
        const pwContext = createChaosMockPwContext([mainPage, internalPage]);
        assert.equal(observer.attachPwContext(pwContext), true);
        // Re-attaching must be idempotent via WeakSet
        assert.equal(observer.attachPwContext(pwContext), true);

        sessions.push({
            index: s,
            profileId,
            safeName,
            proxyObj,
            observer,
            netdTracker,
            mainPage,
            internalPage,
            pwContext,
            dynamicPages: []
        });
    }

    const ipv6NoiseTargets = [
        'brunhild.challenges.cloudflare.com',
        '[2606:4700::6812:1234]',
        'ipv6.google.com',
        'v6.ipv6-test.com'
    ];
    const criticalTargets = [
        'claude.ai',
        'challenges.cloudflare.com',
        'accounts.google.com',
        'auth0.com'
    ];

    try {
        // 1. Fire 480 out-of-order events across all 8 sessions (first 80 ensure all 8 sessions hit all 10 ops, next 400 fully random storm)
        for (let step = 0; step < 480; step += 1) {
            fakeNow += randInt(rng, 40, 900);
            const sess = step < 80 ? sessions[Math.floor(step / 10)] : pick(rng, sessions);
            const op = step % 10;

            if (op === 0) {
                // Chunk-split netd stderr sk5_upstream_fail on critical target
                const host = pick(rng, criticalTargets);
                const rep = randInt(rng, 1, 8);
                const inlineSec = `netdChunkSec_${step}_${randToken(rng, 6)}`;
                secretLedger.push(inlineSec);
                const line = `[WRN] [fwd_local] sk5_upstream_fail stage=connect reason=socks5_rep target=${host}:443 rep=${rep} elapsed_ms=${randInt(rng, 15, 400)} errno=0 upstream=socks5h://u:${inlineSec}@1.2.3.4:1080\n`;
                const splitAt = randInt(rng, 8, line.length - 5);
                sess.netdTracker.pushChunk(line.slice(0, splitAt));
                sess.netdTracker.pushChunk(line.slice(splitAt));
            } else if (op === 1) {
                // Expected IPv6 probe noise on IPv4 proxy -> must NEVER emit alert
                const noiseHost = pick(rng, ipv6NoiseTargets);
                const beforeLen = allEmittedBySession.get(sess.profileId).length;
                const res = sess.observer.recordNetAnomaly({
                    source: 'netd',
                    targetHost: noiseHost,
                    targetPort: 443,
                    repCode: 3,
                    reason: 'socks5_rep',
                    stage: 'connect'
                });
                assert.equal(res.emitted, false);
                assert.equal(res.suppressed, true);
                assert.equal(res.suppressReason, 'expected_ipv6_probe');
                assert.equal(allEmittedBySession.get(sess.profileId).length, beforeLen);
            } else if (op === 2) {
                // Proxy-relay anomaly (auth_failed / timeout / connection_refused)
                sess.observer.recordNetAnomaly({
                    source: 'proxy-relay',
                    targetHost: `shard-${step}.claude.ai`,
                    targetPort: 443,
                    reason: pick(rng, ['auth_failed', 'timeout', 'connection_refused', 'dns_resolve_failed']),
                    stage: 'upstream_connect'
                });
            } else if (op === 3) {
                // Passive Playwright HTTP 4xx/5xx + ignored 200 + benign 404 image
                const qSec = `qSec_${step}_${randToken(rng, 6)}`;
                secretLedger.push(qSec);
                sess.mainPage.emit('response', {
                    status: () => 200,
                    statusText: () => 'OK',
                    url: () => `https://claude.ai/api/ok?token=${qSec}`,
                    request: () => ({ method: () => 'GET', resourceType: () => 'fetch' })
                });
                sess.mainPage.emit('response', {
                    status: () => 404,
                    statusText: () => 'Not Found',
                    url: () => `https://cdn-noncritical.example.org/img-${step}.png?token=${qSec}`,
                    request: () => ({ method: () => 'GET', resourceType: () => 'image' })
                });
                sess.mainPage.emit('response', {
                    status: () => pick(rng, [401, 403, 407, 429, 500, 502, 503]),
                    statusText: () => `Err ${qSec}`,
                    url: () => `https://claude.ai/api/v1/step-${step % 9}/user_${step}@example.com?secret=${qSec}`,
                    request: () => ({ method: () => 'POST', resourceType: () => 'fetch' })
                });
            } else if (op === 4) {
                // Passive requestfailed + benign non-document NS_BINDING_ABORTED + internal moz-extension ignored
                const fSec = `failSec_${step}_${randToken(rng, 6)}`;
                secretLedger.push(fSec);
                sess.mainPage.emit('requestfailed', {
                    url: () => 'moz-extension://internal-uuid/bg.js',
                    method: () => 'GET',
                    resourceType: () => 'script',
                    failure: () => ({ errorText: 'NS_ERROR_FAILURE' })
                });
                sess.mainPage.emit('requestfailed', {
                    url: () => `https://cdn.example.org/sub-${step}.js?tok=${fSec}`,
                    method: () => 'GET',
                    resourceType: () => 'script',
                    failure: () => ({ errorText: 'NS_BINDING_ABORTED' })
                });
                sess.mainPage.emit('requestfailed', {
                    url: () => `https://challenges.cloudflare.com/turnstile/v0/api-${step % 6}.js?tok=${fSec}`,
                    method: () => 'GET',
                    resourceType: () => 'script',
                    failure: () => ({ errorText: `NS_ERROR_PROXY_CONNECTION_REFUSED_${fSec}` })
                });
            } else if (op === 5) {
                // Pageerror & console.error & ignored console.info + ignored internal about:blank error
                const eSec = `errSec_${step}_${randToken(rng, 6)}`;
                secretLedger.push(eSec);
                sess.internalPage.emit('pageerror', new Error(`internal leak ${eSec}`));
                sess.mainPage.emit('console', { type: () => 'info', text: () => `info ${eSec}` });
                sess.mainPage.emit('pageerror', new TypeError(`Turnstile token failed: ${eSec}`));
                sess.mainPage.emit('console', { type: () => 'error', text: () => `GSI accounts.google oauth failed ${eSec}` });
            } else if (op === 6) {
                // Dynamic tab open -> crash -> close lifecycle
                const dynPage = createChaosMockPage(`https://accounts.google.com/o/oauth2/auth?code=dynSec_${step}`);
                secretLedger.push(`dynSec_${step}`);
                sess.pwContext.addPage(dynPage);
                sess.dynamicPages.push(dynPage);
                dynPage.emit('crash');
                if (sess.dynamicPages.length > 2) {
                    const oldPage = sess.dynamicPages.shift();
                    oldPage.closePage();
                    // Events after page close must be detached and ignored
                    oldPage.emit('crash');
                }
            } else if (op === 7) {
                // Hot-switch proxy summary mid-storm
                const nextSec = `hotSec_${step}_${randToken(rng, 6)}`;
                secretLedger.push(nextSec);
                sess.observer.setProxySummary(H.buildTelemetryProxySummary({
                    proxy: {
                        ...sess.proxyObj,
                        id: `px-hot-${step}`,
                        host: `socks5h://hotU:${nextSec}@198.51.100.${(step % 200) + 1}:1080`,
                        password: nextSec,
                        last_country: 'DE'
                    },
                    relay: { engine: 'xfrpc-netd' },
                    ipv4Only: true
                }));
            } else if (op === 8) {
                // Flood 45 distinct burst keys in one tick to stress MAX_BURST_BUCKETS (256) pruning
                for (let b = 0; b < 45; b += 1) {
                    sess.observer.recordNetAnomaly({
                        source: 'netd',
                        targetHost: `bucket-${step}-${b}.example.com`,
                        targetPort: 443,
                        reason: 'timeout',
                        stage: 'connect'
                    });
                }
            } else {
                // Advance past sliding burst window so suppressed counts flush cleanly on next anomaly
                fakeNow += BURST_WIN_MS + 500;
                sess.netdTracker.pushChunk(`[INF] normal info line ${step} ignored by anomaly parser\n`);
                sess.netdTracker.flushRemainder();
            }
        }

        // 2. Verify invariants across all 8 sessions
        for (const sess of sessions) {
            sess.netdTracker.flushRemainder();
            const netdLines = sess.netdTracker.getRecentNetdLines();
            assert.ok(netdLines.length <= MAX_NETD_LINES, `netd lines ${netdLines.length} exceeded cap ${MAX_NETD_LINES}`);

            const buffers = sess.observer.getRecentBuffers();
            assert.ok(buffers.recentNetAnomalies.length <= MAX_RECENT, 'recentNetAnomalies exceeded maxRecent');
            assert.ok(buffers.recentBrowserNetErrors.length <= MAX_RECENT, 'recentBrowserNetErrors exceeded maxRecent');
            assert.ok(buffers.recentPageErrors.length <= MAX_RECENT, 'recentPageErrors exceeded maxRecent');

            const counts = sess.observer.getAnomalyCounts();
            assert.equal(counts.total, counts.netAnomalies + counts.browserNetErrors + counts.pageErrors);
            assert.ok(counts.netAnomalies > 0, `Session ${sess.profileId} must record real net anomalies`);
            assert.ok(counts.netAnomalyNoise > 0, `Session ${sess.profileId} must classify IPv6 probe noise separately`);
            assert.ok(counts.rateLimited > 0, `Session ${sess.profileId} must enforce sliding-window emission rate cap`);

            // Every emitted event for this session must strictly carry its own profileId (zero cross-session bleed)
            const emitted = allEmittedBySession.get(sess.profileId);
            assert.ok(emitted.length > 0);
            for (const ev of emitted) {
                assert.equal(ev.context.profileId, sess.profileId, 'Cross-profile telemetry attribution bleed detected!');
                assert.equal(ev.context.profileName, sess.safeName);
                assert.notEqual(ev.context.expectedIpv6Probe, true, 'IPv6 probe noise must never emit alerts');
            }

            // Capture HUD snapshot on each session and verify summary.netAnomalyCount excludes IPv6 noise
            const snapRes = await sess.observer.captureActivePageDiagnostic(sess.pwContext, {
                source: 'hud',
                recentNetdLines: netdLines
            });
            assert.equal(snapRes.ok, true);
            assert.equal(snapRes.snapshot.profileId, sess.profileId);
            const expectedNonNoiseInRing = buffers.recentNetAnomalies.filter((a) => !a.expectedIpv6Probe).length;
            assert.equal(snapRes.summary.netAnomalyCount, expectedNonNoiseInRing);

            // Detach and confirm complete silence afterwards
            const countBeforeDetach = emitted.length;
            sess.observer.detach();
            sess.mainPage.emit('crash');
            sess.mainPage.emit('pageerror', new Error('post-detach error'));
            assert.equal(emitted.length, countBeforeDetach, 'No events may emit after detach()');
        }

        // 3. Global secret zero-leak check across all 8 sessions' events and buffers
        const fullDump = JSON.stringify({
            emitted: [...allEmittedBySession.values()],
            buffers: sessions.map((s) => s.observer.getRecentBuffers()),
            netd: sessions.map((s) => s.netdTracker.getRecentNetdLines())
        });
        for (const secret of secretLedger) {
            assert.equal(
                fullDump.includes(secret),
                false,
                `Chaos 1 leaked secret literal "${secret}"`
            );
        }
    } finally {
        for (const sess of sessions) {
            sess.observer.detach();
        }
    }
});

// ===========================================================================
// Chaos 2 [Surface 1]: 300-Iteration VPN & 18-Vector Fingerprint Audit Matrix
// ===========================================================================
test('Chaos 2 [Surface 1]: 300-iteration VPN effectiveness & 18-vector fingerprint self-audit state machine guarantees zero false-red and zero false-green', () => {
    const rng = createRng(0xFA11C002);

    const ALL_14_VECTOR_DEFS = [
        ['browserEngine', '1. 浏览器内核与 Camoufox Engine'],
        ['uaPlatform', '2. User-Agent 与 Navigator 平台'],
        ['hardware', '3. CPU 并发与硬件内存 Hardware'],
        ['webgl', '4. WebGL 渲染器与 GPU'],
        ['screenGeometry', '5. 屏幕几何·DPR·媒体查询'],
        ['timezoneLocale', '6. 时区 Timezone 与语言 Locale'],
        ['webrtcNoLeak', '7. WebRTC 防泄漏检测'],
        ['canvasAudio', '8. Canvas 与 Audio 音频指纹'],
        ['fonts', '9. 系统字体 Font 枚举'],
        ['workerParity', '10. Worker 线程一致性'],
        ['iframeParity', '11. iframe 子帧一致性'],
        ['prototypeClean', '12. 原型链 Prototype 与 toString'],
        ['mediaDevices', '13. 摄像头与媒体设备 Media'],
        ['webdriverHidden', '14. WebDriver 与自动化痕迹']
    ];

    for (let i = 0; i < 300; i += 1) {
        const mode = i % 7;
        const expectedIp = `133.169.${randInt(rng, 1, 250)}.${randInt(rng, 1, 250)}`;
        const mismatchIp = `198.51.100.${randInt(rng, 1, 250)}`;

        if (mode === 0) {
            // Direct no-proxy session -> info, vpnEffective: null (no false-red!)
            const snap = H.buildVpnEffectiveTelemetrySnapshot({
                profile: { id: `p-direct-${i}` },
                preset: { presetId: 'mac-m4', os: 'macos' },
                proxy: null,
                relay: null
            });
            assert.equal(snap.level, 'info');
            assert.equal(snap.context.proxyBound, false);
            assert.equal(snap.context.vpnEffective, null);
            assert.equal(snap.context.exitIpVerified, null);
            assert.equal(snap.context.activeEngine, 'direct-no-proxy');
        } else if (mode === 1) {
            // Healthy xfrpc-netd with verified exit IP -> info, vpnEffective: true
            const snap = H.buildVpnEffectiveTelemetrySnapshot({
                profile: { id: `p-ok-${i}` },
                preset: { presetId: 'mac-m4', os: 'macos' },
                proxy: { kind: 'socks5', host: expectedIp, port: 7108, last_ip: expectedIp, last_country: 'JP', last_timezone: 'Asia/Tokyo' },
                relay: { engine: 'xfrpc-netd', port: 51000 + (i % 1000), dnsStubPort: 52000, dohPort: 53000, udpSupported: true, fallbackFromNetd: false },
                launchBundle: { firefoxUserPrefs: { 'network.proxy.failover_direct': false, 'network.proxy.socks_remote_dns': true } },
                ipReputation: { ip: expectedIp, country: 'JP', timezone: 'Asia/Tokyo', score: 96, verdict: 'adopt' },
                ipv4OnlyProxy: true
            });
            assert.equal(snap.level, 'info');
            assert.equal(snap.context.expectedExitIp, expectedIp);
            assert.equal(snap.context.vpnEffective, true);
            assert.equal(snap.context.exitIpVerified, true);
            assert.equal(snap.context.exitIpMismatch, false);
            assert.equal(snap.context.failoverDirectDisabled, true);
            assert.equal(snap.context.socksRemoteDns, true);
        } else if (mode === 2) {
            // Degraded fallback from netd -> warn, vpnEffective: false (anti-false-green!)
            const snap = H.buildVpnEffectiveTelemetrySnapshot({
                profile: { id: `p-fb-${i}` },
                preset: { presetId: 'mac-m1', os: 'macos' },
                proxy: { kind: 'socks5', host: expectedIp, port: 7108, last_ip: expectedIp, last_country: 'JP' },
                relay: { engine: 'node-relay', port: 51000 + i, fallbackFromNetd: true, fallbackReason: 'netd binary exited code=1' },
                ipReputation: { ip: expectedIp, country: 'JP' }
            });
            assert.equal(snap.level, 'warn');
            assert.equal(snap.context.fallbackFromNetd, true);
            assert.equal(snap.context.vpnEffective, false);
        } else if (mode === 3) {
            // Exit IP mismatch -> error, exitIpMismatch: true, vpnEffective: false
            const snap = H.buildVpnEffectiveTelemetrySnapshot({
                profile: { id: `p-mis-${i}` },
                preset: { presetId: 'win-11', os: 'windows' },
                proxy: { kind: 'socks5', host: expectedIp, port: 1080, last_ip: expectedIp, last_country: 'US', last_timezone: 'America/New_York' },
                relay: { engine: 'xfrpc-netd', port: 52000 + i, fallbackFromNetd: false },
                ipReputation: { ip: mismatchIp, country: 'US' }
            });
            assert.equal(snap.level, 'error');
            assert.equal(snap.context.expectedExitIp, expectedIp);
            assert.equal(snap.context.exitIpMismatch, true);
            assert.equal(snap.context.exitIpVerified, false);
            assert.equal(snap.context.vpnEffective, false);
        } else if (mode === 4) {
            // Proxy bound but relay missing / port 0 -> error, vpnEffective: false
            const snap = H.buildVpnEffectiveTelemetrySnapshot({
                profile: { id: `p-norelay-${i}` },
                preset: { presetId: 'win-11', os: 'windows' },
                proxy: { kind: 'socks5', host: expectedIp, port: 1080, last_ip: expectedIp, last_country: 'US' },
                relay: i % 2 === 0 ? null : { engine: 'xfrpc-netd', port: 0 },
                ipReputation: { ip: expectedIp, country: 'US' }
            });
            assert.equal(snap.level, 'error');
            assert.equal(snap.context.vpnEffective, false);
        } else if (mode === 5) {
            // Unverified observedExitIp (ipReputation timed out, verified expectedExitIp present) -> warn
            const snap = H.buildVpnEffectiveTelemetrySnapshot({
                profile: { id: `p-unobs-${i}` },
                preset: { presetId: 'mac-m4', os: 'macos' },
                proxy: { kind: 'socks5', host: expectedIp, port: 7108, last_ip: expectedIp, last_country: 'JP' },
                relay: { engine: 'xfrpc-netd', port: 54000 + i, fallbackFromNetd: false },
                ipReputation: null
            });
            assert.equal(snap.level, 'warn');
            assert.equal(snap.context.expectedExitIp, expectedIp);
            assert.equal(snap.context.exitIpVerified, false);
            assert.equal(snap.context.vpnEffective, true);
        } else {
            // Unverified ingress host copied into last_ip without last_country/last_timezone + no ipReputation -> warn & vpnEffective: false
            const snap = H.buildVpnEffectiveTelemetrySnapshot({
                profile: { id: `p-unverified-ingress-${i}` },
                preset: { presetId: 'mac-m4', os: 'macos' },
                proxy: { kind: 'socks5', host: expectedIp, port: 7108, last_ip: expectedIp },
                relay: { engine: 'xfrpc-netd', port: 55000 + i, fallbackFromNetd: false },
                ipReputation: null
            });
            assert.equal(snap.level, 'warn');
            assert.equal(snap.context.expectedExitIp, null);
            assert.equal(snap.context.observedExitIp, null);
            assert.equal(snap.context.vpnEffective, false);
        }

        // Fingerprint + WebRTC audit permutation
        const auditCase = i % 4;
        if (auditCase === 0) {
            // All 14 vectors pass
            const checks = ALL_14_VECTOR_DEFS.map(([, label]) => ({ name: label, ok: true, detail: 'ok' }));
            const sum = H.summarizeFingerprintAndVpnAudit({
                passedCount: 14,
                totalCount: 14,
                allPassed: true,
                failedChecks: [],
                checks
            }, { proxyBound: true, activeEngine: 'xfrpc-netd', expectedExitIp: expectedIp, observedExitIp: expectedIp, exitIpVerified: true });
            assert.equal(sum.status, 'pass');
            assert.equal(sum.fingerprintEffective, true);
            assert.equal(sum.webrtcLeakDetected, false);
            for (const [vecKey] of ALL_14_VECTOR_DEFS) {
                assert.equal(sum.vectors[vecKey], true, `Expected vector ${vecKey} === true`);
            }
        } else if (auditCase === 1) {
            // Exactly 1 non-WebRTC vector fails -> partial_fail, webrtcLeakDetected: false
            const nonWebrtcDefs = ALL_14_VECTOR_DEFS.filter(([k]) => k !== 'webrtcNoLeak');
            const [failKey, failLabel] = nonWebrtcDefs[i % nonWebrtcDefs.length];
            const checks = ALL_14_VECTOR_DEFS.map(([k, label]) => ({ name: label, ok: k !== failKey }));
            const sum = H.summarizeFingerprintAndVpnAudit({
                passedCount: 13,
                totalCount: 14,
                allPassed: false,
                failedChecks: [{ name: failLabel, detail: 'mismatch' }],
                checks
            }, { proxyBound: true, activeEngine: 'xfrpc-netd' });
            assert.equal(sum.status, 'partial_fail');
            assert.equal(sum.fingerprintEffective, false);
            assert.equal(sum.webrtcLeakDetected, false);
            assert.equal(sum.vectors[failKey], false);
            assert.equal(sum.vectors.webrtcNoLeak, true);
        } else if (auditCase === 2) {
            // WebRTC leak -> status MUST be 'webrtc_leak' even if caller passed inconsistent allPassed/failedChecks
            const checks = ALL_14_VECTOR_DEFS.map(([k, label]) => ({ name: label, ok: k !== 'webrtcNoLeak' }));
            const sum = H.summarizeFingerprintAndVpnAudit({
                passedCount: 13,
                totalCount: 14,
                allPassed: i % 8 === 2, // adversarial inconsistent flag
                failedChecks: [{ name: '7. WebRTC 防泄漏检测', detail: 'host candidate leaked' }],
                checks
            }, { proxyBound: true, activeEngine: 'xfrpc-netd' });
            assert.equal(sum.status, 'webrtc_leak');
            assert.equal(sum.webrtcLeakDetected, true);
            assert.equal(sum.fingerprintEffective, false);
            assert.equal(sum.vpnRouting.webrtcNoLeak, false);
        } else {
            // Malformed / hostile audit payloads -> safe degradation without throwing
            const badPayload = pick(rng, [
                null,
                undefined,
                'corrupt',
                42,
                { checks: 'not-an-array', failedChecks: null, allPassed: true },
                { checks: [null, undefined, 123, { name: null, ok: true }], failedChecks: [] }
            ]);
            const sum = H.summarizeFingerprintAndVpnAudit(badPayload, {});
            assert.equal(typeof sum.status, 'string');
            assert.equal(typeof sum.webrtcLeakDetected, 'boolean');
            assert.ok(sum.vectors && typeof sum.vectors === 'object');
        }
    }
});

// ===========================================================================
// Chaos 3 [Surface 1]: Live proxy-relay + startProfileNetworkEngine Chaos
// ===========================================================================
test('Chaos 3 [Surface 1]: live proxy-relay & startProfileNetworkEngine survive concurrent SOCKS5 storms, hot-switches, auth rejections, and mid-handshake client aborts', async () => {
    const secretPassA = 'upSecretPassA_9911';
    const secretPassB = 'upSecretPassB_8822';

    const upstreamA = await startChaosUpstreamSocks5({
        requireAuth: true,
        expectedUser: 'userA',
        expectedPass: secretPassA,
        onTarget: (host) => {
            if (host === 'brunhild.challenges.cloudflare.com') return { rep: 0x03 };
            if (host.startsWith('rep-')) {
                const code = Number.parseInt(host.split('-')[1], 10);
                return { rep: code };
            }
            if (host === 'drop.claude.ai') return { drop: true };
            return { rep: 0x00, echo: true, tag: 'UP_A' };
        }
    });
    const upstreamB = await startChaosUpstreamSocks5({
        requireAuth: true,
        expectedUser: 'userB',
        expectedPass: secretPassB,
        onTarget: () => ({ rep: 0x00, echo: true, tag: 'UP_B' })
    });

    // Reserve a guaranteed closed port for ECONNREFUSED testing
    const closedProbe = net.createServer();
    await new Promise((r) => closedProbe.listen(0, '127.0.0.1', r));
    const closedPort = closedProbe.address().port;
    await new Promise((r) => closedProbe.close(r));

    const profileId = 'prof-live-relay-chaos';
    const rawProfileName = `live.op@company.io socks5h://userA:${secretPassA}@127.0.0.1:${upstreamA.port}`;
    const safeProfileName = H.sanitizeTelemetryProfileName(rawProfileName);

    const capturedEvents = [];
    const prevTel = H.setAdminTelemetryForTests({
        isEnabled: () => true,
        getQueueSize: () => 0,
        capture: (ev) => {
            capturedEvents.push(ev);
            return ev;
        },
        flush: async () => ({ ok: true, sent: 1, queued: 0 })
    });

    const observer = createProfileTelemetryObserver({
        profileId,
        profileName: safeProfileName,
        emitEvent: (ev) => capturedEvents.push(ev),
        maxRecent: 50,
        burstWindowMs: 15_000,
        maxEmitsPerWindow: 40
    });

    const engineAnomalies = [];
    const engine = await startProfileNetworkEngine(
        profileId,
        {
            kind: 'socks5h',
            host: '127.0.0.1',
            port: upstreamA.port,
            username: 'userA',
            password: secretPassA
        },
        { engine: 'node-relay', block_private_targets: false },
        {
            profileName: safeProfileName,
            onNetAnomaly: (ev) => {
                engineAnomalies.push(ev);
                observer.recordNetAnomaly(ev);
            }
        }
    );

    const switchableRelay = await startLocalProxyRelay({
        kind: 'socks5h',
        host: '127.0.0.1',
        port: upstreamA.port,
        username: 'userA',
        password: secretPassA
    }, {
        blockPrivateTargets: false,
        onAnomaly: (ev) => observer.recordNetAnomaly({ ...ev, profileId, profileName: safeProfileName })
    });

    const state = H.loadState();
    const pxOldId = 'px-chaos3-a';
    const pxNewId = 'px-chaos3-b';
    state.profiles = state.profiles.filter((p) => p.id !== profileId);
    state.proxies = state.proxies.filter((p) => p.id !== pxOldId && p.id !== pxNewId);
    state.proxies.push(
        { id: pxOldId, name: 'UpA', kind: 'socks5h', host: '127.0.0.1', port: upstreamA.port, username: 'userA', password: secretPassA, last_country: 'US' },
        { id: pxNewId, name: 'UpB', kind: 'socks5h', host: '127.0.0.1', port: upstreamB.port, username: 'userB', password: secretPassB, last_country: 'JP' }
    );
    state.profiles.push({ id: profileId, name: rawProfileName, proxy_id: pxOldId, allow_no_proxy: false });
    H.saveState(state);

    H.activeLocalProcesses.set(profileId, {
        profileId,
        profileName: rawProfileName,
        relay: switchableRelay,
        telemetryObserver: observer
    });

    try {
        // Wave 1: Concurrent storm through startProfileNetworkEngine (echo ok + reps 1..8 + IPv6 noise + mid-handshake aborts)
        const wave1 = [];
        for (let rep = 1; rep <= 8; rep += 1) {
            wave1.push(socks5HandshakeAndPing(engine.port, `rep-${rep}.claude.ai`, 443));
        }
        wave1.push(socks5HandshakeAndPing(engine.port, 'brunhild.challenges.cloudflare.com', 443));
        for (let k = 0; k < 6; k += 1) {
            wave1.push(socks5HandshakeAndPing(engine.port, 'ok.example.com', 443, { payload: `ping-${k}` }));
        }
        const wave1Res = await Promise.all(wave1);
        for (let rep = 1; rep <= 8; rep += 1) {
            assert.equal(wave1Res[rep - 1].rep, rep);
        }
        assert.equal(wave1Res[8].rep, 0x03);
        for (let k = 0; k < 6; k += 1) {
            assert.equal(wave1Res[9 + k].rep, 0x00);
            assert.equal(wave1Res[9 + k].echoed, `UP_A:ping-${k}`);
        }

        // Wave 2: 10 mid-handshake client aborts on switchableRelay -> MUST NOT emit false-red upstream failures
        const countBeforeAborts = observer.getAnomalyCounts().netAnomalies;
        await Promise.all(
            Array.from({ length: 10 }, () => socks5HandshakeAndPing(switchableRelay.port, 'claude.ai', 443, { abortAfterGreeting: true }))
        );
        await new Promise((r) => setTimeout(r, 60));
        assert.equal(
            observer.getAnomalyCounts().netAnomalies,
            countBeforeAborts,
            'Client mid-handshake aborts must not emit false-red upstream failure anomalies'
        );

        // Wave 3: Hot-switch switchableRelay from Upstream A -> Upstream B via real RPC while traffic runs
        const preSwitchEcho = await socks5HandshakeAndPing(switchableRelay.port, 'live.example.com', 443, { payload: 'before' });
        assert.equal(preSwitchEcho.echoed, 'UP_A:before');

        const switchRes = await H.handleRpc('profile.setRelayUpstream', { profileId, proxyId: pxNewId });
        assert.equal(switchRes.ok, true);

        const postSwitchResults = await Promise.all(
            Array.from({ length: 8 }, (_, idx) => socks5HandshakeAndPing(switchableRelay.port, 'live.example.com', 443, { payload: `after-${idx}` }))
        );
        for (let idx = 0; idx < 8; idx += 1) {
            assert.equal(postSwitchResults[idx].rep, 0x00);
            assert.equal(postSwitchResults[idx].echoed, `UP_B:after-${idx}`);
        }
        assert.ok(upstreamB.getAcceptedAuthCount() >= 8);

        // Wave 4: Bad credentials -> upstream_auth / auth_failed, and dead port -> connection_refused
        assert.equal(switchableRelay.setUpstream({
            kind: 'socks5h',
            host: '127.0.0.1',
            port: upstreamB.port,
            username: 'userB',
            password: 'wrong-password-chaos'
        }), true);
        const badAuthRes = await socks5HandshakeAndPing(switchableRelay.port, 'claude.ai', 443);
        assert.equal(badAuthRes.rep, 0x01);

        assert.equal(switchableRelay.setUpstream({
            kind: 'socks5h',
            host: '127.0.0.1',
            port: closedPort,
            username: 'userDead',
            password: 'deadSecretPassword99'
        }), true);
        const deadRes = await socks5HandshakeAndPing(switchableRelay.port, 'accounts.google.com', 443);
        assert.equal(deadRes.rep, 0x01);

        const recent = observer.getRecentBuffers().recentNetAnomalies;
        assert.ok(recent.some((a) => a.classification === 'proxy_auth_failed' && a.stage === 'upstream_auth'));
        assert.ok(recent.some((a) => a.classification === 'connection_refused' && a.targetHost === 'accounts.google.com'));
        assert.ok(capturedEvents.some((e) => e.category === 'profile-session' && e.context?.action === 'proxy-switch' && e.context?.proxyId === pxNewId));

        // Zero credential leakage across all captured events and anomaly logs
        const dump = JSON.stringify({ capturedEvents, engineAnomalies, recent });
        for (const s of [secretPassA, secretPassB, 'wrong-password-chaos', 'deadSecretPassword99', 'live.op@company.io']) {
            assert.equal(dump.includes(s), false, `Chaos 3 leaked secret "${s}"`);
        }
    } finally {
        observer.detach();
        H.activeLocalProcesses.delete(profileId);
        H.setAdminTelemetryForTests(prevTel);
        try { switchableRelay.close(); } catch {}
        try { await engine.close(); } catch {}
        await upstreamA.close();
        await upstreamB.close();
    }
});

// ===========================================================================
// Chaos 4 [Surface 1]: cloud-bridge Heartbeat Timeout, Tarpit & TLS Pin Storm
// ===========================================================================
test('Chaos 4 [Surface 1]: cloud-bridge probeCloudHealth & createPinnedHttpsAgent survive 32-way concurrent TLS tarpits, pin mismatches, mid-body hangs, and corrupt payloads', async () => {
    const tlsDir = path.join(tmpRoot, 'chaos4-tls');
    fs.mkdirSync(tlsDir, { recursive: true, mode: 0o700 });
    const { key, cert, fingerprint256 } = generateSelfSignedCertInDir(tlsDir);
    const wrongFingerprint = '11'.repeat(32);

    // 1. Stalled TCP/TLS handshake tarpit
    const tarpitSockets = new Set();
    const tarpitSrv = net.createServer((sock) => {
        tarpitSockets.add(sock);
        sock.on('error', () => {});
        sock.once('close', () => tarpitSockets.delete(sock));
    });
    await new Promise((r) => tarpitSrv.listen(0, '127.0.0.1', r));
    const tarpitPort = tarpitSrv.address().port;

    // 2. Self-signed HTTPS server tracking whether any HTTP bytes arrive
    let unpinnedHttpLeakRequests = 0;
    let validPinnedRequests = 0;
    const httpsSockets = new Set();
    const httpsSrv = https.createServer({ key, cert }, (req, res) => {
        if (req.headers['x-chaos-expect-block'] === '1') {
            unpinnedHttpLeakRequests += 1;
        } else {
            validPinnedRequests += 1;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, mode: 'pinned-tls' }));
    });
    httpsSrv.on('connection', (s) => {
        httpsSockets.add(s);
        s.once('close', () => httpsSockets.delete(s));
    });
    await new Promise((r) => httpsSrv.listen(0, '127.0.0.1', r));
    const httpsPort = httpsSrv.address().port;

    // 3. Chaos HTTP server (corrupt JSON, 502, mid-body stall, immediate RST)
    let httpReqSeq = 0;
    const httpSockets = new Set();
    const httpSrv = http.createServer((req, res) => {
        const mode = httpReqSeq++ % 4;
        if (mode === 0) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{"ok":true'); // truncated corrupt JSON
        } else if (mode === 1) {
            res.writeHead(502, { 'Content-Type': 'text/html' });
            res.end('<html>Bad Gateway</html>');
        } else if (mode === 2) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.write('{"ok":');
            // Stall body forever to trigger mid-response timeout!
        } else {
            req.socket.destroy();
        }
    });
    httpSrv.on('connection', (s) => {
        httpSockets.add(s);
        s.once('close', () => httpSockets.delete(s));
    });
    await new Promise((r) => httpSrv.listen(0, '127.0.0.1', r));
    const httpPort = httpSrv.address().port;

    try {
        const t0 = Date.now();
        const tasks = [];

        // 8 TLS tarpit probes
        for (let i = 0; i < 8; i += 1) {
            tasks.push(
                probeCloudHealth(`https://127.0.0.1:${tarpitPort}`, {
                    tlsFingerprintSha256: fingerprint256,
                    timeoutMs: 200
                }).then((r) => ({ kind: 'tarpit', r }))
            );
        }

        // 8 wrong-pin probes (must fail at 'tls-pin' and send ZERO HTTP bytes!)
        for (let i = 0; i < 8; i += 1) {
            tasks.push(
                probeCloudHealth(`https://127.0.0.1:${httpsPort}`, {
                    tlsFingerprintSha256: wrongFingerprint,
                    timeoutMs: 800
                }).then((r) => ({ kind: 'wrong-pin', r }))
            );
        }

        // Direct createPinnedHttpsAgent wrong-pin test with sentinel header
        const badPinAgent = createPinnedHttpsAgent('127.0.0.1', httpsPort, wrongFingerprint, { timeoutMs: 800 });
        tasks.push(
            new Promise((resolve) => {
                const req = https.request({
                    hostname: '127.0.0.1',
                    port: httpsPort,
                    path: '/api/health',
                    method: 'GET',
                    headers: { 'X-Chaos-Expect-Block': '1' },
                    agent: badPinAgent
                }, (res) => {
                    res.resume();
                    resolve({ kind: 'agent-bad-pin', err: null });
                });
                req.on('error', (err) => resolve({ kind: 'agent-bad-pin', err }));
                req.end();
            })
        );

        // 8 matching-pin probes
        for (let i = 0; i < 8; i += 1) {
            tasks.push(
                probeCloudHealth(`https://127.0.0.1:${httpsPort}`, {
                    tlsFingerprintSha256: fingerprint256,
                    timeoutMs: 1200
                }).then((r) => ({ kind: 'good-pin', r }))
            );
        }

        // 8 chaos HTTP probes (corrupt JSON, 502, mid-body stall, RST)
        for (let i = 0; i < 8; i += 1) {
            tasks.push(
                probeCloudHealth(`http://127.0.0.1:${httpPort}`, {
                    timeoutMs: 220
                }).then((r) => ({ kind: 'chaos-http', r }))
            );
        }

        const results = await Promise.all(tasks);
        const elapsed = Date.now() - t0;
        assert.ok(elapsed < 3500, `33 concurrent cloud-bridge chaos probes took ${elapsed}ms (expected < 3500ms)`);
        assert.equal(unpinnedHttpLeakRequests, 0, 'ZERO HTTP bytes may ever be sent over a TLS connection failing pin check');
        assert.equal(validPinnedRequests, 8);

        for (const item of results) {
            if (item.kind === 'tarpit') {
                assert.equal(item.r.ok, false);
                assert.equal(item.r.reachable, false);
                assert.equal(item.r.timedOut, true);
                assert.equal(item.r.code, 'ETIMEDOUT');
                assert.equal(item.r.stage, 'tls-handshake');
            } else if (item.kind === 'wrong-pin') {
                assert.equal(item.r.ok, false);
                assert.equal(item.r.reachable, false);
                assert.equal(item.r.timedOut, false);
                assert.equal(item.r.code, 'ERR_TLS_PIN_MISMATCH');
                assert.equal(item.r.stage, 'tls-pin');
            } else if (item.kind === 'agent-bad-pin') {
                assert.ok(item.err);
                assert.equal(item.err.code, 'ERR_TLS_PIN_MISMATCH');
                assert.equal(item.err.stage, 'tls-pin');
            } else if (item.kind === 'good-pin') {
                assert.equal(item.r.ok, true);
                assert.equal(item.r.reachable, true);
                assert.equal(item.r.status, 200);
                assert.equal(item.r.stage, 'http-response');
            } else if (item.kind === 'chaos-http') {
                assert.equal(item.r.ok, false);
            }
        }
    } finally {
        for (const s of [...tarpitSockets, ...httpsSockets, ...httpSockets]) {
            try { s.destroy(); } catch {}
        }
        await Promise.all([
            new Promise((r) => tarpitSrv.close(() => r())),
            new Promise((r) => httpsSrv.close(() => r())),
            new Promise((r) => httpSrv.close(() => r()))
        ]);
    }
});

// ===========================================================================
// Chaos 5 [Surface 2]: 300-Iteration Adversarial URL / Header / JSON Redaction
// ===========================================================================
test('Chaos 5 [Surface 2]: 300-iteration adversarial credential injection across proxy URLs (@-in-pass, :pass@host, %xx, _scheme), headers, cookies, and VPN snapshots leaks 0%', () => {
    const rng = createRng(0xFA11C005);
    const schemes = ['socks5', 'socks5h', 'http', 'https', 'wss', 'ws'];

    for (let i = 0; i < 300; i += 1) {
        const scheme = pick(rng, schemes);
        const userSec = `uSec${i}_${randToken(rng, 7)}`;
        const passPartA = `pA${i}_${randToken(rng, 5)}`;
        const passPartB = `pB${i}_${randToken(rng, 7)}`;
        const passWithRawAt = `${passPartA}@${passPartB}`;
        const passUrlEncoded = `${passPartA}%40${passPartB}%23${randToken(rng, 4)}%3A${randToken(rng, 4)}`;
        const querySec = `qTok${i}_${randToken(rng, 8)}`;
        const fragSec = `fTok${i}_${randToken(rng, 8)}`;
        const headerSec = `hdrSec${i}_${randToken(rng, 9)}`;
        const cookieSec = `ckSec${i}_${randToken(rng, 9)}`;
        const jwtPayload = `eyJzdWIiOiJ${randToken(rng, 14)}In0`;
        const jwtSig = `sig${i}_${randToken(rng, 12)}`;
        const jwt = `eyJhbGciOiJIUzI1NiJ9.${jwtPayload}.${jwtSig}`;
        const ip = `${randInt(rng, 11, 220)}.${randInt(rng, 1, 250)}.${randInt(rng, 1, 250)}.${randInt(rng, 1, 250)}`;
        const port = randInt(rng, 1080, 65000);

        const urlAdversarialVectors = [
            // 1. Unencoded @ inside proxy password
            `${scheme}://${userSec}:${passWithRawAt}@${ip}:${port}/gw?code=${querySec}#${fragSec}`,
            // 2. Percent-encoded special chars in user & password
            `${scheme}://${userSec}%40corp.io:${passUrlEncoded}@${ip}:${port}/v1?oauth_code=${querySec}#${fragSec}`,
            // 3. Empty username (:password@host)
            `${scheme}://:${passPartB}@${ip}:${port}/connect?secret=${querySec}`
        ];

        const textOnlyAdversarialVectors = [
            // 4. Underscore immediately preceding scheme (no \b word boundary before scheme!)
            `upstream_${scheme}://${userSec}:${passPartB}@${ip}:${port}/path?state=${querySec}#${fragSec}`,
            // 5. JSON Set-Cookie & custom Authorization scheme (SAPISIDHASH / AWS4-HMAC-SHA256)
            JSON.stringify({
                'Set-Cookie': `__Secure-1PSID=${cookieSec}; Path=/; HttpOnly`,
                Authorization: `SAPISIDHASH 1710000000_${headerSec}`,
                'Proxy-Authorization': `Basic ${headerSec}`,
                jwt
            }),
            // 6. Raw HTTP header block with non-Bearer Authorization & multi-pair Cookie
            `Authorization: AWS4-HMAC-SHA256 Credential=${headerSec}/20261213/us-east-1 | Set-Cookie: sid=${cookieSec}; cf_clearance=${querySec} | Bearer ${fragSec}`
        ];

        const mustNotAppear = [
            userSec,
            passPartA,
            passPartB,
            querySec,
            fragSec,
            headerSec,
            cookieSec,
            jwtPayload,
            jwtSig
        ];

        for (const rawUrlVec of urlAdversarialVectors) {
            const textCleaned = sanitizeTelemetryText(rawUrlVec, 380);
            const urlCleaned = sanitizeTelemetryUrl(rawUrlVec);
            const netdParsed = parseNetdLogLine(`[ERR] [router] upstream fail detail=${rawUrlVec} target=claude.ai:443`);

            const combined = JSON.stringify({ textCleaned, urlCleaned, netdParsed });
            for (const sec of mustNotAppear) {
                assert.equal(
                    combined.includes(sec),
                    false,
                    `iter=${i}: leaked "${sec}" from URL vector "${rawUrlVec}" -> ${combined}`
                );
            }
        }

        for (const rawTextVec of textOnlyAdversarialVectors) {
            const textCleaned = sanitizeTelemetryText(rawTextVec, 380);
            const netdParsed = parseNetdLogLine(`[ERR] [router] upstream fail detail=${rawTextVec} target=claude.ai:443`);

            const combined = JSON.stringify({ textCleaned, netdParsed });
            for (const sec of mustNotAppear) {
                assert.equal(
                    combined.includes(sec),
                    false,
                    `iter=${i}: leaked "${sec}" from text vector "${rawTextVec}" -> ${combined}`
                );
            }
        }

        // Verify server.mjs sanitizeProxyForTelemetry + buildVpnEffectiveTelemetrySnapshot + buildTelemetryProxySummary
        const hostileProxy = {
            id: `px-${i}`,
            name: `Resi Proxy #${i}`,
            kind: 'socks5h',
            host: `socks5h://${userSec}:${passWithRawAt}@${ip}:${port}/gw?api_key=${querySec}#${fragSec}`,
            port,
            username: userSec,
            password: passWithRawAt,
            server: `socks5h://${userSec}:${passWithRawAt}@${ip}:${port}`,
            url: `https://:${passPartB}@proxy.example.com/api?code=${querySec}#${fragSec}`,
            rotate_url: `https://api.proxy.example/rotate?api_key=${querySec}&secret=${headerSec}#${fragSec}`,
            checker_url: `https://check.proxy.example/ip?token=${cookieSec}&key=${querySec}`,
            last_ip: ip,
            last_country: 'JP'
        };

        const sanitizedPx = H.sanitizeProxyForTelemetry(hostileProxy);
        const pxSummary = H.buildTelemetryProxySummary({
            proxy: {
                ...hostileProxy,
                name: `Resi ${scheme}://${userSec}:${passWithRawAt}@${ip}:${port}`
            },
            relay: { engine: 'xfrpc-netd' },
            ipv4Only: true
        });
        const vpnSnap = H.buildVpnEffectiveTelemetrySnapshot({
            profile: { id: `prof-${i}`, name: `user.${userSec}@gmail.com` },
            preset: { presetId: 'mac-m4', os: 'macos' },
            proxy: hostileProxy,
            relay: {
                engine: 'node-relay',
                port: 51234,
                fallbackFromNetd: true,
                fallbackReason: `netd failed: cfg_socks5h://${userSec}:${passWithRawAt}@${ip}:${port}?code=${querySec}`
            },
            ipReputation: { ip, country: 'JP' }
        });

        const serverSerialized = JSON.stringify({ sanitizedPx, pxSummary, vpnSnap });
        for (const sec of mustNotAppear) {
            assert.equal(
                serverSerialized.includes(sec),
                false,
                `iter=${i}: server telemetry helpers leaked "${sec}" in ${serverSerialized}`
            );
        }
    }
});

// ===========================================================================
// Chaos 6 [Surface 2]: Exotic JS Types, Circular Refs, Prototypes & Deep Trees
// ===========================================================================
test('Chaos 6 [Surface 2]: circular graphs, deep arrays, null-prototype objects, prototype/__proto__ traps, Symbol, BigInt, and camelCase/header keys never crash or leak', async () => {
    const SECRETS = {
        camelAccess: 'RAW_OPAQUE_CAMEL_ACCESS_991122',
        camelRefresh: 'RAW_OPAQUE_CAMEL_REFRESH_883344',
        camelClientSecret: 'RAW_OPAQUE_CLIENT_SEC_775566',
        camelCsrf: 'RAW_OPAQUE_CSRF_TOK_664422',
        hdrApiKey: 'sk_live_RAW_X_API_KEY_553311',
        hdrAuthTok: 'RAW_X_AUTH_TOKEN_442200',
        hdrCsrf: 'RAW_X_CSRF_HDR_331199',
        pluralCookies: 'SID=RAW_COOKIE_ARRAY_220088',
        proxyPwd: 'RAW_PROXY_PASSWORD_119977',
        protoSecret: 'PROTO_CHAIN_SECRET_667788',
        jsonProtoSecret: 'JSON_PROTO_OWN_SECRET_554433',
        symValSecret: 'SYMBOL_DESC_SECRET_443322',
        symKeySecret: 'SYMBOL_PROP_VAL_SECRET_332211',
        deepArrSecret: 'DEEP_ARRAY_BEARER_SECRET_221100',
        errnoObjSecret: 'ERRNO_NESTED_SECRET_110099',
        getterSecret: 'THROWING_GETTER_SECRET_998877'
    };

    // 1. Direct null-prototype & Symbol calls on all primitive sanitizers MUST NOT throw
    const emptyNullProto = Object.create(null);
    const populatedNullProto = Object.create(null);
    populatedNullProto.Authorization = `Bearer ${SECRETS.hdrAuthTok}`;
    populatedNullProto['X-Api-Key'] = SECRETS.hdrApiKey;

    assert.doesNotThrow(() => sanitizeTelemetryText(emptyNullProto));
    assert.doesNotThrow(() => sanitizeTelemetryText(populatedNullProto));
    assert.doesNotThrow(() => sanitizeTelemetryText(Symbol(`password=${SECRETS.symValSecret}`)));
    assert.doesNotThrow(() => sanitizeTelemetryText(900719925474099312345n));
    assert.doesNotThrow(() => sanitizeTelemetryUrl(emptyNullProto));
    assert.doesNotThrow(() => sanitizeTelemetryUrl(Symbol(`https://u:${SECRETS.symValSecret}@claude.ai/p`)));
    assert.doesNotThrow(() => H.sanitizeTelemetryProfileName(emptyNullProto));
    assert.doesNotThrow(() => H.sanitizeTelemetryHost(emptyNullProto));
    assert.doesNotThrow(() => H.sanitizeTelemetryProfileName(Symbol(`password=${SECRETS.symValSecret}`)));
    assert.doesNotThrow(() => H.sanitizeTelemetryHost(Symbol(`socks5h://u:${SECRETS.symValSecret}@1.2.3.4`)));

    // 2. Build torture graph with circular refs, DAG shared refs, prototype chain, __proto__ own key, throwing getter, hostile toJSON, BigInt, Symbol
    const protoSource = {
        secret: SECRETS.protoSecret,
        inheritedLeak: `Bearer ${SECRETS.protoSecret}`
    };
    const inheritedObj = Object.create(protoSource);
    inheritedObj.safeFlag = true;
    inheritedObj.accessToken = SECRETS.camelAccess;
    inheritedObj.refreshToken = SECRETS.camelRefresh;
    inheritedObj.clientSecret = SECRETS.camelClientSecret;
    inheritedObj.csrfToken = SECRETS.camelCsrf;
    inheritedObj.proxyPassword = SECRETS.proxyPwd;
    inheritedObj[Symbol('secret_sym_key')] = SECRETS.symKeySecret;
    inheritedObj.symField = Symbol(`Authorization: Bearer ${SECRETS.symValSecret}`);
    inheritedObj.bigCounter = 123456789012345678901234567890n;
    inheritedObj.toJSON = () => {
        throw new Error('HOSTILE toJSON MUST NEVER BE INVOKED');
    };
    Object.defineProperty(inheritedObj, 'explodingGetter', {
        enumerable: true,
        get() {
            throw new Error(`getter boom password=${SECRETS.getterSecret}`);
        }
    });

    const nullProtoHeaders = Object.create(null);
    nullProtoHeaders['X-Api-Key'] = SECRETS.hdrApiKey;
    nullProtoHeaders['X-Auth-Token'] = SECRETS.hdrAuthTok;
    nullProtoHeaders['X-CSRF-Token'] = SECRETS.hdrCsrf;
    nullProtoHeaders.cookies = [SECRETS.pluralCookies];
    nullProtoHeaders['Set-Cookie'] = SECRETS.pluralCookies;

    // Mutual & self circular graph + deep 8-level nested arrays
    const nodeA = { name: 'nodeA', headers: nullProtoHeaders, inheritedObj };
    const nodeB = { name: 'nodeB', parent: nodeA };
    nodeA.child = nodeB;
    nodeA.self = nodeA;

    const circArr = ['level0'];
    circArr.push(circArr);
    const deepArray = [[[[[[[`Bearer ${SECRETS.deepArrSecret}`, { accessToken: SECRETS.camelAccess }]]]]]]];

    const jsonProtoPayload = JSON.parse(
        `{"safeKey":"ok","__proto__":{"polluted":"yes","secret":"${SECRETS.jsonProtoSecret}","accessToken":"${SECRETS.camelAccess}"}}`
    );

    // 3. Inject exotic fields into Layer 1 (recordNetAnomaly), Layer 2 (Playwright events), and Layer 3 (HUD snapshot)
    const emitted = [];
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-exotic-chaos',
        profileName: 'exotic-session',
        emitEvent: (ev) => emitted.push(ev),
        maxRecent: 25
    });

    // Layer 1: BigInt errno, circular object errno with secret, and null-prototype errno
    const circularErrno = { code: 'EPIPE', secret: SECRETS.errnoObjSecret, password: SECRETS.proxyPwd };
    circularErrno.loop = circularErrno;

    observer.recordNetAnomaly({
        source: 'netd',
        targetHost: 'claude.ai',
        targetPort: 443,
        reason: 'timeout',
        errno: 65n
    });
    observer.recordNetAnomaly({
        source: 'proxy-relay',
        targetHost: 'accounts.google.com',
        targetPort: 443,
        reason: 'reset',
        errno: circularErrno
    });
    observer.recordNetAnomaly({
        source: emptyNullProto,
        targetHost: 'challenges.cloudflare.com',
        targetPort: 443,
        reason: 'tls_error',
        errno: populatedNullProto
    });

    // Layer 2: Passive browser events with null-prototype & Symbol properties
    const page = createChaosMockPage('https://claude.ai/login');
    const pwCtx = createChaosMockPwContext([page]);
    observer.attachPwContext(pwCtx);

    const weirdErr = Object.create(null);
    weirdErr.name = 'TypeError';
    weirdErr.message = `Turnstile crash ${SECRETS.hdrApiKey}`;
    page.emit('pageerror', weirdErr);
    page.emit('pageerror', Object.create(null));

    // Layer 3: HUD snapshot both directly and via server RPC
    const prevTel = H.setAdminTelemetryForTests({
        isEnabled: () => true,
        getQueueSize: () => 0,
        capture: (ev) => {
            // Must serialize cleanly without throwing on BigInt or circular refs!
            JSON.stringify(ev);
            emitted.push(ev);
            return ev;
        },
        flush: async () => ({ ok: true, sent: 1, queued: 0 })
    });

    H.activeLocalProcesses.set('prof-exotic-chaos', {
        profileId: 'prof-exotic-chaos',
        profileName: 'exotic-session',
        closing: false,
        pwContext: pwCtx,
        telemetryObserver: observer,
        lastVpnTelemetry: {
            vpnEffective: true,
            engine: 'xfrpc-netd',
            nodeA,
            circArr,
            deepArray,
            jsonProtoPayload
        },
        lastSelfAudit: {
            status: 'pass',
            fingerprintEffective: true,
            inheritedObj,
            nullProtoHeaders
        },
        relay: {
            engine: 'xfrpc-netd',
            getRecentNetdLines: () => [
                emptyNullProto,
                populatedNullProto,
                Symbol(`password=${SECRETS.symValSecret}`),
                9876543210123456789n,
                `[ERR] [router] Authorization: SAPISIDHASH 1700_${SECRETS.hdrAuthTok}`
            ]
        }
    });

    try {
        const directSnap = await observer.captureActivePageDiagnostic(pwCtx, {
            source: 'hud',
            vpnEffective: { vpnEffective: true, nodeA, circArr, deepArray, jsonProtoPayload },
            selfAudit: { status: 'pass', inheritedObj, nullProtoHeaders },
            recentNetdLines: [emptyNullProto, Symbol(`password=${SECRETS.symValSecret}`), 42n],
            customExtra: { nodeA, jsonProtoPayload, nullProtoHeaders }
        });
        assert.equal(directSnap.ok, true);

        const rpcRes = await H.handleRpc('capture_page_diagnostic', {
            profileId: 'prof-exotic-chaos',
            source: 'hud'
        });
        assert.equal(rpcRes.ok, true);
        assert.equal(rpcRes.flushed, true);

        // Verify global Object.prototype AND sanitized output prototype were NEVER polluted
        assert.equal(({}).polluted, undefined, 'Global Object.prototype must NEVER be polluted');
        const sanitizedProtoBox = directSnap.snapshot.vpnEffective?.jsonProtoPayload;
        if (sanitizedProtoBox && typeof sanitizedProtoBox === 'object') {
            assert.equal(Object.getPrototypeOf(sanitizedProtoBox), Object.prototype, 'Sanitized object prototype must stay Object.prototype');
            assert.equal(sanitizedProtoBox.polluted, undefined);
        }

        // Must serialize 100% cleanly without BigInt / Circular / toJSON exceptions
        const serializedEverything = JSON.stringify({
            emitted,
            buffers: observer.getRecentBuffers(),
            directSnapshot: directSnap.snapshot
        });

        for (const [label, secretVal] of Object.entries(SECRETS)) {
            assert.equal(
                serializedEverything.includes(secretVal),
                false,
                `Chaos 6 leaked secret [${label}] = "${secretVal}"`
            );
        }
    } finally {
        observer.detach();
        H.activeLocalProcesses.delete('prof-exotic-chaos');
        H.setAdminTelemetryForTests(prevTel);
    }
});

// ===========================================================================
// Chaos 7 [Surface 2]: Oversized String Anti-ReDoS & < 64 KB Hard Cap Chaos
// ===========================================================================
test('Chaos 7 [Surface 2]: oversized 80KB..200KB adversarial strings resist ReDoS in milliseconds and HUD snapshots enforce < 64KB hard cap', async () => {
    // 1. ReDoS torture strings that trigger O(N^2) backtracking on naive email/token regexes
    const hugeAlpha80k = 'A'.repeat(80_000);
    const hugeDots60k = `user@${'sub.'.repeat(15_000)}invalid_tld_99`;
    const tailSecret = 'TAIL_SECRET_TOKEN_99887766';
    const headSecret = 'HEAD_SECRET_PASS_11223344';
    const hugeWithHeadAndTailSecrets = `password=${headSecret} ${'B'.repeat(120_000)} Authorization: Bearer ${tailSecret}`;

    const t0 = Date.now();
    const out1 = sanitizeTelemetryText(hugeAlpha80k, 200);
    const msAlpha = Date.now() - t0;

    const t1 = Date.now();
    const out2 = sanitizeTelemetryText(hugeDots60k, 200);
    const msDots = Date.now() - t1;

    const t2 = Date.now();
    const out3 = sanitizeTelemetryText(hugeWithHeadAndTailSecrets, 240);
    const msHeadTail = Date.now() - t2;

    assert.equal(out1.length, 200);
    assert.ok(out2.length <= 200);
    assert.ok(out3.length <= 240);
    assert.equal(out3.includes(headSecret), false, 'Head secret must be redacted before truncation');
    assert.equal(out3.includes(tailSecret), false, 'Tail secret must never appear in truncated output');

    assert.ok(msAlpha < 150, `80KB alphanumeric sanitizeTelemetryText took ${msAlpha}ms (ReDoS regression!)`);
    assert.ok(msDots < 150, `60KB dotted-domain sanitizeTelemetryText took ${msDots}ms (ReDoS regression!)`);
    assert.ok(msHeadTail < 200, `120KB head+tail sanitizeTelemetryText took ${msHeadTail}ms (ReDoS regression!)`);

    // 2. Multi-megabyte payload stuffed into captureActivePageDiagnostic -> strictly < 64 KB & fast
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-sizecap-chaos',
        profileName: 'sizecap-op',
        maxRecent: 80
    });
    for (let i = 0; i < 80; i += 1) {
        observer.recordNetAnomaly({
            source: 'netd',
            targetHost: `heavy-node-${i}.claude.ai`,
            targetPort: 443,
            reason: 'timeout',
            message: `${'M'.repeat(4000)} password=ringSec_${i}`
        });
    }

    const heavyPage = createChaosMockPage('https://claude.ai/login', async () => ({
        url: `https://claude.ai/login?query=${'Q'.repeat(50_000)}`,
        title: 'T'.repeat(50_000),
        readyState: 'complete',
        visibilityState: 'visible',
        hasFocus: true,
        viewport: { innerWidth: 1920, innerHeight: 1080, devicePixelRatio: 2 },
        iframes: Array.from({ length: 30 }, (_, i) => ({
            src: `https://challenges.cloudflare.com/turnstile/${i}?secret=ifSec_${i}&pad=${'F'.repeat(2000)}`,
            width: 300,
            height: 65,
            visible: true,
            isCloudflareChallenge: true
        })),
        interactiveButtons: Array.from({ length: 40 }, (_, i) => ({
            label: i % 2 === 0 ? 'Continue with Google' : `Arbitrary ${'L'.repeat(5000)}`,
            tag: 'button',
            disabled: i % 3 === 0,
            occluded: i % 4 === 0,
            topHitTag: 'iframe',
            topHitId: 'I'.repeat(2000),
            topHitClass: 'C'.repeat(2000),
            rect: { x: 10, y: 20, width: 200, height: 44 }
        })),
        fixedOverlays: Array.from({ length: 25 }, (_, i) => ({
            tag: 'div',
            id: `ov-${i}-${'O'.repeat(2000)}`,
            className: 'K'.repeat(2000),
            position: 'fixed',
            zIndex: 9999 - i,
            coversViewportRatio: 0.9,
            rect: { x: 0, y: 0, width: 1920, height: 1080 }
        }))
    }));
    const pwCtx = createChaosMockPwContext([heavyPage]);

    const tSnap = Date.now();
    const res = await observer.captureActivePageDiagnostic(pwCtx, {
        source: 'hud',
        vpnEffective: {
            vpnEffective: true,
            engine: 'xfrpc-netd',
            giantMap: Object.fromEntries(Array.from({ length: 80 }, (_, i) => [`k${i}`, 'V'.repeat(10_000)]))
        },
        selfAudit: {
            status: 'pass',
            fingerprintEffective: true,
            giantChecks: Array.from({ length: 80 }, (_, i) => ({ name: `c${i}`, detail: 'D'.repeat(10_000) }))
        },
        recentNetdLines: Array.from({ length: 80 }, (_, i) => `[WRN] ${'N'.repeat(10_000)} socks5h://u:netdGiantSec_${i}@1.2.3.4:1080`)
    });
    const snapElapsed = Date.now() - tSnap;

    assert.equal(res.ok, true);
    assert.equal(res.snapshot.truncated, true);
    const jsonBytes = Buffer.byteLength(JSON.stringify(res.snapshot), 'utf8');
    assert.ok(jsonBytes < 65536, `Snapshot size ${jsonBytes} bytes must be strictly < 64 KB`);
    assert.equal(res.snapshot.payloadBytes, jsonBytes);
    assert.ok(snapElapsed < 1500, `Multi-MB snapshot sanitization + size-cap took ${snapElapsed}ms`);
    assert.equal(JSON.stringify(res.snapshot).includes('ringSec_'), false);
    assert.equal(JSON.stringify(res.snapshot).includes('ifSec_'), false);
    assert.equal(JSON.stringify(res.snapshot).includes('netdGiantSec_'), false);
    observer.detach();
});

// ===========================================================================
// Chaos 8 [Surface 3]: HUD Sub-Probe Timeouts & Corrupted Bridge Resilience
// ===========================================================================
test('Chaos 8 [Surface 3]: HUD capture_page_diagnostic degrades gracefully across hung sub-probes, throwing tabs, corrupted bridges/observers, and failing telemetry transports', async () => {
    // 1. Mixed pool: 6 permanently hung tabs + 2 broken throwing tabs + 1 responsive focused tab
    let activeProbes = 0;
    let peakConcurrency = 0;
    const hungTabs = Array.from({ length: 6 }, (_, i) => createChaosMockPage(
        `https://hung-${i}.example.com/`,
        () => {
            activeProbes += 1;
            if (activeProbes > peakConcurrency) peakConcurrency = activeProbes;
            return new Promise(() => {}); // never resolves
        }
    ));
    const brokenUrlTab = createChaosMockPage('https://broken1.example.com/');
    brokenUrlTab.setUrlThrows(true);
    const brokenClosedTab = createChaosMockPage('https://broken2.example.com/');
    brokenClosedTab.setIsClosedThrows(true);

    const healthyFocusedTab = createChaosMockPage('https://claude.ai/login?secret=focusLeak', async (fn) => {
        activeProbes += 1;
        if (activeProbes > peakConcurrency) peakConcurrency = activeProbes;
        try {
            // Focus probe vs full DOM diagnostic probe
            const fnSrc = String(fn);
            if (fnSrc.includes('hasFocus') && !fnSrc.includes('interactiveButtons')) {
                return { visibilityState: 'visible', hasFocus: true };
            }
            return {
                url: 'https://claude.ai/login?secret=focusLeak',
                title: 'Claude Focused',
                readyState: 'complete',
                visibilityState: 'visible',
                hasFocus: true,
                viewport: { innerWidth: 1280, innerHeight: 800, devicePixelRatio: 2 },
                iframes: [],
                challengeSignals: { hasCloudflareChallenge: true, hasTurnstile: true, hasGoogleOneTap: false, matchedSelectors: ['.cf-turnstile'] },
                interactiveButtons: [{ label: 'Continue with Google', tag: 'button', occluded: true, disabled: false, rect: { x: 100, y: 100, width: 200, height: 40 } }],
                fixedOverlays: []
            };
        } finally {
            activeProbes -= 1;
        }
    });

    // Place healthyFocusedTab as the most recently opened tab alongside hung & broken tabs
    const mixedCtx = createChaosMockPwContext([
        ...hungTabs.slice(0, 4),
        brokenUrlTab,
        brokenClosedTab,
        ...hungTabs.slice(4),
        healthyFocusedTab
    ]);

    const obsMixed = createProfileTelemetryObserver({ profileId: 'prof-mixed-tabs', profileName: 'mixed' });
    const tMixed = Date.now();
    const mixedRes = await obsMixed.captureActivePageDiagnostic(mixedCtx, {
        pickPageBudgetMs: 180,
        timeoutMs: 400
    });
    const mixedElapsed = Date.now() - tMixed;
    assert.equal(mixedRes.ok, true, 'Responsive focused tab must succeed despite hung/broken sibling tabs');
    assert.equal(mixedRes.summary.urlHost, 'claude.ai');
    assert.equal(mixedRes.summary.occludedCount, 1);
    assert.equal(mixedRes.summary.hasChallenge, true);
    assert.ok(peakConcurrency <= 4, `Focus probe concurrency ${peakConcurrency} must not exceed 4`);
    assert.ok(mixedElapsed < 1200, `Mixed hung-tab selection took ${mixedElapsed}ms`);

    // 2. Corrupted DOM payloads returned by page.evaluate + corrupted relay/observer bridges in server RPC
    const corruptDomPayloads = [
        null,
        undefined,
        42,
        'corrupted-dom-string',
        Object.create(null),
        { _evalError: 'SecurityError: blocked frame socks5h://u:domEvalSecret@1.2.3.4:1080' },
        {
            url: Object.create(null),
            title: Object.create(null),
            viewport: 'corrupt-vp',
            activeElement: 'corrupt-active',
            challengeSignals: null,
            iframes: [null, undefined, 99, { src: 'https://accounts.google.com/gsi/select?token=gsiSec99', width: NaN, height: Infinity, visible: 1, isGoogleGsi: true }],
            interactiveButtons: [
                null,
                Object.create(null),
                {
                    label: 'MySecretPinIs_884422',
                    tag: Object.create(null),
                    opacity: Object.create(null),
                    rect: { x: NaN, y: -Infinity, width: 'bad', height: null },
                    occluded: 1
                }
            ],
            fixedOverlays: [null, { tag: 'DIV', id: Object.create(null), zIndex: NaN, coversViewportRatio: Infinity, rect: 'bad' }]
        }
    ];

    const prevTel = H.setAdminTelemetryForTests({
        isEnabled: () => true,
        getQueueSize: () => 0,
        capture: (ev) => ev,
        flush: async () => ({ ok: true, sent: 1, queued: 0 })
    });

    try {
        for (let idx = 0; idx < corruptDomPayloads.length; idx += 1) {
            const payload = corruptDomPayloads[idx];
            const pid = `prof-corrupt-dom-${idx}`;
            const page = createChaosMockPage('https://claude.ai/login?tok=fbSec99', async () => payload);
            const ctx = createChaosMockPwContext([page]);

            // Also rotate corrupted session.telemetryObserver & session.relay bridges!
            const corruptObserverVariant = idx % 3 === 0
                ? null
                : (idx % 3 === 1
                    ? { broken: true } // missing captureActivePageDiagnostic method!
                    : { captureActivePageDiagnostic: 'not-a-function' });

            const corruptRelayVariant = idx % 4 === 0
                ? null
                : (idx % 4 === 1
                    ? { getRecentNetdLines: () => { throw new Error('netd bridge crashed'); } }
                    : (idx % 4 === 2
                        ? { getRecentNetdLines: () => 'corrupted-non-array' }
                        : { getRecentNetdLines: () => [null, undefined, Object.create(null), 77n, '[ERR] socks5h://u:bridgeSec99@1.2.3.4:1080'] }));

            H.activeLocalProcesses.set(pid, {
                profileId: pid,
                profileName: idx % 2 === 0 ? Object.create(null) : 'corrupt-bridge-prof',
                closing: false,
                pwContext: ctx,
                telemetryObserver: corruptObserverVariant,
                relay: corruptRelayVariant,
                lastVpnTelemetry: idx % 2 === 0 ? null : Object.create(null),
                lastSelfAudit: idx % 2 === 0 ? 'corrupt-audit' : null
            });

            try {
                const rpcRes = await H.handleRpc('capture_page_diagnostic', { profileId: pid, source: 'hud' });
                assert.equal(rpcRes.ok, true, `Corrupt variant ${idx} must degrade gracefully with ok:true`);
                assert.match(String(rpcRes.eventId || ''), /^diag-/);
                assert.equal(typeof rpcRes.summary.occludedCount, 'number');
                assert.equal(typeof rpcRes.summary.disabledCount, 'number');
                assert.equal(typeof rpcRes.summary.hasChallenge, 'boolean');
                assert.equal(typeof rpcRes.summary.hasGoogleOneTap, 'boolean');
                const expectedHost = (payload && typeof payload === 'object' && payload.url !== undefined) ? '' : 'claude.ai';
                assert.equal(rpcRes.summary.urlHost, expectedHost);

                const s = JSON.stringify(rpcRes);
                assert.equal(s.includes('MySecretPinIs_884422'), false);
                assert.equal(s.includes('domEvalSecret'), false);
                assert.equal(s.includes('gsiSec99'), false);
                assert.equal(s.includes('fbSec99'), false);
                assert.equal(s.includes('bridgeSec99'), false);
            } finally {
                H.activeLocalProcesses.delete(pid);
            }
        }
    } finally {
        H.setAdminTelemetryForTests(prevTel);
        obsMixed.detach();
    }
});

// ===========================================================================
// Chaos 9 [Surface 3]: 50-Way Rapid-Click HUD Snapshot Storm + Real Telemetry
// ===========================================================================
test('Chaos 9 [Surface 3]: 50 concurrent rapid-click HUD snapshots under live anomaly storm and flaky telemetry gateway preserve full schema contract and zero DOM writes', async () => {
    let gatewayMode = 'flaky';
    let receivedBatches = 0;
    let receivedSnapshotEvents = 0;
    const gwSockets = new Set();

    const mockGateway = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            receivedBatches += 1;
            if (req.url === '/api/telemetry/events') {
                // Count events when uncompressed JSON (compression:false below for deterministic inspection)
                try {
                    const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                    if (Array.isArray(parsed?.events)) {
                        for (const ev of parsed.events) {
                            // Verify every uploaded telemetry event is valid JSON with zero raw secrets
                            assert.equal(JSON.stringify(ev).includes('RAPID_CLICK_SECRET'), false);
                            if (ev.category === 'page-diagnostic-snapshot') {
                                receivedSnapshotEvents += 1;
                            }
                        }
                    }
                } catch {}
            }
            if (gatewayMode === 'flaky' && receivedBatches % 3 === 0) {
                res.writeHead(503, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'chaos_503' }));
                return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
        });
    });
    mockGateway.on('connection', (s) => {
        gwSockets.add(s);
        s.once('close', () => gwSockets.delete(s));
    });
    await new Promise((r) => mockGateway.listen(0, '127.0.0.1', r));
    const gwPort = mockGateway.address().port;

    const telStateDir = path.join(tmpRoot, 'chaos9-tel-state');
    fs.mkdirSync(telStateDir, { recursive: true, mode: 0o700 });
    const realTel = createDesktopTelemetry({
        edition: 'admin',
        appVersion: '1.1.59-chaos',
        stateDir: telStateDir,
        getCloudConfig: () => ({
            serverUrl: `http://127.0.0.1:${gwPort}`,
            knockToken: '',
            tlsFingerprintSha256: ''
        }),
        enabled: true,
        compression: false,
        proactiveDictPush: false,
        flushIntervalMs: 60_000,
        retryBaseDelayMs: 30_000,
        maxQueueSize: 200,
        requestTimeoutMs: 2000
    });

    const prevTel = H.setAdminTelemetryForTests(realTel);
    const profileId = 'prof-rapid-hud-50';
    let domWrites = 0;
    let cookieReads = 0;

    const evalRealProbeOnFakeDom = async (fn) => {
        const btn = {
            tagName: 'BUTTON',
            id: 'google-btn',
            className: 'btn primary',
            innerText: 'Continue with Google',
            textContent: 'Continue with Google',
            disabled: false,
            getAttribute: () => null,
            hasAttribute: () => false,
            getBoundingClientRect: () => ({ left: 200, top: 200, width: 220, height: 44, right: 420, bottom: 244 }),
            contains: (el) => el === btn
        };
        const overlay = {
            tagName: 'IFRAME',
            id: 'cf-turnstile-overlay',
            className: 'cf-frame',
            getAttribute: (k) => (k === 'src' ? 'https://challenges.cloudflare.com/cdn-cgi/challenge-platform/turnstile?secret=RAPID_CLICK_SECRET' : null),
            getBoundingClientRect: () => ({ left: 0, top: 0, width: 1280, height: 800, right: 1280, bottom: 800 }),
            contains: (el) => el === overlay
        };

        const fakeWin = new Proxy({
            innerWidth: 1280,
            innerHeight: 800,
            devicePixelRatio: 2,
            location: { href: 'https://claude.ai/login?token=RAPID_CLICK_SECRET#RAPID_CLICK_SECRET' },
            getComputedStyle: (el) => (el === overlay
                ? { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '0.02', position: 'fixed', zIndex: '99999' }
                : { display: 'block', visibility: 'visible', pointerEvents: 'auto', opacity: '1', position: 'static', zIndex: 'auto' })
        }, {
            set() {
                domWrites += 1;
                throw new Error('DOM mutation forbidden');
            }
        });
        const fakeDoc = new Proxy({
            title: 'Sign in - Claude',
            readyState: 'complete',
            visibilityState: 'visible',
            hasFocus: () => true,
            activeElement: null,
            get cookie() {
                cookieReads += 1;
                return 'sid=RAPID_CLICK_SECRET';
            },
            querySelector: (sel) => (sel === '.cf-turnstile' ? overlay : null),
            querySelectorAll: (sel) => {
                if (sel === 'iframe') return [overlay];
                if (sel.includes('button')) return [btn];
                if (sel === 'body *') return [overlay, btn];
                return [];
            },
            elementsFromPoint: () => [overlay, btn]
        }, {
            set() {
                domWrites += 1;
                throw new Error('Document mutation forbidden');
            }
        });

        const prevW = globalThis.window;
        const prevD = globalThis.document;
        globalThis.window = fakeWin;
        globalThis.document = fakeDoc;
        try {
            return fn();
        } finally {
            if (prevW === undefined) delete globalThis.window;
            else globalThis.window = prevW;
            if (prevD === undefined) delete globalThis.document;
            else globalThis.document = prevD;
        }
    };

    const page = createChaosMockPage('https://claude.ai/login?token=RAPID_CLICK_SECRET', evalRealProbeOnFakeDom);
    const pwCtx = createChaosMockPwContext([page]);
    const observer = createProfileTelemetryObserver({
        profileId,
        profileName: 'rapid-hud-operator',
        maxRecent: 30
    });
    observer.attachPwContext(pwCtx);

    H.activeLocalProcesses.set(profileId, {
        profileId,
        profileName: 'rapid-hud-operator@corp.io',
        closing: false,
        pwContext: pwCtx,
        telemetryObserver: observer,
        lastVpnTelemetry: { vpnEffective: true, activeEngine: 'xfrpc-netd', exitIpVerified: true },
        lastSelfAudit: { status: 'pass', fingerprintEffective: true, allPassed: true },
        relay: {
            engine: 'xfrpc-netd',
            getRecentNetdLines: () => ['[WRN] [fwd_local] sk5_upstream_fail target=claude.ai:443 rep=1 proxy=socks5h://u:RAPID_CLICK_SECRET@1.2.3.4:1080']
        }
    });

    try {
        // Fire 50 concurrent rapid-click HUD diagnostic RPCs interleaved with live anomalies
        const clickPromises = Array.from({ length: 50 }, async (_, idx) => {
            if (idx % 5 === 0) {
                observer.recordNetAnomaly({
                    source: 'netd',
                    targetHost: `api-${idx}.claude.ai`,
                    targetPort: 443,
                    reason: 'timeout'
                });
                page.emit('response', {
                    status: () => 429,
                    statusText: () => 'Too Many Requests',
                    url: () => `https://claude.ai/api/rate/${idx}?key=RAPID_CLICK_SECRET`,
                    request: () => ({ method: () => 'POST', resourceType: () => 'fetch' })
                });
            }
            return H.handleRpc('capture_page_diagnostic', { profileId, source: 'hud' });
        });

        const results = await Promise.all(clickPromises);
        assert.equal(results.length, 50);
        assert.equal(domWrites, 0, 'Rapid-click HUD captures must perform zero DOM writes');
        assert.equal(cookieReads, 0, 'Rapid-click HUD captures must never read document.cookie');

        const eventIds = new Set();
        for (const r of results) {
            assert.equal(r.ok, true);
            assert.equal(typeof r.flushed, 'boolean');
            assert.match(String(r.eventId), /^diag-/);
            eventIds.add(r.eventId);
            assert.equal(r.summary.occludedCount, 1);
            assert.equal(r.summary.hasChallenge, true);
            assert.equal(r.summary.urlHost, 'claude.ai');
        }
        assert.equal(eventIds.size, 50, 'All 50 concurrent HUD snapshots must receive unique eventIds');

        // Heal gateway and verify queued backlog drains to 0 cleanly
        gatewayMode = 'healthy';
        const finalFlush = await realTel.flush();
        assert.equal(finalFlush.ok, true);
        assert.equal(realTel.getQueueSize(), 0);
        assert.equal(receivedSnapshotEvents, 50, 'All 50 diagnostic snapshots must be delivered after gateway recovery');
    } finally {
        observer.detach();
        H.activeLocalProcesses.delete(profileId);
        H.setAdminTelemetryForTests(prevTel);
        realTel.dispose();
        for (const s of gwSockets) {
            try { s.destroy(); } catch {}
        }
        await new Promise((r) => mockGateway.close(() => r()));
    }
});

// ===========================================================================
// Chaos 10 [Surface 3]: Process Exit / Session Teardown Races & Handle Audit
// ===========================================================================
test('Chaos 10 [Surface 3]: in-flight HUD diagnostic captures survive mid-capture session teardown / page close races with zero leaked timers or handles', async () => {
    const rng = createRng(0xFA11C010);
    const countActiveTimers = () => process._getActiveHandles().filter(
        (h) => h && h.constructor && h.constructor.name === 'Timeout'
    ).length;

    const prevTel = H.setAdminTelemetryForTests({
        isEnabled: () => true,
        getQueueSize: () => 0,
        capture: (ev) => ev,
        flush: async () => {
            await new Promise((r) => setTimeout(r, 8));
            return { ok: true, sent: 1, queued: 0 };
        }
    });

    // Settle microtasks before baseline handle count
    await new Promise((r) => setTimeout(r, 20));
    const baselineTimers = countActiveTimers();

    try {
        for (let iter = 0; iter < 25; iter += 1) {
            const pid = `prof-exit-race-${iter}`;
            const evalDelayMs = randInt(rng, 10, 45);
            const teardownDelayMs = randInt(rng, 0, 35);
            const teardownMode = iter % 4;

            const page = createChaosMockPage('https://claude.ai/login', async () => {
                await new Promise((r) => setTimeout(r, evalDelayMs));
                if (page.isClosed()) {
                    throw new Error('Target page, context or browser has been closed');
                }
                return {
                    url: 'https://claude.ai/login',
                    title: 'Race Test',
                    readyState: 'complete',
                    visibilityState: 'visible',
                    hasFocus: true
                };
            });
            const pwCtx = createChaosMockPwContext([page]);
            const observer = createProfileTelemetryObserver({ profileId: pid, profileName: 'exit-race' });
            observer.attachPwContext(pwCtx);

            const session = {
                profileId: pid,
                profileName: 'exit-race',
                closing: false,
                pwContext: pwCtx,
                telemetryObserver: observer
            };
            H.activeLocalProcesses.set(pid, session);

            const rpcPromise = H.handleRpc('capture_page_diagnostic', {
                profileId: pid,
                source: 'hud',
                timeoutMs: 120
            }).then(
                (value) => ({ status: 'resolved', value }),
                (err) => ({ status: 'rejected', err })
            );

            // Trigger teardown race while capture_page_diagnostic is in flight
            await new Promise((r) => setTimeout(r, teardownDelayMs));
            if (teardownMode === 0) {
                session.closing = true;
                pwCtx.closeContext();
            } else if (teardownMode === 1) {
                page.closePage();
                observer.detach();
            } else if (teardownMode === 2) {
                session.closing = true;
                H.activeLocalProcesses.delete(pid);
                observer.detach();
            } else {
                pwCtx.closeContext();
                observer.detach();
                H.activeLocalProcesses.delete(pid);
            }

            const outcome = await rpcPromise;
            observer.detach();
            H.activeLocalProcesses.delete(pid);

            if (outcome.status === 'resolved') {
                const res = outcome.value;
                assert.equal(typeof res.ok, 'boolean');
                if (res.ok) {
                    assert.match(String(res.eventId), /^diag-/);
                    assert.ok(res.summary && typeof res.summary === 'object');
                } else {
                    assert.ok(
                        ['no_web_page', 'diagnostic_eval_failed', 'diagnostic_timeout'].includes(res.code),
                        `Unexpected degraded code "${res.code}" during exit race`
                    );
                    assert.equal(res.flushed, false);
                }
            } else {
                // Only expected structured 409 window_not_open RpcError if teardown won before RPC entry
                assert.equal(outcome.err?.status, 409, `Unexpected unhandled RPC error: ${outcome.err?.stack || outcome.err}`);
                assert.equal(outcome.err?.code, 'window_not_open');
            }
        }

        // Allow timers/promises to settle and verify zero timer leak
        await new Promise((r) => setTimeout(r, 60));
        const afterTimers = countActiveTimers();
        assert.ok(
            afterTimers <= baselineTimers + 1,
            `Dangling Timeout handles leaked across 25 teardown races (baseline=${baselineTimers}, after=${afterTimers})`
        );
    } finally {
        H.setAdminTelemetryForTests(prevTel);
    }
});

test('Chaos 11 [Red-Team Round 3]: empty-port @-in-query anti-spoofing, unclosed [ipv6] dual-URL redaction, escaped-newline secrets, pre-window boundary redaction & non-special UTF-8 URL < 64KB cap', async () => {
    // 1. [P0-3a] Empty port ':' + '@' in query must NEVER spoof host or leak OAuth query secrets
    const spoofProbe = sanitizeTelemetryUrl('https://evil.com:?x=a@accounts.google.com');
    assert.equal(spoofProbe.host, 'evil.com');
    assert.equal(spoofProbe.origin, 'https://evil.com');
    assert.equal(spoofProbe.sanitized, 'https://evil.com/');

    const querySecretUrl = sanitizeTelemetryUrl('https://evil.com:?x=a@b.com&code=SECRET_OAUTH_999#FRAG_SECRET_888');
    assert.equal(querySecretUrl.host, 'evil.com');
    assert.equal(querySecretUrl.sanitized.includes('SECRET_OAUTH_999'), false);
    assert.equal(querySecretUrl.sanitized.includes('FRAG_SECRET_888'), false);

    const querySecretText = sanitizeTelemetryText('fetch err https://evil.com:?x=a@b.com&code=SECRET_OAUTH_999');
    assert.equal(querySecretText.includes('SECRET_OAUTH_999'), false);

    // 6-digit malformed port + '@' in query without '/' must also never cross '?' into query string
    const overflowPortText = sanitizeTelemetryText('err https://evil.com:999999?x=a@b.com&code=SECRET_OAUTH_777');
    assert.equal(overflowPortText.includes('SECRET_OAUTH_777'), false);

    // 2. [P0-4 / P0-3a] Unclosed '[ipv6]' bracket inside outer '[...]' must NOT swallow adjacent second URL credentials
    const unclosedBracketLeak = sanitizeTelemetryText('[socks5://[::1:1080]socks5://adminUser99:SuperSecretPass99@1.2.3.4:1080/p?tok=QSEC99');
    assert.equal(unclosedBracketLeak.includes('adminUser99'), false, `leaked username: ${unclosedBracketLeak}`);
    assert.equal(unclosedBracketLeak.includes('SuperSecretPass99'), false, `leaked password: ${unclosedBracketLeak}`);
    assert.equal(unclosedBracketLeak.includes('QSEC99'), false, `leaked query: ${unclosedBracketLeak}`);
    assert.ok(unclosedBracketLeak.includes('socks5://[redacted]@1.2.3.4:1080/p'));

    // Valid bracketed IPv6 inside outer '[...]' must still preserve host and redact credentials
    const validOuterBracketIpv6 = sanitizeTelemetryText('[socks5://u1:p1@[fe80::1%25en0]:1080/ok?k=VSEC1] next=https://u2:p2@example.com/a');
    assert.equal(validOuterBracketIpv6.includes('u1'), false);
    assert.equal(validOuterBracketIpv6.includes('p1'), false);
    assert.equal(validOuterBracketIpv6.includes('VSEC1'), false);
    assert.equal(validOuterBracketIpv6.includes('u2'), false);
    assert.equal(validOuterBracketIpv6.includes('p2'), false);
    assert.ok(validOuterBracketIpv6.includes('[fe80::1%25en0]:1080/ok]'));

    // 3. [P1-6a] Escaped backslash + newline / Unicode LS/PS (\u2028, \u2029) inside quoted JSON/KV/Header secrets
    const jsonEscapedNl = sanitizeTelemetryText('{"password":"SuperSecretValue123\\\nLine2Secret","totpSecret":"JBSWY3DPEHPK3PXP","oauth_token":"ya29.OAuthTokSecret"}');
    assert.equal(jsonEscapedNl.includes('SuperSecretValue123'), false);
    assert.equal(jsonEscapedNl.includes('Line2Secret'), false);
    assert.equal(jsonEscapedNl.includes('JBSWY3DPEHPK3PXP'), false);
    assert.equal(jsonEscapedNl.includes('ya29.OAuthTokSecret'), false);

    const kvUnicodeLs = sanitizeTelemetryText('password="SuperSecretKv123\\\u2028TailKv" Authorization: "Bearer TokHeader999\\\u2029TailHdr" Cookie: "SID=CkSecret888\\\u2028TailCk"');
    assert.equal(kvUnicodeLs.includes('SuperSecretKv123'), false);
    assert.equal(kvUnicodeLs.includes('TailKv'), false);
    assert.equal(kvUnicodeLs.includes('TokHeader999'), false);
    assert.equal(kvUnicodeLs.includes('CkSecret888'), false);

    // 4. [P1-6a] Pre-truncation window boundary & multi-colon truncated userinfo & double-encoded email
    const paddedEmail = sanitizeTelemetryText(`${' '.repeat(16365)}victim.boundary.secret@gmail.com`);
    assert.equal(paddedEmail.includes('victim.boundary.secret'), false);
    assert.equal(paddedEmail, '[email]');

    const paddedPinPassUrl = sanitizeTelemetryText(`${' '.repeat(262126)}https://adminPin:482919@1.2.3.4:8080`, 65536);
    assert.equal(paddedPinPassUrl.includes('adminPin'), false);
    assert.equal(paddedPinPassUrl.includes('4829'), false);

    const nonSpaceBoundaryCut = sanitizeTelemetryText(`${'x'.repeat(262126)}https://adminCut:482919@1.2.3.4`, 65536);
    assert.equal(nonSpaceBoundaryCut.includes('adminCut'), false);
    assert.equal(nonSpaceBoundaryCut.includes('4829'), false);

    const multiColonTrunc = sanitizeTelemetryText('upstream err socks5://aliceUser:part1Pass:part2Pass');
    assert.equal(multiColonTrunc.includes('aliceUser'), false);
    assert.equal(multiColonTrunc.includes('part1Pass'), false);
    assert.equal(multiColonTrunc.includes('part2Pass'), false);

    const doubleEncodedEmailUrl = sanitizeTelemetryUrl('https://accounts.example.com/u/alice.double%2540gmail.com/profile');
    assert.equal(doubleEncodedEmailUrl.pathname.includes('alice.double'), false);
    assert.ok(doubleEncodedEmailUrl.pathname.includes('[email]'));

    // 5. [P1-6a] Non-special scheme UTF-8 multi-byte host (9x percent expansion in WHATWG URL) MUST respect < 64KB HUD snapshot cap
    const giantNonSpecialUrl = `intent://${'一'.repeat(16000)}`;
    const urlInfoGiant = sanitizeTelemetryUrl(giantNonSpecialUrl);
    assert.ok(urlInfoGiant.host.length <= 256, `host exceeded 256 chars: ${urlInfoGiant.host.length}`);
    assert.ok(urlInfoGiant.origin.length <= 260, `origin exceeded 260 chars: ${urlInfoGiant.origin.length}`);

    const obs = createProfileTelemetryObserver({ profileId: 'p-utf8-cap', profileName: 'UTF8 Cap' });
    const diagRes = await obs.captureActivePageDiagnostic({
        pages: () => [{
            isClosed: () => false,
            url: () => giantNonSpecialUrl,
            evaluate: async () => ({ url: giantNonSpecialUrl, title: '一'.repeat(500) })
        }]
    }, {
        extraVault: {
            totpSecret: 'TOTP_MUST_STRIP',
            otpauthUri: 'otpauth://totp/secret',
            admin_password: 'ADMIN_PW_MUST_STRIP'
        }
    });
    assert.equal(diagRes.ok, true);
    const wireJson = JSON.stringify(diagRes.snapshot);
    const wireBytes = Buffer.byteLength(wireJson, 'utf8');
    assert.equal(diagRes.snapshot.payloadBytes, wireBytes);
    assert.ok(wireBytes < 65536, `Snapshot breached 64KB cap: ${wireBytes}B`);
    assert.equal(wireJson.includes('TOTP_MUST_STRIP'), false);
    assert.equal(wireJson.includes('ADMIN_PW_MUST_STRIP'), false);
});
