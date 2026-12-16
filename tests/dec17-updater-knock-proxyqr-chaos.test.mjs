// SPDX-License-Identifier: AGPL-3.0-or-later
// Dec 15-16 Updater, Knock Rotation Grace, Admin-Gate Member Self-Update & Shared Proxy-QR / 9-Source IP Reputation Chaos Suite
// Scope commits: 10cc309, c053ca4, 7b7702f, ba5ae2b, af74056, a91a6ed, 508a82a

import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

// ---------------------------------------------------------------------------
// 100% Loopback & os.tmpdir() Isolation (BEFORE any production module imports)
// ---------------------------------------------------------------------------
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const DESKTOP_ROOT = path.join(REPO_ROOT, 'fingerprint', 'desktop');
const require = createRequire(import.meta.url);

const SUITE_TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-dec17-upd-knock-qr-chaos-'));
const STUDIO_STATE_DIR = path.join(SUITE_TMP_ROOT, 'studio-state');
const STUDIO_STORAGE_DIR = path.join(SUITE_TMP_ROOT, 'studio-storage');
const STUDIO_PROFILES_DIR = path.join(SUITE_TMP_ROOT, 'studio-profiles');
const CLIENT_STATE_DIR = path.join(SUITE_TMP_ROOT, 'client-state');
for (const dir of [STUDIO_STATE_DIR, STUDIO_STORAGE_DIR, STUDIO_PROFILES_DIR, CLIENT_STATE_DIR]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_TELEMETRY_DISABLED = '1';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.CAMOUFOX_ADMIN_GATE_ENFORCE = '1';
process.env.GMAIL_CREATOR_STATE_DIR = STUDIO_STATE_DIR;
process.env.CAMOUFOX_STORAGE_DIR = STUDIO_STORAGE_DIR;
process.env.CAMOUFOX_PROFILES_DIR = STUDIO_PROFILES_DIR;
process.env.CAMOUFOX_CLOUD_CLIENT_STATE_DIR = CLIENT_STATE_DIR;

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG (process.env.CHAOS_SEED, default 20261217)
// ---------------------------------------------------------------------------
const RAW_SEED = String(process.env.CHAOS_SEED ?? '20261217').trim();
function parseSeedToUint32(raw) {
    if (/^-?\d+$/.test(raw)) {
        return (Number.parseInt(raw, 10) >>> 0) || 0x9e3779b9;
    }
    let h = 2166136261 >>> 0;
    for (let i = 0; i < raw.length; i++) {
        h ^= raw.charCodeAt(i);
        h = Math.imul(h, 16777619) >>> 0;
    }
    return h || 0x9e3779b9;
}
const INITIAL_SEED_U32 = parseSeedToUint32(RAW_SEED);

function createPrng(seedU32) {
    let state = (seedU32 >>> 0) || 1;
    const nextFloat = () => {
        state = (state + 0x6d2b79f5) >>> 0;
        let t = state;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    return {
        nextFloat,
        int(min, maxInclusive) {
            return min + Math.floor(nextFloat() * (maxInclusive - min + 1));
        },
        bool(prob = 0.5) {
            return nextFloat() < prob;
        },
        pick(arr) {
            return arr[Math.floor(nextFloat() * arr.length)];
        },
        shuffle(arr) {
            const copy = [...arr];
            for (let i = copy.length - 1; i > 0; i--) {
                const j = Math.floor(nextFloat() * (i + 1));
                [copy[i], copy[j]] = [copy[j], copy[i]];
            }
            return copy;
        },
        hex(byteCount) {
            let out = '';
            for (let i = 0; i < byteCount; i++) {
                out += this.int(0, 255).toString(16).padStart(2, '0');
            }
            return out;
        }
    };
}

console.log(`[dec17-updater-knock-proxyqr-chaos] CHAOS_SEED=${RAW_SEED} (u32=${INITIAL_SEED_U32})`);

// ---------------------------------------------------------------------------
// Production Module Imports
// ---------------------------------------------------------------------------
import {
    MAX_PACKET_BYTES,
    buildKnockPacket,
    computeKnockHmac,
    createKnockServer,
    encodeKnockToken,
    loadOrCreateKnockConfig,
    normalizePreviousKnockGeneration,
    parseAndVerifyKnockPacket,
    rotateKnockConfig
} from '../ops/cloud-server/knockd.mjs';
import { createCloudUpdater } from '../ops/cloud-server/updater.mjs';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import { createCloudDb } from '../ops/cloud-server/auth-db.mjs';
import {
    decodeKnockToken as decodeCliKnockToken,
    sendKnockSequence
} from '../ops/scripts/knock-client.mjs';
import { stageCameraInjectModules } from '../ops/scripts/publish-app-release.mjs';
import {
    run as runVpn1Upgrade,
    statePath as resolveVpn1StatePath
} from '../fingerprint/desktop/scripts/vpn1-upgrade.mjs';
import { purgeLegacyBundledAppExtensions } from '../fingerprint/desktop/scripts/stage-resources.mjs';
import {
    createDesktopAppUpdater,
    validateAndApplyAppPatch
} from '../fingerprint/desktop/app-updater.mjs';
import {
    decodeKnockToken as decodeBridgeKnockToken,
    extractCloudSessionCookieFromHeaders,
    extractCookiePairFromCookieHeader,
    normalizeFingerprint,
    requestCloudGatewayJson,
    selectVpn1Token,
    sendCloudKnockSequence
} from '../fingerprint/desktop/cloud-bridge.mjs';
import {
    PROVIDER_ORDER,
    buildProxyPlainLine,
    buildProxyShareUri,
    countryPrefix,
    deriveShortReason,
    encodeQrMatrix,
    flag,
    formatProxyHostPort,
    isQrSupportedProxyKind,
    normalizeQrProxyKind,
    providerBadgeMeta,
    qrMatrixToSvgPath,
    recommendationTone
} from '../fingerprint/shared/proxy-qr.mjs';
import {
    IP_REPUTATION_SCHEMA_VERSION,
    checkIpReputation,
    clearIpReputationCache,
    decodeSpamhausRecords,
    evaluateIpAdoption,
    isChallengeHtml,
    parseBrowserLeaksHtml,
    parseCloudflareTrace,
    parseIpPureResponse,
    parseIpqsResponse,
    parsePing0DetailHtml,
    parsePing0Geo,
    parseScamalyticsHtml,
    parseTrustIpResponse
} from '../fingerprint/desktop/ip-reputation.mjs';
import { writeProfileStartPage } from '../fingerprint/desktop/browser-branding.mjs';
import { __serverTestHooks as H } from '../fingerprint/desktop/server.mjs';

after(async () => {
    delete process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP;
    delete process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL;
    delete process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION;
    delete process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE;
    try {
        if (H.server?.listening) {
            await new Promise((resolve) => H.server.close(() => resolve()));
        }
    } catch {}
    try { H.flushPendingStateSync(); } catch {}
    try { clearIpReputationCache(); } catch {}
    try { fs.rmSync(SUITE_TMP_ROOT, { recursive: true, force: true }); } catch {}
});

// ---------------------------------------------------------------------------
// Shared Helpers
// ---------------------------------------------------------------------------
function makeSubTmpDir(prefix) {
    return fs.mkdtempSync(path.join(SUITE_TMP_ROOT, `${prefix}-`));
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 2000, intervalMs = 12) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (await predicate()) return true;
        await sleep(intervalMs);
    }
    return Boolean(await predicate());
}

function sha256Hex(buf) {
    return crypto.createHash('sha256').update(buf).digest('hex');
}

async function sendRawUdp(port, payload, host = '127.0.0.1') {
    const sock = dgram.createSocket('udp4');
    let replyBytes = 0;
    sock.on('message', (msg) => {
        replyBytes += msg.length || 1;
    });
    const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
    await new Promise((resolve, reject) => {
        sock.send(buf, port, host, (err) => (err ? reject(err) : resolve()));
    });
    await sleep(15);
    await new Promise((resolve) => sock.close(() => resolve()));
    return { replyBytes };
}

function createNoopStreamManager() {
    return {
        listSessions: () => [],
        getSession: () => null,
        hasPendingStarts: () => false,
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async () => null,
        stopStreamSession: async () => ({ stopped: true }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => {}
    };
}

function generateSelfSignedCert(dir) {
    const keyPath = path.join(dir, 'key.pem');
    const certPath = path.join(dir, 'cert.pem');
    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath,
        '-out', certPath,
        '-days', '1',
        '-subj', '/CN=127.0.0.1'
    ], { stdio: 'pipe' });
    const certPem = fs.readFileSync(certPath, 'utf8');
    const keyPem = fs.readFileSync(keyPath, 'utf8');
    const x509 = new crypto.X509Certificate(certPem);
    return { keyPath, certPath, keyPem, certPem, fingerprint256: x509.fingerprint256 };
}

function buildPatchTarGz(dir, filesMap, tarFilename = 'patch.tar.gz') {
    const stageDir = fs.mkdtempSync(path.join(dir, 'tar-stage-'));
    try {
        for (const [rel, content] of Object.entries(filesMap)) {
            const abs = path.join(stageDir, rel);
            fs.mkdirSync(path.dirname(abs), { recursive: true });
            fs.writeFileSync(abs, content);
        }
        const entries = fs.readdirSync(stageDir);
        const tarPath = path.join(dir, tarFilename);
        execFileSync('tar', ['-czf', tarPath, '-C', stageDir, ...entries], {
            env: { ...process.env, COPYFILE_DISABLE: '1' },
            stdio: 'pipe'
        });
        const buffer = fs.readFileSync(tarPath);
        return { tarPath, buffer, sha256: sha256Hex(buffer), size: buffer.length };
    } finally {
        fs.rmSync(stageDir, { recursive: true, force: true });
    }
}

function loadJsQr() {
    const jsQrPath = path.join(
        DESKTOP_ROOT,
        'vendor',
        'extensions',
        'google-qr-sms-helper',
        'vendor',
        'jsQR.js'
    );
    const code = fs.readFileSync(jsQrPath, 'utf8');
    const mod = { exports: {} };
    const sandbox = { module: mod, exports: mod.exports };
    sandbox.self = sandbox;
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    vm.runInNewContext(code, sandbox, { filename: jsQrPath });
    return typeof mod.exports === 'function' ? mod.exports : (mod.exports?.default ?? sandbox.jsQR);
}

function rasterizeQr(matrix, scale = 4, quietZone = 4) {
    const totalModules = matrix.size + quietZone * 2;
    const width = totalModules * scale;
    const height = width;
    const data = new Uint8ClampedArray(width * height * 4);
    data.fill(255);

    for (let y = 0; y < matrix.size; y++) {
        const row = matrix.modules[y];
        for (let x = 0; x < matrix.size; x++) {
            if (!row[x]) continue;
            const pxStart = (x + quietZone) * scale;
            const pyStart = (y + quietZone) * scale;
            for (let dy = 0; dy < scale; dy++) {
                const rowOffset = (pyStart + dy) * width;
                for (let dx = 0; dx < scale; dx++) {
                    const idx = (rowOffset + pxStart + dx) * 4;
                    data[idx] = 0;
                    data[idx + 1] = 0;
                    data[idx + 2] = 0;
                    data[idx + 3] = 255;
                }
            }
        }
    }
    return { data, width, height };
}

function reconstructGridFromSvgPath(svgPath, size, quietZone = 4) {
    const grid = Array.from({ length: size }, () => Array(size).fill(false));
    if (!svgPath) return grid;
    const subpathRe = /M(\d+),(\d+)h(\d+)v1h-(\d+)z/g;
    let matchedChars = 0;
    let m;
    while ((m = subpathRe.exec(svgPath)) !== null) {
        matchedChars += m[0].length;
        const x0 = Number(m[1]) - quietZone;
        const y0 = Number(m[2]) - quietZone;
        const run = Number(m[3]);
        const backRun = Number(m[4]);
        assert.equal(run, backRun, 'SVG horizontal run closure must be symmetric');
        assert.ok(y0 >= 0 && y0 < size, `SVG y=${y0} must stay inside matrix bounds (0..${size - 1})`);
        assert.ok(x0 >= 0 && x0 + run <= size, `SVG x run [${x0}..${x0 + run}) must not bleed into quiet zone`);
        for (let dx = 0; dx < run; dx++) {
            assert.equal(grid[y0][x0 + dx], false, 'SVG path runs must never overlap');
            grid[y0][x0 + dx] = true;
        }
    }
    assert.equal(matchedChars, svgPath.length, 'Every character of qrMatrixToSvgPath output must parse cleanly');
    return grid;
}

// ===========================================================================
// Subtest 1: knockd.mjs rotation grace-period chaos (7b7702f)
// ===========================================================================
test('Chaos 1 [knockd 7b7702f]: rapid multi-generation port/secret rotations, grace-window isolation, adversarial UDP packets & instant grace expiry', async () => {
    const rng = createPrng(INITIAL_SEED_U32 ^ 0x10101010);
    const tmpDir = makeSubTmpDir('knockd-grace-chaos');
    const cfgPath = path.join(tmpDir, 'knock-config.json');

    // Verify normalizePreviousKnockGeneration invariants directly
    const baseLoaded = loadOrCreateKnockConfig(cfgPath);
    assert.equal(baseLoaded.created, true);
    assert.equal(fs.statSync(cfgPath).mode & 0o777, 0o600);
    assert.equal(
        normalizePreviousKnockGeneration(
            { ports: [baseLoaded.config.ports[0], 41001, 41002], secret: 'a'.repeat(64), expiresAt: Date.now() + 5000 },
            { currentPorts: baseLoaded.config.ports }
        ),
        null,
        'Overlapping port between current and previous generation must fail closed to null'
    );
    assert.equal(
        normalizePreviousKnockGeneration({ ports: [41001, 41002, 41003], secret: 'short-secret', expiresAt: Date.now() + 5000 }),
        null,
        'Under-length previous secret (<32 chars) must fail closed'
    );
    assert.equal(
        normalizePreviousKnockGeneration({ ports: [41001, 41002, 41003], secret: 'b'.repeat(64), expiresAt: 0 }),
        null,
        'Non-positive previous expiresAt must fail closed'
    );

    // Seed initial generation below Linux ip_local_port_range (32768..60999) so live tp5 outbound sockets never collide
    const KNOCK_MIN_PORT = 19000;
    const KNOCK_MAX_PORT = 31000;
    rotateKnockConfig(cfgPath, { minPort: KNOCK_MIN_PORT, maxPort: KNOCK_MAX_PORT, graceMs: 0 });

    async function rotateAndBindWithRetry(rotateOpts, createServerFn) {
        const snapshotRaw = fs.readFileSync(cfgPath, 'utf8');
        let lastErr = null;
        for (let attempt = 0; attempt < 8; attempt++) {
            if (attempt > 0) {
                fs.writeFileSync(cfgPath, snapshotRaw, { mode: 0o600 });
            }
            const rotated = rotateKnockConfig(cfgPath, rotateOpts);
            const srv = createServerFn();
            try {
                await srv.start();
                return { rotated, server: srv };
            } catch (err) {
                lastErr = err;
                try { await srv.stop(); } catch {}
                if (err?.code !== 'EADDRINUSE') throw err;
            }
        }
        throw lastErr;
    }

    let virtualNow = 1_765_900_000_000;
    let prevRetiredGen = null;

    // 4 rapid rotation cycles exercising Gen(k-1) eviction, Gen(k) grace acceptance,
    // cross-gen step isolation, adversarial faults, and exact-millisecond grace expiry.
    for (let round = 0; round < 4; round++) {
        const beforeRotate = loadOrCreateKnockConfig(cfgPath).config;
        const graceMs = rng.int(4000, 12000);
        const allowed = [];
        const events = [];
        const clockSkewMs = 15_000;
        const { rotated, server } = await rotateAndBindWithRetry(
            {
                minPort: KNOCK_MIN_PORT,
                maxPort: KNOCK_MAX_PORT,
                graceMs,
                nowMs: virtualNow
            },
            () => createKnockServer({
                configPath: cfgPath,
                bindHost: '127.0.0.1',
                protocol: 'udp',
                windowMs: 4000,
                clockSkewMs,
                maxPacketsPerWindow: 500,
                now: () => virtualNow,
                onAllowIp: async (ip, ttlSec, meta) => {
                    allowed.push({ ip, ttlSec, meta, at: virtualNow });
                },
                onEvent: (ev) => events.push(ev)
            })
        );

        assert.equal(fs.statSync(cfgPath).mode & 0o777, 0o600);
        assert.deepEqual(rotated.config.previous.ports, beforeRotate.ports);
        assert.equal(rotated.config.previous.secret, beforeRotate.secret);
        assert.equal(rotated.config.previous.expiresAt, virtualNow + graceMs);
        assert.equal(new Set([...rotated.config.ports, ...rotated.config.previous.ports]).size, 6);

        // Encode & decode round-trip parity across knockd, knock-client & cloud-bridge
        const oldToken = encodeKnockToken({
            host: '127.0.0.1',
            ports: rotated.config.previous.ports,
            secret: rotated.config.previous.secret,
            url: 'https://127.0.0.1:8443'
        });
        const newToken = encodeKnockToken({
            host: '127.0.0.1',
            ports: rotated.config.ports,
            secret: rotated.config.secret,
            url: 'https://127.0.0.1:8443'
        });
        assert.deepEqual(decodeCliKnockToken(oldToken).ports, rotated.config.previous.ports);
        assert.deepEqual(decodeBridgeKnockToken(newToken).ports, rotated.config.ports);

        try {
            assert.equal(server.ports.length, 3);
            assert.equal(server.activePorts.length, 6, `round ${round}: expected 6 active UDP ports during grace`);

            const curPorts = rotated.config.ports;
            const curSecret = rotated.config.secret;
            const oldPorts = rotated.config.previous.ports;
            const oldSecret = rotated.config.previous.secret;

            const mkPkt = (step, port, secret, tsOffset = 0, nonce = rng.hex(8)) =>
                buildKnockPacket({
                    step,
                    port,
                    secret,
                    timestampMs: virtualNow + tsOffset,
                    nonce
                });

            // 1) Cross-generation step stitching MUST fail (old step 1 -> new step 2 -> new step 3)
            const rStitch1 = await sendRawUdp(oldPorts[0], mkPkt(1, oldPorts[0], oldSecret));
            const rStitch2 = await sendRawUdp(curPorts[1], mkPkt(2, curPorts[1], curSecret));
            const rStitch3 = await sendRawUdp(curPorts[2], mkPkt(3, curPorts[2], curSecret));
            assert.equal(rStitch1.replyBytes + rStitch2.replyBytes + rStitch3.replyBytes, 0);
            await sleep(25);
            assert.equal(allowed.length, 0, 'Cross-generation stitched steps (previous -> current) must never allow IP');

            // Reverse stitch (current step 1 + step 2 -> previous step 3) MUST also fail
            await sendRawUdp(curPorts[0], mkPkt(1, curPorts[0], curSecret));
            await sendRawUdp(curPorts[1], mkPkt(2, curPorts[1], curSecret));
            await sendRawUdp(oldPorts[2], mkPkt(3, oldPorts[2], oldSecret));
            await sleep(25);
            assert.equal(allowed.length, 0, 'Cross-generation stitched steps (current -> previous) must never allow IP');

            // 2) Randomized adversarial burst (wrong HMAC, wrong step for port, out-of-order, clock skew, oversize)
            const wrongSecret = rng.hex(32);
            const advActions = rng.shuffle([
                async () => {
                    await sendRawUdp(curPorts[0], mkPkt(1, curPorts[0], wrongSecret));
                },
                async () => {
                    await sendRawUdp(oldPorts[0], mkPkt(2, oldPorts[0], oldSecret)); // step=2 sent to step=1 port
                },
                async () => {
                    await sendRawUdp(curPorts[0], mkPkt(1, curPorts[0], curSecret));
                    await sendRawUdp(curPorts[2], mkPkt(3, curPorts[2], curSecret));
                    await sendRawUdp(curPorts[1], mkPkt(2, curPorts[1], curSecret));
                },
                async () => {
                    const skewSign = rng.bool() ? 1 : -1;
                    await sendRawUdp(oldPorts[0], mkPkt(1, oldPorts[0], oldSecret, skewSign * (clockSkewMs + rng.int(1500, 9000))));
                    await sendRawUdp(oldPorts[1], mkPkt(2, oldPorts[1], oldSecret));
                    await sendRawUdp(oldPorts[2], mkPkt(3, oldPorts[2], oldSecret));
                },
                async () => {
                    const over = await sendRawUdp(curPorts[0], 'X'.repeat(MAX_PACKET_BYTES + rng.int(5, 80)));
                    assert.equal(over.replyBytes, 0);
                }
            ]);
            for (const act of advActions) {
                await act();
            }
            await sleep(30);
            assert.equal(allowed.length, 0, 'Adversarial knock burst must grant zero allowIp calls');
            assert.ok(events.some((e) => e.type === 'reject' && e.reason === 'hmac'));
            assert.ok(events.some((e) => e.type === 'reject' && e.reason === 'wrong_step_for_port'));
            assert.ok(events.some((e) => e.type === 'reject' && e.reason === 'out_of_order'));
            assert.ok(events.some((e) => e.type === 'reject' && e.reason === 'timestamp_skew'));
            assert.ok(events.some((e) => e.type === 'reject' && e.reason === 'size'));

            // 3) Valid OLD generation sequence inside grace window (with allowable clock skew) succeeds!
            virtualNow += rng.int(100, Math.floor(graceMs / 2));
            const sharedNonce = rng.hex(8);
            const oldP1 = mkPkt(1, oldPorts[0], oldSecret, -rng.int(100, clockSkewMs - 1000), sharedNonce);
            const oldP2 = mkPkt(2, oldPorts[1], oldSecret, -rng.int(50, clockSkewMs - 1000), rng.hex(8));
            const oldP3 = mkPkt(3, oldPorts[2], oldSecret, 0, rng.hex(8));
            await sendRawUdp(oldPorts[0], oldP1);
            await sendRawUdp(oldPorts[1], oldP2);
            await sendRawUdp(oldPorts[2], oldP3);
            assert.equal(await waitFor(() => allowed.length === 1), true, `round ${round}: grace-previous sequence should allow IP`);

            // Replaying captured old packet OR reusing the same nonce on current generation MUST reject as replay
            await sendRawUdp(oldPorts[0], oldP1);
            await sendRawUdp(curPorts[0], mkPkt(1, curPorts[0], curSecret, 0, sharedNonce));
            await sleep(25);
            assert.equal(allowed.length, 1);
            assert.ok(events.filter((e) => e.type === 'reject' && e.reason === 'replay').length >= 2);

            // 4) Valid CURRENT generation sequence inside grace window also succeeds!
            await sendRawUdp(curPorts[0], mkPkt(1, curPorts[0], curSecret));
            await sendRawUdp(curPorts[1], mkPkt(2, curPorts[1], curSecret));
            await sendRawUdp(curPorts[2], mkPkt(3, curPorts[2], curSecret));
            assert.equal(await waitFor(() => allowed.length === 2), true, `round ${round}: current sequence should allow IP`);

            // If we have a 2-generations-ago retired config, sending to its ports must NOT touch this daemon
            if (prevRetiredGen && prevRetiredGen.ports.every((p) => !server.activePorts.includes(p))) {
                await sendRawUdp(prevRetiredGen.ports[0], mkPkt(1, prevRetiredGen.ports[0], prevRetiredGen.secret));
                await sendRawUdp(prevRetiredGen.ports[1], mkPkt(2, prevRetiredGen.ports[1], prevRetiredGen.secret));
                await sendRawUdp(prevRetiredGen.ports[2], mkPkt(3, prevRetiredGen.ports[2], prevRetiredGen.secret));
                await sleep(20);
                assert.equal(allowed.length, 2, 'Evicted 2-generations-ago ports must never grant allowIp');
            }

            // 5) Mid-flight grace expiry boundary: start step 1 & step 2 at expiresAt - 5ms,
            // advance clock to exact expiresAt, and verify step 3 is rejected immediately as generation_expired!
            virtualNow = rotated.config.previous.expiresAt - 5;
            await sendRawUdp(oldPorts[0], mkPkt(1, oldPorts[0], oldSecret));
            await sendRawUdp(oldPorts[1], mkPkt(2, oldPorts[1], oldSecret));
            await sleep(20);

            virtualNow = rotated.config.previous.expiresAt; // Exact expiry boundary (now >= gen.expiresAt)
            await sendRawUdp(oldPorts[2], mkPkt(3, oldPorts[2], oldSecret));
            await sleep(30);
            assert.equal(allowed.length, 2, 'Step 3 arriving at exact grace expiry must be rejected');
            assert.ok(
                events.some((e) => e.type === 'reject' && e.reason === 'generation_expired' && e.generation === 'previous'),
                'Expected generation_expired reject event at exact grace expiry'
            );

            // Full fresh sequence on expired previous generation also rejected immediately
            virtualNow += rng.int(1, 5000);
            await sendRawUdp(oldPorts[0], mkPkt(1, oldPorts[0], oldSecret));
            await sendRawUdp(oldPorts[1], mkPkt(2, oldPorts[1], oldSecret));
            await sendRawUdp(oldPorts[2], mkPkt(3, oldPorts[2], oldSecret));
            await sleep(30);
            assert.equal(allowed.length, 2);

            // Current generation STILL works cleanly right after previous generation expires!
            await sendRawUdp(curPorts[0], mkPkt(1, curPorts[0], curSecret));
            await sendRawUdp(curPorts[1], mkPkt(2, curPorts[1], curSecret));
            await sendRawUdp(curPorts[2], mkPkt(3, curPorts[2], curSecret));
            assert.equal(await waitFor(() => allowed.length === 3), true, 'Current generation must keep working after grace expiry');
        } finally {
            await server.stop();
        }

        prevRetiredGen = beforeRotate;
        virtualNow += 20_000;
    }

    // Also verify sendKnockSequence & sendCloudKnockSequence end-to-end against grace=0 rotation (previous disabled)
    const finalAllowed = [];
    const { rotated: zeroGrace, server: finalServer } = await rotateAndBindWithRetry(
        { minPort: KNOCK_MIN_PORT, maxPort: KNOCK_MAX_PORT, graceMs: 0, nowMs: virtualNow },
        () => createKnockServer({
            configPath: cfgPath,
            bindHost: '127.0.0.1',
            protocol: 'both',
            onAllowIp: async (ip, ttl, meta) => finalAllowed.push({ ip, ttl, meta })
        })
    );
    assert.equal(zeroGrace.config.previous, null);
    try {
        assert.equal(finalServer.activePorts.length, 3, 'graceMs=0 rotation must bind only 3 current ports');
        const cliRes = await sendKnockSequence({
            host: '127.0.0.1',
            ports: finalServer.ports,
            secret: zeroGrace.config.secret,
            delayMs: 10,
            protocol: 'udp'
        });
        assert.equal(cliRes.ok, true);
        assert.equal(await waitFor(() => finalAllowed.length === 1), true);

        const bridgeRes = await sendCloudKnockSequence({
            host: '127.0.0.1',
            ports: finalServer.ports,
            secret: zeroGrace.config.secret,
            delayMs: 10,
            protocol: 'tcp'
        });
        assert.equal(bridgeRes.ok, true);
        assert.equal(bridgeRes.protocol, 'tcp');
        assert.equal(await waitFor(() => finalAllowed.length === 2), true);
    } finally {
        await finalServer.stop();
    }
});

// ===========================================================================
// Subtest 2: gateway.mjs & updater.mjs legacy updater compat channel (7b7702f)
// ===========================================================================
test('Chaos 2 [gateway+updater 7b7702f]: legacy updater bootstrap version ceiling, expiry fail-closed fuzzing, Range downloads & endpoint isolation', async () => {
    const rng = createPrng(INITIAL_SEED_U32 ^ 0x20202020);
    const tmpDir = makeSubTmpDir('legacy-compat-gw');
    const appRoot = path.join(tmpDir, 'app');
    fs.mkdirSync(path.join(appRoot, 'cloud-server', 'data'), { recursive: true });
    fs.writeFileSync(path.join(appRoot, 'package.json'), JSON.stringify({ name: 'cfx-gw-test', version: '1.0.131' }));

    const updater = createCloudUpdater({ appRoot, restartHook: async () => {} });
    const gateway = createCloudGateway({
        dbPath: path.join(tmpDir, 'cloud.sqlite'),
        credentialsFile: path.join(tmpDir, 'admin.json'),
        updater,
        useTls: false,
        disableDirectEgress: true,
        enableHostNicMeter: false,
        backendRpc: async () => [],
        streamManager: createNoopStreamManager()
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const port = gateway.server.address().port;
    const base = `http://127.0.0.1:${port}`;

    try {
        // Publish 4 distinct versioned assets into updater manifest
        const payload60 = Buffer.from(`legacy-client-patch-60-${rng.hex(16)}`, 'utf8');
        const payload62 = Buffer.from(`legacy-studio-patch-62-${rng.hex(24)}`, 'utf8');
        const payload63 = Buffer.from(`modern-client-patch-63-${rng.hex(24)}`, 'utf8');
        const payload90 = Buffer.from(`modern-studio-patch-90-${rng.hex(24)}`, 'utf8');

        updater.publishClientRelease({
            version: '1.1.60',
            edition: 'client',
            platform: 'macos-arm64',
            filename: 'Camoufox-Cloud-patch-1.1.60.tar.gz',
            buffer: payload60
        });
        updater.publishClientRelease({
            version: '1.1.62',
            edition: 'admin',
            platform: 'macos-arm64',
            filename: 'Camoufox-Studio-patch-1.1.62.tar.gz',
            buffer: payload62
        });
        // Verify resolved asset metadata carries version (added in 7b7702f)
        assert.equal(updater.resolveReleaseAsset('Camoufox-Cloud-patch-1.1.60.tar.gz')?.version, '1.1.60');
        assert.equal(updater.resolveReleaseAsset('Camoufox-Studio-patch-1.1.62.tar.gz')?.version, '1.1.62');

        // Randomized matrix over (bootstrapFlag, untilVariant, maxVersion) while editions are <= 1.1.62
        const untilCases = [
            { label: 'unset', val: '', valid: true },
            { label: 'future-ms', val: String(Date.now() + 3600_000), valid: true },
            { label: 'future-iso', val: new Date(Date.now() + 3600_000).toISOString(), valid: true },
            { label: 'past-ms', val: String(Date.now() - 5000), valid: false },
            { label: 'past-iso', val: new Date(Date.now() - 5000).toISOString(), valid: false },
            { label: 'malformed-text', val: 'not-a-timestamp', valid: false },
            { label: 'malformed-partial', val: '2026-99-99T99:99:99Z', valid: false }
        ];
        const flagCases = [
            { raw: '0', enabled: false },
            { raw: 'false', enabled: false },
            { raw: '', enabled: false },
            { raw: '1', enabled: true },
            { raw: 'true', enabled: true },
            { raw: 'yes', enabled: true }
        ];

        for (let i = 0; i < 28; i++) {
            const fc = i < flagCases.length ? flagCases[i] : rng.pick(flagCases);
            const uc = i < untilCases.length ? untilCases[i] : rng.pick(untilCases);
            const maxVer = rng.pick(['1.1.59', '1.1.60', '1.1.62']);

            process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP = fc.raw;
            process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL = uc.val;
            process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION = maxVer;

            const bridgeActive = fc.enabled && uc.valid;
            const allow60 = bridgeActive && (maxVer === '1.1.60' || maxVer === '1.1.62');
            const allow62 = bridgeActive && maxVer === '1.1.62';

            const latestClientRes = await fetch(`${base}/api/releases/latest?edition=client`);
            assert.equal(
                latestClientRes.status,
                allow60 ? 200 : 401,
                `trial ${i} (flag=${fc.raw}, until=${uc.label}, max=${maxVer}) client latest mismatch`
            );

            const dl60Res = await fetch(`${base}/api/releases/download/Camoufox-Cloud-patch-1.1.60.tar.gz`, {
                headers: { Range: 'bytes=0-15' }
            });
            assert.equal(dl60Res.status, allow60 ? 206 : 401);
            if (allow60) {
                const slice = Buffer.from(await dl60Res.arrayBuffer());
                assert.deepEqual(slice, payload60.subarray(0, 16));
            }

            const dl62Res = await fetch(`${base}/api/releases/download/Camoufox-Studio-patch-1.1.62.tar.gz`, {
                method: 'HEAD'
            });
            assert.equal(dl62Res.status, allow62 ? 200 : 401);

            // Non-release endpoints & mutating methods MUST always remain 401 unauthenticated
            const projRes = await fetch(`${base}/api/projects`);
            assert.equal(projRes.status, 401, 'Legacy updater bridge must never unlock non-release endpoints');
            const postRelRes = await fetch(`${base}/api/releases/latest`, { method: 'POST' });
            assert.equal(postRelRes.status, 401, 'Legacy updater bridge must reject POST on /api/releases/latest');
        }

        // Now publish 1.1.90 (admin) first, then 1.1.62 (client) and 1.1.63 (client) to test version ceiling
        updater.publishClientRelease({
            version: '1.1.90',
            edition: 'admin',
            platform: 'universal',
            filename: 'Camoufox-Studio-patch-1.1.90.tar.gz',
            buffer: payload90
        });
        updater.publishClientRelease({
            version: '1.1.62',
            edition: 'client',
            platform: 'universal',
            filename: 'Camoufox-Cloud-patch-1.1.62.tar.gz',
            buffer: payload63
        });

        process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP = '1';
        process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL = String(Date.now() + 60_000);
        process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION = '1.1.62';

        // Direct ?edition=admin query for 1.1.90 (> 1.1.62) MUST return 401
        const cappedAdminLatest = await fetch(`${base}/api/releases/latest?edition=admin`);
        assert.equal(cappedAdminLatest.status, 401);
        // Binary download of 1.1.90 (> 1.1.62) MUST return 401
        const cappedAdminDl = await fetch(`${base}/api/releases/download/Camoufox-Studio-patch-1.1.90.tar.gz`);
        assert.equal(cappedAdminDl.status, 401);

        // Bare GET /api/releases/latest (without ?edition=) MUST filter editions & release assets so
        // editions.admin ('1.1.90' > maxVersion '1.1.62') NEVER leaks to unauthenticated callers!
        const bareLatest = await fetch(`${base}/api/releases/latest`);
        assert.equal(bareLatest.status, 200);
        const bareJson = await bareLatest.json();
        assert.equal(bareJson.release?.version, '1.1.62');
        assert.equal(bareJson.editions?.client?.version, '1.1.62');
        assert.equal(bareJson.editions?.admin, undefined, 'editions.admin above maxVersion must be filtered out');
        assert.equal(bareJson.release?.editions?.admin, undefined, 'release.editions.admin above maxVersion must be filtered out');
        assert.equal(JSON.stringify(bareJson).includes('1.1.90'), false, 'No metadata for 1.1.90 (> maxVersion) may leak');

        // Reverse publish order: even if admin 1.1.91 is published AFTER client 1.1.62 (making top-level fullManifest.version '1.1.91'),
        // bare GET /api/releases/latest still serves only allowed client 1.1.62 without leaking 1.1.91!
        updater.publishClientRelease({
            version: '1.1.91',
            edition: 'admin',
            platform: 'universal',
            filename: 'Camoufox-Studio-patch-1.1.91.tar.gz',
            buffer: payload90
        });
        const bareAfterAdmin91 = await fetch(`${base}/api/releases/latest`);
        assert.equal(bareAfterAdmin91.status, 200);
        const bareAfterAdmin91Json = await bareAfterAdmin91.json();
        assert.equal(bareAfterAdmin91Json.release?.version, '1.1.62');
        assert.equal(bareAfterAdmin91Json.editions?.client?.version, '1.1.62');
        assert.equal(bareAfterAdmin91Json.editions?.admin, undefined);
        assert.equal(JSON.stringify(bareAfterAdmin91Json).includes('1.1.91'), false);
        assert.equal(JSON.stringify(bareAfterAdmin91Json).includes('1.1.90'), false);

        // Once client also advances to 1.1.63 (> maxVersion 1.1.62), bare /api/releases/latest & client download both close (401)
        updater.publishClientRelease({
            version: '1.1.63',
            edition: 'client',
            platform: 'universal',
            filename: 'Camoufox-Cloud-patch-1.1.63.tar.gz',
            buffer: payload63
        });
        assert.equal((await fetch(`${base}/api/releases/latest`)).status, 401);
        assert.equal((await fetch(`${base}/api/releases/latest?edition=client`)).status, 401);
        assert.equal((await fetch(`${base}/api/releases/download/Camoufox-Cloud-patch-1.1.63.tar.gz`)).status, 401);
        // Historical asset <= 1.1.62 tracked in manifest.assets remains downloadable during active bootstrap window
        assert.equal((await fetch(`${base}/api/releases/download/Camoufox-Cloud-patch-1.1.60.tar.gz`)).status, 200);
    } finally {
        delete process.env.CAMOUFOX_LEGACY_UPDATER_BOOTSTRAP;
        delete process.env.CAMOUFOX_LEGACY_UPDATER_UNTIL;
        delete process.env.CAMOUFOX_LEGACY_UPDATER_MAX_VERSION;
        await gateway.close();
    }
});

// ===========================================================================
// Subtest 3: Authenticated Studio member self-update & Admin-Gate telemetry noise suppression (ba5ae2b, 508a82a)
// ===========================================================================
test('Chaos 3 [gateway+server ba5ae2b, 508a82a]: Studio member self-update storm, strict 401/403 gating & admin-gate telemetry noise suppression', async () => {
    const rng = createPrng(INITIAL_SEED_U32 ^ 0x30303030);
    const tmpDir = makeSubTmpDir('member-self-update-storm');
    const cert = generateSelfSignedCert(tmpDir);

    const appRoot = path.join(tmpDir, 'gw-app');
    fs.mkdirSync(path.join(appRoot, 'cloud-server', 'data'), { recursive: true });
    fs.writeFileSync(path.join(appRoot, 'package.json'), JSON.stringify({ name: 'cfx-gw', version: '1.0.135' }));
    const gwUpdater = createCloudUpdater({ appRoot, restartHook: async () => {} });

    const gateway = createCloudGateway({
        dbPath: path.join(tmpDir, 'cloud.sqlite'),
        credentialsFile: path.join(tmpDir, 'admin.json'),
        updater: gwUpdater,
        useTls: true,
        tlsCertPath: cert.certPath,
        tlsKeyPath: cert.keyPath,
        disableDirectEgress: true,
        enableHostNicMeter: false,
        backendRpc: async () => [],
        streamManager: createNoopStreamManager()
    });

    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    const gwPort = gateway.server.address().port;
    const gwUrl = `https://127.0.0.1:${gwPort}`;
    const adminCreds = JSON.parse(fs.readFileSync(path.join(tmpDir, 'admin.json'), 'utf8'));

    // Start local Studio HTTP /rpc server on loopback ephemeral port
    if (!H.server.listening) {
        await new Promise((resolve) => H.server.listen(0, '127.0.0.1', resolve));
    }
    const studioPort = H.server.address().port;
    // H.server is imported in library/test mode so internal boundServerPort defaults to 5274 while
    // TCP binds ephemeral port 0 (zero EADDRINUSE collision under parallel test runs).
    const studioLogicalOrigin = 'http://127.0.0.1:5274';

    const capturedTelemetry = [];
    const prevTelemetry = H.setAdminTelemetryForTests({
        capture(ev) {
            capturedTelemetry.push(ev);
        },
        installGlobalHooks() {},
        dispose() {}
    });

    function callStudioHttpRpc(method, params = {}, { cookie = '', asDesktopPage = true } = {}) {
        const bodyBuf = Buffer.from(JSON.stringify({ method, params }), 'utf8');
        const headers = {
            Host: '127.0.0.1:5274',
            'Content-Type': 'application/json',
            'Content-Length': String(bodyBuf.length)
        };
        if (asDesktopPage) {
            headers.Origin = studioLogicalOrigin;
            headers.Referer = `${studioLogicalOrigin}/`;
        }
        if (cookie) headers.Cookie = cookie;
        return new Promise((resolve, reject) => {
            const req = http.request(
                {
                    host: '127.0.0.1',
                    port: studioPort,
                    path: '/rpc',
                    method: 'POST',
                    headers
                },
                (res) => {
                    const chunks = [];
                    res.on('data', (c) => chunks.push(c));
                    res.on('end', () => {
                        const raw = Buffer.concat(chunks).toString('utf8');
                        let json = null;
                        try { json = JSON.parse(raw); } catch {}
                        const setCookieRaw = res.headers['set-cookie'];
                        const setCookieStr = Array.isArray(setCookieRaw)
                            ? setCookieRaw.join('; ')
                            : String(setCookieRaw || '');
                        resolve({
                            status: res.statusCode || 0,
                            headers: {
                                get(name) {
                                    const lower = String(name || '').toLowerCase();
                                    if (lower === 'set-cookie') return setCookieStr;
                                    return res.headers[lower] || '';
                                }
                            },
                            json
                        });
                    });
                }
            );
            req.on('error', reject);
            req.end(bodyBuf);
        });
    }

    try {
        // Build valid Studio (admin) & Cloud (client) hot-patch tar.gz packages
        const studioVersionCurrent = JSON.parse(fs.readFileSync(path.join(DESKTOP_ROOT, 'package.json'), 'utf8')).version;
        const studioPatch999 = buildPatchTarGz(tmpDir, {
            'desktop/package.json': JSON.stringify({ name: 'camoufox-studio-ui', version: '9.9.9', type: 'module' }, null, 2),
            'desktop/patch-canary.mjs': 'export const PATCHED_VERSION = "9.9.9";\n',
            'shared/proxy-qr.mjs': fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'shared', 'proxy-qr.mjs'), 'utf8')
        }, 'Camoufox-Studio-patch-9.9.9.tar.gz');
        const clientPatch998 = buildPatchTarGz(tmpDir, {
            'desktop/package.json': JSON.stringify({ name: 'camoufox-studio-ui', version: '9.9.8', type: 'module' }, null, 2),
            'desktop/client-canary.mjs': 'export const CLIENT_PATCH = "9.9.8";\n'
        }, 'Camoufox-Cloud-patch-9.9.8.tar.gz');

        gwUpdater.publishClientRelease({
            version: '9.9.8',
            edition: 'client',
            platform: 'universal',
            filename: 'Camoufox-Cloud-patch-9.9.8.tar.gz',
            kind: 'app-patch',
            buffer: clientPatch998.buffer,
            notes: 'Client release 9.9.8'
        });
        gwUpdater.publishClientRelease({
            version: '9.9.9',
            edition: 'admin',
            platform: 'universal',
            filename: 'Camoufox-Studio-patch-9.9.9.tar.gz',
            kind: 'app-patch',
            buffer: studioPatch999.buffer,
            notes: 'Studio release 9.9.9'
        });

        // Create a non-admin member user on the real Cloud Gateway
        const adminLogin = await requestCloudGatewayJson(gwUrl, {
            path: '/api/auth/login',
            method: 'POST',
            tlsFingerprintSha256: cert.fingerprint256,
            body: { username: adminCreds.username, password: adminCreds.password }
        });
        assert.equal(adminLogin.status, 200);
        const adminCookie = extractCloudSessionCookieFromHeaders(adminLogin.headers);

        const memberPassword = `Member#Chaos!${rng.hex(6)}`;
        const createMemberRes = await requestCloudGatewayJson(gwUrl, {
            path: '/api/admin/users',
            method: 'POST',
            tlsFingerprintSha256: cert.fingerprint256,
            cookie: adminCookie,
            body: { username: 'studio_member_01', password: memberPassword, role: 'member' }
        });
        assert.equal(createMemberRes.status, 201);

        // Configure Studio state pointing at our TLS-pinned local gateway, completely locked & unauthenticated
        const st = H.loadState();
        st.cloudConfig = {
            serverUrl: gwUrl,
            serverUrlUserSet: true,
            tlsFingerprintSha256: cert.fingerprint256,
            knockToken: '',
            lastUsername: '',
            lastKnockedAt: null
        };
        st.adminGateSession = null;
        H.saveState(st);
        H.flushPendingStateSync();
        H.setCloudSyncSessionCookie(gwUrl, '');
        H.resetAdminGateRateLimitForTests();
        capturedTelemetry.length = 0;

        // Phase A: Default strict mode (CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE=0)
        process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE = '0';

        // Unauthenticated check_update & install_update fail closed without emitting false telemetry alerts
        const unauthCheck = await callStudioHttpRpc('check_update', { allowAutoKnock: false });
        assert.equal(unauthCheck.status, 200);
        assert.equal(unauthCheck.json.result.status, 'unauthenticated');
        assert.equal(unauthCheck.json.result.code, 'update_auth_required');

        const unauthInstall = await callStudioHttpRpc('install_update', {});
        assert.equal(unauthInstall.status, 401);
        assert.equal(unauthInstall.json.code, 'update_auth_required');
        assert.match(JSON.stringify(unauthInstall.json), /请先登录云端账号/);

        // Member logs into Studio in User Mode (allowUserMode=true) -> Admin Gate stays locked, cloud cookie issued
        const memberLoginRpc = await callStudioHttpRpc('admin_gate_login', {
            username: 'studio_member_01',
            password: memberPassword,
            allowUserMode: true
        });
        assert.equal(memberLoginRpc.status, 200);
        assert.equal(memberLoginRpc.json.result.unlocked, false);
        assert.equal(memberLoginRpc.json.result.userSessionActive, true);
        assert.equal(memberLoginRpc.json.result.role, 'member');
        const memberCookie = extractCookiePairFromCookieHeader(memberLoginRpc.headers.get('set-cookie') || '');
        assert.ok(memberCookie.startsWith('cfx_cloud_token='));

        // With CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE=0:
        // - Member bare /api/releases/latest returns ONLY client release (9.9.8), hiding admin (9.9.9)
        const bareMemberLatest = await requestCloudGatewayJson(gwUrl, {
            path: '/api/releases/latest',
            method: 'GET',
            tlsFingerprintSha256: cert.fingerprint256,
            cookie: memberCookie
        });
        assert.equal(bareMemberLatest.status, 200);
        assert.equal(bareMemberLatest.json.release?.version, '9.9.8');
        assert.equal(bareMemberLatest.json.editions?.admin, undefined);
        // - Member requesting ?edition=admin or downloading Studio patch is blocked 403 admin_role_required
        const strictStudioCheck = await requestCloudGatewayJson(gwUrl, {
            path: '/api/releases/latest?edition=admin',
            method: 'GET',
            tlsFingerprintSha256: cert.fingerprint256,
            cookie: memberCookie
        });
        assert.equal(strictStudioCheck.status, 403);
        assert.equal(strictStudioCheck.json.code, 'admin_role_required');

        const strictStudioDl = await requestCloudGatewayJson(gwUrl, {
            path: '/api/releases/download/Camoufox-Studio-patch-9.9.9.tar.gz',
            method: 'GET',
            tlsFingerprintSha256: cert.fingerprint256,
            cookie: memberCookie
        });
        assert.equal(strictStudioDl.status, 403);

        // Studio RPC check_update while server forbids member Studio release captures an updater warn (httpStatus=403)
        capturedTelemetry.length = 0;
        const blockedRpcCheck = await callStudioHttpRpc('check_update', { allowAutoKnock: false }, { cookie: memberCookie });
        assert.equal(blockedRpcCheck.status, 200);
        assert.equal(blockedRpcCheck.json.result.status, 'unauthenticated');
        assert.equal(blockedRpcCheck.json.result.httpStatus, 403);
        assert.equal(capturedTelemetry.filter((e) => e.category === 'updater' && e.level === 'warn').length, 1);

        // Phase B: Enable CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE=1 and run a 64-op randomized chaos storm!
        process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE = '1';
        capturedTelemetry.length = 0;

        const protectedAdminRpcs = ['profiles', 'projects', 'proxies', 'cloud_save_config', 'create_profile', 'delete_proxy'];
        let memberCheckHits = 0;
        let lockedAdminGateHits = 0;
        let unauthBlockedHits = 0;
        let genuineSecurityTelemetryExpected = 0;

        const stormSchedule = rng.shuffle([
            ...Array.from({ length: 8 }, () => [0, 1, 2, 3, 4, 5]).flat(),
            ...Array.from({ length: 16 }, () => rng.int(0, 5))
        ]);

        for (let step = 0; step < stormSchedule.length; step++) {
            const bucket = stormSchedule[step];

            if (bucket === 0) {
                // Logged-in member checks Studio update via HTTP /rpc (also test desktopPage Cookie header hydration!)
                if (rng.bool(0.4)) {
                    H.setCloudSyncSessionCookie(gwUrl, '');
                }
                const r = await callStudioHttpRpc('check_update', { allowAutoKnock: false }, {
                    cookie: memberCookie,
                    asDesktopPage: true
                });
                assert.equal(r.status, 200);
                assert.equal(r.json.result.status, 'available');
                assert.equal(r.json.result.latest, '9.9.9');
                assert.equal(r.json.result.edition, 'admin');
                assert.equal(r.json.result.asset?.sha256, studioPatch999.sha256);
                memberCheckHits++;
            } else if (bucket === 1) {
                // Member or unauthenticated UI polling protected Admin RPCs while Admin Gate is locked -> 401 admin_gate_locked, ZERO telemetry noise!
                const method = rng.pick(protectedAdminRpcs);
                const r = await callStudioHttpRpc(method, {}, { cookie: rng.bool() ? memberCookie : '' });
                assert.equal(r.status, 401);
                lockedAdminGateHits++;
            } else if (bucket === 2) {
                // Tampered HMAC in persisted adminGateSession + no member cookie -> fails closed!
                const curSt = H.loadState();
                curSt.adminGateSession = {
                    unlocked: true,
                    username: 'forged-owner',
                    role: 'owner',
                    serverUrl: gwUrl,
                    cookie: 'cfx_cloud_token=forged_token_value',
                    unlockedAt: Date.now() - 1000,
                    expiresAt: Date.now() + 3600_000,
                    lastVerifiedAt: Date.now(),
                    mac: rng.hex(32)
                };
                assert.equal(H.getValidAdminGateSession(curSt), null, 'Tampered HMAC session must be invalidated');
                H.setCloudSyncSessionCookie(gwUrl, '');

                const chk = await callStudioHttpRpc('check_update', { allowAutoKnock: false }, { cookie: '' });
                assert.equal(chk.json.result.status, 'unauthenticated');
                const inst = await callStudioHttpRpc('install_update', {}, { cookie: '' });
                assert.equal(inst.status, 401);

                // Forged/tampered token directly against gateway release endpoints MUST return 401
                const gwForged = await requestCloudGatewayJson(gwUrl, {
                    path: '/api/releases/latest?edition=admin',
                    method: 'GET',
                    tlsFingerprintSha256: cert.fingerprint256,
                    cookie: `cfx_cloud_token=tampered_${rng.hex(12)}`
                });
                assert.equal(gwForged.status, 401);

                // Restore member cookie for subsequent storm steps
                H.setCloudSyncSessionCookie(gwUrl, memberCookie);
                unauthBlockedHits++;
            } else if (bucket === 3) {
                // Member bare /api/releases/latest (without edition) STILL only returns client release even when CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE=1
                const bare = await requestCloudGatewayJson(gwUrl, {
                    path: '/api/releases/latest',
                    method: 'GET',
                    tlsFingerprintSha256: cert.fingerprint256,
                    cookie: memberCookie
                });
                assert.equal(bare.status, 200);
                assert.equal(bare.json.release?.version, '9.9.8');
                assert.equal(bare.json.editions?.admin, undefined);
            } else if (bucket === 4) {
                // Logged-in member attempting unauthorized admin mutations on gateway MUST remain 403
                const mutPath = rng.pick(['/api/admin/users', '/api/admin/ip-blacklist']);
                const mutRes = await requestCloudGatewayJson(gwUrl, {
                    path: mutPath,
                    method: 'POST',
                    tlsFingerprintSha256: cert.fingerprint256,
                    cookie: memberCookie,
                    body: { ip: '198.51.100.99', username: 'hacked', password: 'Password#12345' }
                });
                assert.equal(mutRes.status, 403);
            } else {
                // Genuine unauthorized / failed admin_gate_login attempts on Studio /rpc MUST still emit redacted telemetry!
                H.resetAdminGateRateLimitForTests();
                const secretPassCanary = `WrongSecretCanary_${rng.hex(8)}`;
                const mode = rng.int(0, 2);
                if (mode === 0) {
                    const badLogin = await callStudioHttpRpc('admin_gate_login', {
                        username: adminCreds.username,
                        password: secretPassCanary
                    });
                    assert.equal(badLogin.status, 401);
                } else if (mode === 1) {
                    // Member trying to unlock Admin Gate WITHOUT allowUserMode -> 403 admin_role_required
                    const nonAdminUnlock = await callStudioHttpRpc('admin_gate_login', {
                        username: 'studio_member_01',
                        password: memberPassword,
                        allowUserMode: false
                    });
                    assert.equal(nonAdminUnlock.status, 403);
                } else {
                    const badUrl = await callStudioHttpRpc('admin_gate_login', {
                        username: adminCreds.username,
                        password: secretPassCanary,
                        serverUrl: 'ftp://evil.example/payload'
                    });
                    assert.equal(badUrl.status, 400);
                }
                genuineSecurityTelemetryExpected++;
                // Verify secret password canary NEVER leaks into captured telemetry
                assert.equal(
                    JSON.stringify(capturedTelemetry).includes(secretPassCanary),
                    false,
                    'Failed admin_gate_login password canary must be redacted in telemetry'
                );
                // Re-hydrate member cookie after non-allowUserMode login revokes previous cookie
                const relog = await callStudioHttpRpc('admin_gate_login', {
                    username: 'studio_member_01',
                    password: memberPassword,
                    allowUserMode: true
                });
                const freshPair = extractCookiePairFromCookieHeader(relog.headers.get('set-cookie') || '');
                if (freshPair) {
                    H.setCloudSyncSessionCookie(gwUrl, freshPair);
                }
            }
        }

        assert.ok(memberCheckHits >= 8);
        assert.ok(lockedAdminGateHits >= 8);
        assert.ok(unauthBlockedHits >= 6);
        assert.ok(genuineSecurityTelemetryExpected >= 6);

        // Verify ZERO admin_gate_locked noise events and ZERO updater error events were captured during the storm!
        const adminGateNoise = capturedTelemetry.filter(
            (ev) => ev?.context?.code === 'admin_gate_locked' || /admin_gate_locked|请先使用管理员账号登录解锁管理端/.test(String(ev?.message || ''))
        );
        assert.equal(adminGateNoise.length, 0, 'admin_gate_locked RPCs must emit zero telemetry noise');
        const updaterNoise = capturedTelemetry.filter((ev) => ev?.category === 'updater');
        assert.equal(updaterNoise.length, 0, 'Authorized member Studio update checks must emit zero updater error/warn telemetry');
        assert.equal(
            capturedTelemetry.length,
            genuineSecurityTelemetryExpected + unauthBlockedHits,
            'Only genuine unauthorized mutations (unauth install_update + failed admin_gate_login) must emit telemetry, never admin_gate_locked or valid member check_update'
        );

        // End-to-end binary download & patch extraction by the logged-in non-admin member into an isolated tmp suite/
        const activeMemberCookie = H.getCloudSyncSessionCookie(gwUrl);
        const isolatedSuite = path.join(tmpDir, 'member-studio-suite');
        const isolatedDesktop = path.join(isolatedSuite, 'desktop');
        fs.mkdirSync(isolatedDesktop, { recursive: true });
        fs.writeFileSync(
            path.join(isolatedDesktop, 'package.json'),
            JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.62', type: 'module' }, null, 2)
        );
        fs.writeFileSync(path.join(isolatedDesktop, 'cloud-defaults.json'), '{"pinned":"keep-me"}');

        // Pre-seed partial .part file to exercise Range 206 resumable member Studio patch download simultaneously!
        const dlCacheDir = path.join(tmpDir, 'dl-cache');
        fs.mkdirSync(dlCacheDir, { recursive: true, mode: 0o700 });
        const partFile = path.join(
            dlCacheDir,
            `${studioPatch999.sha256.slice(0, 12)}-Camoufox-Studio-patch-9.9.9.tar.gz.part`
        );
        fs.writeFileSync(partFile, studioPatch999.buffer.subarray(0, Math.floor(studioPatch999.size / 3)));

        const memberStudioUpdater = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.1.62',
            baseDir: isolatedDesktop,
            cacheDir: dlCacheDir,
            requireAuth: true,
            parentPid: 0,
            getCloudConfig: () => ({
                serverUrl: gwUrl,
                tlsFingerprintSha256: cert.fingerprint256
            }),
            getAuthCredentials: () => ({ cookie: activeMemberCookie })
        });
        const installRes = await memberStudioUpdater.installUpdate();
        assert.equal(installRes.ok, true);
        assert.equal(installRes.mode, 'app-patch');
        assert.equal(installRes.version, '9.9.9');
        assert.equal(
            JSON.parse(fs.readFileSync(path.join(isolatedDesktop, 'package.json'), 'utf8')).version,
            '9.9.9'
        );
        assert.equal(
            fs.readFileSync(path.join(isolatedDesktop, 'cloud-defaults.json'), 'utf8'),
            '{"pinned":"keep-me"}',
            'Hot-patch must never clobber bundled cloud-defaults.json'
        );

        // Also exercise HTTP /rpc `install_update` on live server.mjs safely when cloud release matches current STUDIO_VERSION (upToDate=true, no disk write)
        gwUpdater.publishClientRelease({
            version: studioVersionCurrent,
            edition: 'admin',
            platform: 'universal',
            filename: `Camoufox-Studio-patch-${studioVersionCurrent}.tar.gz`,
            kind: 'app-patch',
            buffer: studioPatch999.buffer
        });
        const upToDateRpc = await callStudioHttpRpc('install_update', {}, { cookie: activeMemberCookie });
        assert.equal(upToDateRpc.status, 200);
        assert.equal(upToDateRpc.json.result.ok, true);
        assert.equal(upToDateRpc.json.result.upToDate, true);
    } finally {
        delete process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE;
        H.setAdminTelemetryForTests(prevTelemetry);
        await gateway.close();
    }
});

// ===========================================================================
// Subtest 4: vpn1-upgrade.mjs, cloud-bridge.mjs & stage-resources.mjs migration chaos (10cc309, c053ca4, af74056)
// ===========================================================================
test('Chaos 4 [vpn1-upgrade+stage-resources 10cc309, c053ca4, af74056]: dual-dir state resolution, retired token migration, corrupt manifest/patch rejection & staged package.json parity', async () => {
    const rng = createPrng(INITIAL_SEED_U32 ^ 0x40404040);
    const tmpDir = makeSubTmpDir('vpn1-migration-chaos');

    // 1) Non-darwin / invalid edition guard on vpn1-upgrade.mjs run()
    await assert.rejects(() => runVpn1Upgrade('invalid-edition'), /请选择 macOS 管理端或用户端/);
    if (process.platform !== 'darwin') {
        await assert.rejects(() => runVpn1Upgrade('admin'), /请选择 macOS 管理端或用户端/);
        await assert.rejects(() => runVpn1Upgrade('client'), /请选择 macOS 管理端或用户端/);
    }

    // 2) 80 seeded randomized directory layouts for statePath(admin, root)
    // Proves Studio vs local-engine Cloud Client vs pure-cloud legacy Client never cross editions!
    for (let i = 0; i < 80; i++) {
        const root = path.join(tmpDir, `state-layout-${i}`);
        const studioDir = path.join(root, 'gmail-account-creator');
        const clientDir = path.join(root, 'camoufox-cloud-client');
        const hasStudioDesktop = rng.bool();
        const hasClientDesktop = rng.bool();
        const hasClientCloudOnly = rng.bool();

        if (hasStudioDesktop) {
            fs.mkdirSync(studioDir, { recursive: true });
            fs.writeFileSync(path.join(studioDir, 'desktop-state.json'), '{"edition":"admin"}');
        }
        if (hasClientDesktop || hasClientCloudOnly) {
            fs.mkdirSync(clientDir, { recursive: true });
            if (hasClientDesktop) {
                fs.writeFileSync(path.join(clientDir, 'desktop-state.json'), '{"edition":"client-local"}');
            }
            if (hasClientCloudOnly) {
                fs.writeFileSync(path.join(clientDir, 'cloud-client-state.json'), '{"edition":"client-pure-cloud"}');
            }
        }

        const resolvedAdmin = resolveVpn1StatePath(true, root);
        assert.equal(resolvedAdmin, path.join(studioDir, 'desktop-state.json'));

        const resolvedClient = resolveVpn1StatePath(false, root);
        const expectedClient = hasClientDesktop
            ? path.join(clientDir, 'desktop-state.json')
            : path.join(clientDir, 'cloud-client-state.json');
        assert.equal(resolvedClient, expectedClient);
    }

    // 3) Randomized VPN1 token selection & isolated cloud-bridge normalizeCloudConfig migration matrix
    const VPN1_HOST = '156.238.245.223';
    const VPN1_URL = 'https://156.238.245.223:9443';
    const RETIRED_PORTS = [43545, 53182, 49151];
    const mkToken = ({ host = VPN1_HOST, url = VPN1_URL, ports = [45101, 45102, 45103], secret = rng.hex(32) } = {}) =>
        Buffer.from(JSON.stringify({ host, url, ports, secret }), 'utf8').toString('base64url');

    for (let i = 0; i < 60; i++) {
        const activePortsA = [rng.int(31000, 39999), rng.int(40000, 48999), rng.int(50000, 59999)];
        const activePortsB = [rng.int(31000, 39999), rng.int(40000, 48999), rng.int(50000, 59999)];
        const tokActiveA = mkToken({ ports: activePortsA });
        const tokActiveB = mkToken({ ports: activePortsB });
        const tokRetired = mkToken({ ports: RETIRED_PORTS });
        const tokWrongHost = mkToken({ host: '156.240.236.16', url: 'https://156.240.236.16:8443', ports: activePortsA });
        const tokWrongPortUrl = mkToken({ host: VPN1_HOST, url: 'https://156.238.245.223:8443', ports: activePortsA });
        const tokCorrupt = rng.pick(['', '!!!not-base64!!!', Buffer.from('{broken-json', 'utf8').toString('base64url')]);

        assert.equal(selectVpn1Token({ knockToken: tokRetired }, { knockToken: tokActiveB }), tokActiveB);
        assert.equal(selectVpn1Token({ knockToken: tokActiveA }, { knockToken: tokActiveB }), tokActiveA);
        assert.equal(selectVpn1Token({ knockToken: tokWrongHost }, { knockToken: tokRetired }), '');
        assert.equal(selectVpn1Token({ knockToken: tokWrongPortUrl }, { knockToken: tokCorrupt }), '');
    }

    // Test isolated cloud-bridge.mjs instances with randomized cloud-defaults.json bundles
    const bridgeSrc = path.join(DESKTOP_ROOT, 'cloud-bridge.mjs');
    for (let b = 0; b < 8; b++) {
        const bundleDir = path.join(tmpDir, `bridge-bundle-${b}`);
        fs.mkdirSync(bundleDir, { recursive: true });
        fs.copyFileSync(bridgeSrc, path.join(bundleDir, 'cloud-bridge.mjs'));

        const pinHex = rng.hex(32);
        const colonPin = pinHex.match(/.{2}/g).join(':').toUpperCase();
        const freshPorts = [33000 + b * 3, 33001 + b * 3, 33002 + b * 3];
        const bundledToken = mkToken({ ports: freshPorts });
        const isVpn1Bundle = b % 2 === 0;
        const bundleDefaults = isVpn1Bundle
            ? { serverUrl: VPN1_URL, tlsFingerprintSha256: colonPin, knockToken: bundledToken }
            : { serverUrl: 'https://156.240.236.16:8443', tlsFingerprintSha256: colonPin, knockToken: mkToken({ host: '156.240.236.16', url: 'https://156.240.236.16:8443', ports: freshPorts }) };
        fs.writeFileSync(path.join(bundleDir, 'cloud-defaults.json'), JSON.stringify(bundleDefaults));

        const mod = await import(`${pathToFileURL(path.join(bundleDir, 'cloud-bridge.mjs')).href}?b=${b}`);
        const retiredTok = mkToken({ ports: RETIRED_PORTS });
        const customVpn1Tok = mkToken({ ports: [49001, 49002, 49003] });

        if (isVpn1Bundle) {
            // Matching VPN1 server + matching TLS pin (even lowercase uncolonized!) + retired ports -> migrates & resets lastKnockedAt
            const migrated = mod.normalizeCloudConfig({
                serverUrl: `${VPN1_URL}///`,
                tlsFingerprintSha256: pinHex.toLowerCase(),
                knockToken: retiredTok,
                lastKnockedAt: 1700000000000
            });
            assert.equal(migrated.knockToken, bundledToken);
            assert.equal(migrated.lastKnockedAt, null);

            // Custom active VPN1 token -> preserved untouched
            const keptCustom = mod.normalizeCloudConfig({
                serverUrl: VPN1_URL,
                tlsFingerprintSha256: colonPin,
                knockToken: customVpn1Tok,
                lastKnockedAt: 123456
            });
            assert.equal(keptCustom.knockToken, customVpn1Tok);
            assert.equal(keptCustom.lastKnockedAt, 123456);

            // Mismatched TLS fingerprint -> refuses automatic token swap
            const mismatchPin = mod.normalizeCloudConfig({
                serverUrl: VPN1_URL,
                tlsFingerprintSha256: rng.hex(32),
                knockToken: retiredTok,
                lastKnockedAt: 999
            });
            assert.equal(mismatchPin.knockToken, retiredTok);
            assert.equal(mismatchPin.lastKnockedAt, 999);
        } else {
            // Non-VPN1 bundle (e.g. tp5) switching to custom serverUrl without explicit knockToken must NOT leak tp5's bundled token/pin!
            const switchedHost = mod.normalizeCloudConfig({ serverUrl: VPN1_URL });
            assert.equal(switchedHost.knockToken, '');
            assert.equal(switchedHost.tlsFingerprintSha256, '');
        }
    }

    // 4) Staged desktop/package.json contract (af74056) & purgeLegacyBundledAppExtensions + validateAndApplyAppPatch fault chaos
    const stageResourcesSrc = fs.readFileSync(path.join(DESKTOP_ROOT, 'scripts', 'stage-resources.mjs'), 'utf8');
    assert.match(
        stageResourcesSrc,
        /copyFileSync\(path\.join\(desktopDir,\s*'package\.json'\),\s*path\.join\(stageRoot,\s*'desktop',\s*'package\.json'\)\)/,
        'stage-resources.mjs must copy desktop/package.json into stageRoot/desktop/package.json to prevent upgrader ENOENT'
    );

    // Verify purgeLegacyBundledAppExtensions cleans legacy .xpi & addons symlinks in a mock .app bundle
    const mockApp = path.join(tmpDir, 'Camoufox.app');
    const resDir = path.join(mockApp, 'Contents', 'Resources');
    fs.mkdirSync(path.join(resDir, 'addons'), { recursive: true });
    fs.mkdirSync(path.join(resDir, 'browser', 'extensions'), { recursive: true });
    fs.mkdirSync(path.join(resDir, 'distribution', 'extensions'), { recursive: true });
    fs.symlinkSync('/nonexistent/machine/path', path.join(resDir, 'addons', 'google-qr-sms-helper'));
    fs.writeFileSync(path.join(resDir, 'browser', 'extensions', 'google-qr-sms-helper@camoufox.xpi'), 'legacy-xpi');
    fs.writeFileSync(path.join(resDir, 'distribution', 'extensions', 'google-qr-sms-helper-1.0.xpi'), 'legacy-dist-xpi');
    fs.writeFileSync(path.join(resDir, 'browser', 'extensions', 'keep-other-addon.xpi'), 'keep');
    const purged = purgeLegacyBundledAppExtensions(mockApp);
    assert.equal(purged.length, 3);
    assert.equal(fs.existsSync(path.join(resDir, 'browser', 'extensions', 'keep-other-addon.xpi')), true);

    // Verify stageCameraInjectModules skips sources.json while staging .mjs modules
    const camSrc = path.join(tmpDir, 'cam-src');
    const camDst = path.join(tmpDir, 'cam-dst');
    fs.mkdirSync(camSrc, { recursive: true });
    fs.writeFileSync(path.join(camSrc, 'sources.json'), '{"private_face":"DO_NOT_SHIP"}');
    fs.writeFileSync(path.join(camSrc, 'inject-core.mjs'), 'export const ok = true;\n');
    const stagedCam = stageCameraInjectModules(camSrc, camDst);
    assert.deepEqual(stagedCam, ['inject-core.mjs']);
    assert.equal(fs.existsSync(path.join(camDst, 'sources.json')), false);

    // Adversarial patch archives MUST fail closed without mutating target suite directory
    const targetSuite = path.join(tmpDir, 'target-suite');
    fs.mkdirSync(path.join(targetSuite, 'desktop'), { recursive: true });
    fs.writeFileSync(path.join(targetSuite, 'desktop', 'package.json'), JSON.stringify({ version: '1.1.62' }));
    fs.writeFileSync(path.join(targetSuite, 'desktop', 'cloud-defaults.json'), '{"intact":true}');
    fs.writeFileSync(path.join(targetSuite, 'desktop', 'server.mjs'), 'export const ORIGINAL = 1;\n');

    const badPatches = [
        // Missing desktop/package.json (af74056 ENOENT guard)
        { files: { 'desktop/server.mjs': 'export const X = 1;\n' }, errRe: /缺少必需的 desktop\/package\.json/ },
        // Corrupted JSON in desktop/package.json
        { files: { 'desktop/package.json': '{corrupt-json', 'desktop/server.mjs': 'export const X = 1;\n' }, errRe: /JSON 格式无效/ },
        // Invalid semver in desktop/package.json
        { files: { 'desktop/package.json': '{"version":"not_semver"}', 'desktop/server.mjs': 'export const X = 1;\n' }, errRe: /版本号非法/ },
        // Non-allowlisted path outside desktop/ src/ shared/
        { files: { 'desktop/package.json': '{"version":"1.1.63"}', 'evil/backdoor.mjs': 'export const E = 1;\n' }, errRe: /非白名单路径/ },
        // Syntax error inside staged .mjs
        { files: { 'desktop/package.json': '{"version":"1.1.63"}', 'desktop/broken.mjs': 'export const = ;\n' }, errRe: /SyntaxError|check/i },
        // Missing static relative import inside desktop/*.mjs
        { files: { 'desktop/package.json': '{"version":"1.1.63"}', 'desktop/entry.mjs': "import './missing-dep.mjs';\n" }, errRe: /缺失的静态依赖模块/ }
    ];

    for (let idx = 0; idx < badPatches.length; idx++) {
        const bp = buildPatchTarGz(tmpDir, badPatches[idx].files, `bad-patch-${idx}.tar.gz`);
        assert.throws(() => validateAndApplyAppPatch(bp.tarPath, targetSuite), badPatches[idx].errRe);
        assert.equal(JSON.parse(fs.readFileSync(path.join(targetSuite, 'desktop', 'package.json'), 'utf8')).version, '1.1.62');
        assert.equal(fs.readFileSync(path.join(targetSuite, 'desktop', 'server.mjs'), 'utf8'), 'export const ORIGINAL = 1;\n');
    }

    // Malformed / unsigned / HTTP error gateway responses during createDesktopAppUpdater.installUpdate()
    let mockMode = 'corrupt-json';
    const faultSrv = http.createServer((req, res) => {
        if (mockMode === 'corrupt-json') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{truncated_json_manifest');
            return;
        }
        if (mockMode === 'bad-download-path') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                ok: true,
                release: {
                    version: '1.1.63',
                    platforms: {
                        universal: {
                            filename: 'a.tar.gz',
                            downloadPath: '/public/unprotected/../../evil.tar.gz',
                            sha256: 'a'.repeat(64)
                        }
                    }
                }
            }));
            return;
        }
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end('Bad Gateway');
    });
    await new Promise((resolve) => faultSrv.listen(0, '127.0.0.1', resolve));
    try {
        const faultUpdater = createDesktopAppUpdater({
            currentVersion: '1.1.60',
            baseDir: path.join(targetSuite, 'desktop'),
            cacheDir: path.join(tmpDir, 'fault-cache'),
            requireAuth: true,
            getCloudConfig: () => ({ serverUrl: `http://127.0.0.1:${faultSrv.address().port}` }),
            getAuthCredentials: () => ({ cookie: 'cfx_cloud_token=valid' })
        });
        await assert.rejects(() => faultUpdater.installUpdate(), { code: 'update_unreachable' });
        mockMode = 'bad-download-path';
        await assert.rejects(() => faultUpdater.installUpdate(), /受保护下载路径或 SHA-256/);
        mockMode = '502';
        await assert.rejects(() => faultUpdater.installUpdate(), { code: 'update_unreachable' });
    } finally {
        await new Promise((resolve) => faultSrv.close(() => resolve()));
    }
});

// ===========================================================================
// Subtest 5: shared/proxy-qr.mjs 320+ round-trip URI / SVG / jsQR matrix chaos (a91a6ed)
// ===========================================================================
test('Chaos 5 [shared/proxy-qr a91a6ed]: 325 seeded URI/SVG/jsQR round-trip trials across SOCKS5/HTTP/SS/Trojan/VMess/VLESS/WireGuard, IPv6, special credentials & oversized inputs', async () => {
    const rng = createPrng(INITIAL_SEED_U32 ^ 0x50505050);
    const jsQR = loadJsQr();

    // Verify Desktop TS wrappers re-export from ../../shared/proxy-qr.mjs (single source of truth)
    for (const relTs of ['src/proxyQr.ts', 'src/qrCode.ts', 'src/flag.ts']) {
        const src = fs.readFileSync(path.join(DESKTOP_ROOT, relTs), 'utf8');
        assert.match(src, /from\s+["']\.\.\/\.\.\/shared\/proxy-qr\.mjs["']/);
    }

    // Country flag & prefix invariants
    assert.equal(flag('jp'), '🇯🇵');
    assert.equal(flag(' us '), '🇺🇸');
    assert.equal(countryPrefix('de'), '🇩🇪 DE · ');
    for (const badCode of ['', 'J', 'JPN', '12', 'A1', '<script>', null, undefined]) {
        assert.equal(flag(badCode), '');
        assert.equal(countryPrefix(badCode), '');
    }

    // Malformed / unsupported buildProxyShareUri & formatProxyHostPort inputs fail closed to null
    for (const unsupportedKind of ['ss', 'trojan', 'vmess', 'vless', 'wireguard', 'ssh', '', null]) {
        assert.equal(normalizeQrProxyKind(unsupportedKind), null);
        assert.equal(isQrSupportedProxyKind(unsupportedKind), false);
        assert.equal(buildProxyShareUri({ kind: unsupportedKind, host: '203.0.113.1', port: 1080 }), null);
    }
    for (const badPort of [0, -1, 65536, 999999, 3.1415, Number.NaN, Number.POSITIVE_INFINITY, 'abc', '']) {
        assert.equal(formatProxyHostPort('203.0.113.1', badPort), null);
        assert.equal(buildProxyShareUri({ kind: 'socks5', host: '203.0.113.1', port: badPort }), null);
        assert.equal(buildProxyPlainLine({ kind: 'socks5', host: '203.0.113.1', port: badPort }), null);
    }
    assert.equal(formatProxyHostPort('   ', 1080), null);
    assert.equal(buildProxyShareUri(null), null);
    assert.equal(buildProxyPlainLine(null), null);

    // Empty payload QR round-trip + oversized RangeError checks
    const emptyMatrix = encodeQrMatrix('', 'M');
    assert.equal(emptyMatrix.version, 1);
    const emptyRaster = rasterizeQr(emptyMatrix, 4, 4);
    assert.equal(jsQR(emptyRaster.data, emptyRaster.width, emptyRaster.height, { inversionAttempts: 'dontInvert' })?.data, '');
    assert.equal(qrMatrixToSvgPath(emptyMatrix, 4).startsWith('M'), true);

    for (const overLen of [1200, 1800, 4096]) {
        assert.throws(() => encodeQrMatrix('Q'.repeat(overLen), 'H'), RangeError);
    }
    assert.throws(() => encodeQrMatrix('🚀'.repeat(800), 'L'), RangeError);

    // Generators for 325 diverse proxy URIs across all 7 protocols
    const specialChars = [':', '@', '/', '?', '#', '%', '+', '&', '=', '!', '~', '_', '-'];
    const hostPool = [
        () => `${rng.int(1, 223)}.${rng.int(0, 255)}.${rng.int(0, 255)}.${rng.int(1, 254)}`,
        () => `node-${rng.hex(3)}.edge-${rng.int(1, 99)}.proxy.example.net`,
        () => `2001:db8:${rng.int(0, 9999).toString(16)}::${rng.int(1, 9999).toString(16)}`,
        () => `[2606:4700:${rng.int(1, 0xffff).toString(16)}::${rng.int(1, 0xffff).toString(16)}]`
    ];
    const remarkPool = [
        '',
        'JP 东京原生 #90',
        'US-NYC Residential (AT&T)',
        'SG 住宅节点 · 独享/IPv6',
        'DE Frankfurt #12 [ISP+Mobile]',
        `Edge_${rng.hex(4)}@Node#7`
    ];
    const protocols = ['socks5', 'http', 'ss', 'trojan', 'vmess', 'vless', 'wireguard'];
    const ecLevels = ['L', 'M', 'Q', 'H'];

    const mkCred = (minLen, maxLen) => {
        const len = rng.int(minLen, maxLen);
        const alpha = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
        let out = '';
        for (let i = 0; i < len; i++) {
            out += rng.bool(0.28) ? rng.pick(specialChars) : alpha[rng.int(0, alpha.length - 1)];
        }
        return out;
    };

    const seenProtocols = new Set();
    const seenVersions = new Set();
    let totalTrials = 0;

    for (let t = 0; t < 325; t++) {
        const proto = protocols[t % protocols.length];
        seenProtocols.add(proto);
        const rawHost = rng.pick(hostPool)();
        const cleanIpv6Unwrapped = rawHost.replace(/^\[|\]$/g, '');
        const bracketedHost = cleanIpv6Unwrapped.includes(':') ? `[${cleanIpv6Unwrapped}]` : cleanIpv6Unwrapped;
        const port = t < 4 ? (t % 2 === 0 ? 1 : 65535) : rng.int(1, 65535);
        const hasAuth = rng.bool(0.82);
        const username = hasAuth ? mkCred(3, 22) : '';
        const password = hasAuth ? mkCred(4, 28) : '';
        const remark = rng.pick(remarkPool);
        const ecl = ecLevels[t % ecLevels.length];

        let uri = '';
        if (proto === 'socks5' || proto === 'http') {
            const subKind = proto === 'socks5'
                ? rng.pick(['socks5', 'socks5h', 'SOCKS'])
                : rng.pick(['http', 'https', 'HTTP']);
            const fmt = rng.bool(0.5) ? 'shadowrocket' : 'standard';
            const proxyObj = { kind: subKind, host: rawHost, port, username, password, name: remark };
            uri = buildProxyShareUri(proxyObj, fmt);
            assert.ok(uri, `Expected valid share URI for ${subKind} (${fmt})`);

            // Verify buildProxyPlainLine formatting
            const plain = buildProxyPlainLine(proxyObj);
            assert.equal(plain, hasAuth ? `${bracketedHost}:${port}:${username}:${password}` : `${bracketedHost}:${port}`);

            // Decode & verify URI structure against specification oracle
            const hashIdx = uri.indexOf('#');
            const withoutFrag = hashIdx >= 0 ? uri.slice(0, hashIdx) : uri;
            const decodedRemark = hashIdx >= 0 ? decodeURIComponent(uri.slice(hashIdx + 1)) : '';
            assert.equal(decodedRemark, remark.trim());

            if (fmt === 'shadowrocket') {
                const expectedScheme = normalizeQrProxyKind(subKind) === 'socks5' ? 'socks' : normalizeQrProxyKind(subKind);
                assert.ok(withoutFrag.startsWith(`${expectedScheme}://`));
                const b64Part = withoutFrag.slice(expectedScheme.length + 3);
                const decodedRaw = Buffer.from(b64Part, 'base64').toString('utf8');
                const expectedRaw = hasAuth ? `${username}:${password}@${bracketedHost}:${port}` : `${bracketedHost}:${port}`;
                assert.equal(decodedRaw, expectedRaw, 'Shadowrocket UTF-8 base64 payload must preserve special-char credentials');
            } else {
                // Standard RFC-3986 URI oracle verification via WHATWG URL parser
                const parsedUrl = new URL(uri);
                assert.equal(parsedUrl.protocol, `${normalizeQrProxyKind(subKind)}:`);
                assert.equal(parsedUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase(), cleanIpv6Unwrapped.toLowerCase());
                assert.equal(Number(parsedUrl.port), port);
                assert.equal(parsedUrl.username ? decodeURIComponent(parsedUrl.username) : '', username);
                assert.equal(parsedUrl.password ? decodeURIComponent(parsedUrl.password) : '', password);

                // All standard URIs (including unauthenticated IPv6 digit-hextet hosts) MUST round-trip cleanly through server.mjs parseSingleProxyLine
                const parsedBack = H.parseSingleProxyLine(uri);
                assert.ok(parsedBack, `server.mjs parseSingleProxyLine failed on ${uri}`);
                assert.equal(parsedBack.kind, normalizeQrProxyKind(subKind));
                assert.equal(parsedBack.host.toLowerCase(), cleanIpv6Unwrapped.toLowerCase());
                assert.equal(parsedBack.port, port);
                assert.equal(parsedBack.username || '', username);
                assert.equal(parsedBack.password || '', password);
            }
        } else if (proto === 'ss') {
            const method = rng.pick(['aes-256-gcm', 'chacha20-ietf-poly1305', '2022-blake3-aes-128-gcm']);
            const ssPass = mkCred(8, 24);
            const userInfoB64 = Buffer.from(`${method}:${ssPass}`, 'utf8').toString('base64url');
            uri = `ss://${userInfoB64}@${bracketedHost}:${port}${remark ? `#${encodeURIComponent(remark)}` : ''}`;
        } else if (proto === 'trojan') {
            const trojanPass = encodeURIComponent(mkCred(8, 26));
            uri = `trojan://${trojanPass}@${bracketedHost}:${port}?security=tls&sni=cdn.example.net&alpn=h2,http/1.1${remark ? `#${encodeURIComponent(remark)}` : ''}`;
        } else if (proto === 'vmess') {
            const vmessJson = JSON.stringify({
                v: '2',
                ps: remark || `vmess-${t}`,
                add: cleanIpv6Unwrapped,
                port: String(port),
                id: `${rng.hex(4)}-${rng.hex(2)}-${rng.hex(2)}-${rng.hex(2)}-${rng.hex(6)}`,
                aid: '0',
                scy: 'auto',
                net: rng.pick(['ws', 'grpc', 'tcp']),
                type: 'none',
                host: 'cdn-vmess.example.net',
                path: `/ws/${encodeURIComponent(mkCred(3, 10))}`,
                tls: 'tls'
            });
            uri = `vmess://${Buffer.from(vmessJson, 'utf8').toString('base64')}`;
        } else if (proto === 'vless') {
            const uuid = `${rng.hex(4)}-${rng.hex(2)}-${rng.hex(2)}-${rng.hex(2)}-${rng.hex(6)}`;
            // Periodically generate extra-long VLESS reality URIs to exercise QR Versions >= 10 (16-bit length mode)
            const extraPad = t % 19 === 0 ? `&fp=chrome&pbk=${rng.hex(32)}&sid=${rng.hex(8)}&spx=${encodeURIComponent('/' + 'seg/'.repeat(rng.int(12, 35)))}` : '&fp=chrome';
            uri = `vless://${uuid}@${bracketedHost}:${port}?encryption=none&security=reality&sni=www.example.com${extraPad}${remark ? `#${encodeURIComponent(remark)}` : ''}`;
        } else if (proto === 'wireguard') {
            const privKey = Buffer.from(rng.hex(32), 'hex').toString('base64');
            const pubKey = Buffer.from(rng.hex(32), 'hex').toString('base64');
            uri = `wireguard://${encodeURIComponent(privKey)}@${bracketedHost}:${port}?publickey=${encodeURIComponent(pubKey)}&address=10.66.66.2/32,fd42:42:42::2/128&mtu=1420${remark ? `#${encodeURIComponent(remark)}` : ''}`;
        }

        const quietZone = rng.pick([2, 4]);
        const utf8Len = Buffer.byteLength(uri, 'utf8');
        let effectiveEcl = ecl;
        if (effectiveEcl === 'H' && utf8Len > 382) {
            // Version 20-H max byte capacity is 382 bytes; verify overflow throws RangeError cleanly
            assert.throws(() => encodeQrMatrix(uri, 'H'), RangeError);
            effectiveEcl = utf8Len <= 482 ? 'Q' : utf8Len <= 666 ? 'M' : 'L';
        } else if (effectiveEcl === 'Q' && utf8Len > 482) {
            assert.throws(() => encodeQrMatrix(uri, 'Q'), RangeError);
            effectiveEcl = utf8Len <= 666 ? 'M' : 'L';
        } else if (effectiveEcl === 'M' && utf8Len > 666) {
            assert.throws(() => encodeQrMatrix(uri, 'M'), RangeError);
            effectiveEcl = 'L';
        }
        const matrix = encodeQrMatrix(uri, effectiveEcl);
        assert.equal(matrix.size, matrix.version * 4 + 17);
        seenVersions.add(matrix.version);

        // 1) Exact SVG path -> 2D boolean grid geometric equivalence
        const svgPath = qrMatrixToSvgPath(matrix, quietZone);
        const svgGrid = reconstructGridFromSvgPath(svgPath, matrix.size, quietZone);
        assert.deepEqual(svgGrid, matrix.modules, `SVG path reconstruction mismatch on trial ${t} (${proto}, v=${matrix.version})`);

        // 2) Pixel rasterization -> real jsQR optical decoder byte-exact round-trip
        const scale = matrix.size > 55 ? 2 : 3;
        const { data, width, height } = rasterizeQr(matrix, scale, quietZone);
        const decoded = jsQR(data, width, height, { inversionAttempts: 'dontInvert' });
        assert.ok(decoded, `jsQR failed to decode trial ${t} (${proto}, len=${uri.length}, ecl=${ecl}, v=${matrix.version})`);
        assert.equal(decoded.data, uri, `jsQR payload mismatch on trial ${t} (${proto})`);

        // 3) Every single trial (0..324) must also round-trip a standard SOCKS5/HTTP share URI through server.mjs parseSingleProxyLine
        const roundTripKind = t % 3 === 0 ? 'socks5' : (t % 3 === 1 ? 'http' : 'https');
        const roundTripUri = buildProxyShareUri(
            { kind: roundTripKind, host: rawHost, port, username, password, name: remark },
            'standard'
        );
        assert.ok(roundTripUri, `Expected standard share URI on trial ${t}`);
        const roundTripParsed = H.parseSingleProxyLine(roundTripUri);
        assert.ok(roundTripParsed, `parseSingleProxyLine returned null on trial ${t}: ${roundTripUri}`);
        assert.equal(roundTripParsed.kind, roundTripKind);
        assert.equal(roundTripParsed.host.toLowerCase(), cleanIpv6Unwrapped.toLowerCase(), `IPv6/host mismatch on trial ${t}: ${roundTripUri}`);
        assert.equal(roundTripParsed.port, port, `Port mismatch on trial ${t}: ${roundTripUri}`);
        assert.equal(roundTripParsed.username || '', username);
        assert.equal(roundTripParsed.password || '', password);

        totalTrials++;
    }

    assert.equal(totalTrials, 325);
    assert.equal(seenProtocols.size, 7, 'All 7 proxy protocol families must be exercised');
    assert.ok([...seenVersions].some((v) => v <= 6), 'Expected Version <= 6 QR coverage');
    assert.ok([...seenVersions].some((v) => v >= 7 && v <= 9), 'Expected Version 7..9 (18-bit version info) QR coverage');
    assert.ok([...seenVersions].some((v) => v >= 10), 'Expected Version >= 10 (16-bit byte count) QR coverage');

    // Explicit regression check for unauthenticated IPv6 digit-hextet standard URIs & compact IPv6 host:port:user:pass URIs
    const ipv6NoAuthUri = buildProxyShareUri({ kind: 'socks5', host: '2606:4700:12e4::fe39', port: 12345 }, 'standard');
    assert.equal(ipv6NoAuthUri, 'socks5://[2606:4700:12e4::fe39]:12345');
    const parsedIpv6NoAuth = H.parseSingleProxyLine(ipv6NoAuthUri);
    assert.ok(parsedIpv6NoAuth);
    assert.equal(parsedIpv6NoAuth.kind, 'socks5');
    assert.equal(parsedIpv6NoAuth.host, '2606:4700:12e4::fe39');
    assert.equal(parsedIpv6NoAuth.port, 12345);
    assert.equal(parsedIpv6NoAuth.username || '', '');
    assert.equal(parsedIpv6NoAuth.password || '', '');

    const ipv6CompactAuth = H.parseSingleProxyLine('socks5://[2606:4700:12e4::fe39]:12345:edge_user:edge_pass');
    assert.ok(ipv6CompactAuth);
    assert.equal(ipv6CompactAuth.kind, 'socks5');
    assert.equal(ipv6CompactAuth.host, '2606:4700:12e4::fe39');
    assert.equal(ipv6CompactAuth.port, 12345);
    assert.equal(ipv6CompactAuth.username, 'edge_user');
    assert.equal(ipv6CompactAuth.password, 'edge_pass');
});

// ===========================================================================
// Subtest 6: Client-synced 9-source IP reputation scoring & gateway proxy-qr parity chaos (a91a6ed)
// ===========================================================================
test('Chaos 6 [ip-reputation+shared/proxy-qr a91a6ed]: 9-source scoring invariants, cross-IP stitching guard, start-page/gateway parity & secondary Tor/IPQS/TrustIP/BrowserLeaks integration', async () => {
    const rng = createPrng(INITIAL_SEED_U32 ^ 0x60606060);
    const tmpDir = makeSubTmpDir('iprep-9source-chaos');
    clearIpReputationCache();

    // 1) Exact 9-source schema & PROVIDER_ORDER sync parity
    const expectedIds = ['ippure', 'ping0', 'scamalytics', 'ipqs', 'trustip', 'browserleaks', 'spamhaus', 'whoer', 'skk'];
    assert.equal(IP_REPUTATION_SCHEMA_VERSION, 2);
    assert.deepEqual(PROVIDER_ORDER.map((p) => p.id), expectedIds);
    for (const def of PROVIDER_ORDER) {
        assert.ok(def.fallbackUrl('203.0.113.55').startsWith('https://'));
        assert.ok(def.fallbackUrl('').startsWith('https://'));
    }

    // 2) Parser fuzzing across malformed / challenge / valid payloads for all 9 sources
    for (const garbage of ['', '   ', '{broken', 'null', '[]', '<html><body>No data</body></html>', null, undefined]) {
        assert.equal(parseIpPureResponse(garbage), null);
        assert.equal(parsePing0Geo(garbage), null);
        assert.equal(parseScamalyticsHtml(garbage, '203.0.113.1'), null);
        assert.equal(parseIpqsResponse(garbage, '203.0.113.1'), null);
        assert.equal(parseTrustIpResponse(garbage, '203.0.113.1'), null);
        assert.equal(parseBrowserLeaksHtml(garbage, '203.0.113.1'), null);
        assert.equal(parseCloudflareTrace(garbage), null);
        const p0 = parsePing0DetailHtml(garbage);
        assert.equal(Boolean(p0.parsed), false);
    }
    assert.equal(isChallengeHtml('<title>Just a moment...</title>', 403), true);
    assert.equal(isChallengeHtml('normal', 200, 'CF-Mitigated: challenge'), true);

    // 3) 125 seeded randomized 9-source provider vector trials verifying scoring & UI presentation invariants
    for (let i = 0; i < 125; i++) {
        const ip = `203.0.113.${(i % 250) + 1}`;
        const mkScore = () => rng.int(0, 100);
        const providers = {};

        if (rng.bool(0.8)) {
            const risk = mkScore();
            const isRes = rng.pick([true, false, null]);
            const isNat = rng.pick([true, false, null]);
            providers.ippure = {
                id: 'ippure', name: 'IPPure', status: rng.pick(['ok', 'challenge', 'error']),
                score: null, riskScore: null, details: {}
            };
            if (providers.ippure.status === 'ok') {
                providers.ippure.score = 100 - risk;
                providers.ippure.riskScore = risk;
                providers.ippure.details = { ip, isResidential: isRes, isNative: isNat, fraudScore: risk };
            }
        }
        if (rng.bool(0.8)) {
            const risk = mkScore();
            const status = rng.pick(['ok', 'partial', 'challenge', 'error']);
            providers.ping0 = {
                id: 'ping0', name: 'Ping0', status,
                score: status === 'ok' ? 100 - risk : null,
                riskScore: status === 'ok' ? risk : null,
                details: status === 'ok'
                    ? { ip, ipType: rng.pick(['residential', 'datacenter', 'mobile', 'business']), isNative: rng.pick([true, false]), riskPercent: risk }
                    : {}
            };
        }
        if (rng.bool(0.8)) {
            const risk = mkScore();
            const status = rng.pick(['ok', 'challenge', 'error']);
            providers.scamalytics = {
                id: 'scamalytics', name: 'Scamalytics', status,
                score: status === 'ok' ? 100 - risk : null,
                riskScore: status === 'ok' ? risk : null,
                details: status === 'ok' ? {
                    ip,
                    fraudScore: risk,
                    isBlacklistedExternal: rng.bool(0.12),
                    flags: {
                        vpn: rng.bool(0.15),
                        tor: rng.bool(0.08),
                        server: rng.bool(0.25),
                        publicProxy: rng.bool(0.1),
                        webProxy: rng.bool(0.08)
                    }
                } : {}
            };
        }
        if (rng.bool(0.8)) {
            const risk = mkScore();
            const status = rng.pick(['ok', 'challenge', 'error']);
            providers.ipqs = status === 'ok'
                ? parseIpqsResponse(JSON.stringify({
                    success: true,
                    fraud_score: risk,
                    vpn: rng.bool(0.2),
                    proxy: rng.bool(0.2),
                    tor: rng.bool(0.08),
                    recent_abuse: rng.bool(0.15)
                }), ip, 50)
                : { id: 'ipqs', name: 'IPQS', status, score: null, riskScore: null, details: {} };
        }
        if (rng.bool(0.8)) {
            const status = rng.pick(['ok', 'challenge', 'error']);
            providers.trustip = status === 'ok'
                ? parseTrustIpResponse({
                    data: {
                        ip,
                        evidence: {
                            network: { status: 'checked', proxy: rng.bool(0.2), hosting: rng.bool(0.25) },
                            reputation: { tor: { listed: rng.bool(0.08) } }
                        },
                        basicInfo: { asn: 'AS4713 NTT', organization: 'NTT' },
                        mailServices: { blacklistCount: { blacklisted: rng.int(0, 3) } }
                    }
                }, ip, 40)
                : { id: 'trustip', name: 'TrustIP', status, score: null, riskScore: null, details: {} };
        }
        if (rng.bool(0.8)) {
            const usage = rng.pick(['Fixed Line ISP', 'Data Center/Web Hosting/Transit', 'Mobile ISP']);
            const tag = rng.pick(['EYEBALL', 'VPSH', 'VPN', 'TOR', 'PROXY']);
            const status = rng.pick(['ok', 'challenge', 'error']);
            providers.browserleaks = status === 'ok'
                ? parseBrowserLeaksHtml(
                    `<table><tr><td>ISP</td><td>ExampleISP</td></tr><tr><td>Network</td><td>AS1234 <span class="row-tag"><span title="t">${tag}</span></span></td></tr><tr><td>Usage Type</td><td>${usage}</td></tr></table>`,
                    ip,
                    45
                )
                : { id: 'browserleaks', name: 'BrowserLeaks', status, score: null, riskScore: null, details: {} };
        }
        if (rng.bool(0.85)) {
            const codes = rng.pick([[], ['127.0.0.10'], ['127.0.0.2'], ['127.0.0.4', '127.0.0.11'], ['127.255.255.254']]);
            providers.spamhaus = decodeSpamhausRecords(codes, ip, 20);
        }
        if (rng.bool(0.8)) {
            const tzMismatch = rng.bool(0.2);
            const wScore = tzMismatch ? 75 : 100;
            providers.whoer = {
                id: 'whoer', name: 'Whoer', status: rng.pick(['ok', 'partial']),
                score: wScore, riskScore: 100 - wScore, details: { tzMismatch }
            };
        }
        if (rng.bool(0.85)) {
            const googleReachable = rng.bool(0.85);
            const splitRoutingMismatch = rng.bool(0.18);
            const sScore = Math.max(0, 100 - (googleReachable ? 0 : 40) - (splitRoutingMismatch ? 30 : 0));
            providers.skk = {
                id: 'skk', name: 'ip.skk.moe', status: 'ok',
                score: sScore, riskScore: 100 - sScore,
                details: { googleReachable, splitRoutingMismatch, skkIp: ip }
            };
        }

        const rep = evaluateIpAdoption({ ip, providers });
        assert.equal(rep.schemaVersion, 2);
        assert.equal(rep.sourcesTotal, 9);
        assert.deepEqual(Object.keys(rep.providers), expectedIds);
        assert.ok(['adopt', 'caution', 'reject'].includes(rep.recommendation));
        assert.equal(recommendationTone(rep.recommendation), rep.recommendation);

        if (rep.overallScore === null) {
            assert.equal(rep.riskScore, null);
            assert.equal(rep.grade, '?');
            assert.equal(rep.recommendation, 'caution');
            assert.ok(rep.reasonsZh.length > 0, 'Null-score caution must still populate descriptive reasonsZh');
        } else {
            assert.ok(Number.isInteger(rep.overallScore) && rep.overallScore >= 0 && rep.overallScore <= 100);
            assert.equal(rep.riskScore, 100 - rep.overallScore);
            const rawGrade = rep.overallScore >= 85 ? 'A' : rep.overallScore >= 70 ? 'B' : rep.overallScore >= 45 ? 'C' : 'D';
            const expectedGrade = (rawGrade === 'A' && rep.recommendation !== 'adopt') ? 'B' : rawGrade;
            assert.equal(rep.grade, expectedGrade);
        }

        // Consolidated 9-source boolean flag invariants
        const expectProxyOrVpn = Boolean(
            providers.scamalytics?.details?.flags?.vpn ||
            providers.scamalytics?.details?.flags?.tor ||
            providers.scamalytics?.details?.flags?.publicProxy ||
            providers.scamalytics?.details?.flags?.webProxy ||
            providers.ipqs?.details?.vpn ||
            providers.ipqs?.details?.proxy ||
            providers.ipqs?.details?.tor ||
            providers.trustip?.details?.proxy ||
            providers.trustip?.details?.torListed ||
            providers.browserleaks?.details?.isVpn ||
            providers.browserleaks?.details?.isProxy ||
            providers.browserleaks?.details?.isTor
        );
        assert.equal(rep.flags.isProxyOrVpn, expectProxyOrVpn, `9-source isProxyOrVpn mismatch on trial ${i}`);

        const expectBlacklisted = Boolean(
            providers.spamhaus?.details?.listed ||
            providers.scamalytics?.details?.isBlacklistedExternal ||
            (Number(providers.trustip?.details?.blacklistedCount) || 0) > 0
        );
        assert.equal(rep.flags.isBlacklisted, expectBlacklisted, `9-source isBlacklisted mismatch on trial ${i}`);

        if (
            providers.ippure?.details?.isResidential === false ||
            providers.ping0?.details?.ipType === 'datacenter' ||
            providers.trustip?.details?.hosting === true ||
            providers.browserleaks?.details?.isHosting === true
        ) {
            assert.equal(rep.flags.isDatacenter, true, `9-source explicit datacenter must set isDatacenter=true on trial ${i}`);
        }

        // Hard rejection invariants across all 9 sources
        const hardReject = Boolean(
            providers.spamhaus?.details?.listed ||
            providers.scamalytics?.details?.isBlacklistedExternal ||
            (Number(providers.trustip?.details?.blacklistedCount) || 0) > 0 ||
            providers.scamalytics?.details?.flags?.tor ||
            providers.ipqs?.details?.tor ||
            providers.trustip?.details?.torListed ||
            providers.browserleaks?.details?.isTor ||
            providers.scamalytics?.details?.flags?.publicProxy ||
            providers.scamalytics?.details?.flags?.webProxy ||
            (typeof providers.scamalytics?.riskScore === 'number' && providers.scamalytics.riskScore >= 75) ||
            (typeof providers.ippure?.riskScore === 'number' && providers.ippure.riskScore >= 75) ||
            (typeof providers.ipqs?.riskScore === 'number' && providers.ipqs.riskScore >= 85) ||
            (typeof providers.ping0?.riskScore === 'number' && providers.ping0.riskScore >= 85) ||
            providers.skk?.details?.googleReachable === false
        );
        if (hardReject && rep.overallScore !== null) {
            assert.equal(rep.recommendation, 'reject');
            assert.ok(rep.overallScore <= 44, `Hard-rejected IP must cap score <= 44, got ${rep.overallScore}`);
            assert.equal(rep.grade, 'D');
            assert.ok(rep.reasonsZh.length > 0);
        }

        // Caution invariants: never empty reasonsZh, always <= 89 cap, never Grade A
        if (rep.recommendation === 'caution') {
            assert.ok(rep.reasonsZh.length > 0, `Caution verdict on trial ${i} must never return empty reasonsZh`);
            assert.ok(rep.reasonsEn.length > 0, `Caution verdict on trial ${i} must never return empty reasonsEn`);
            if (rep.overallScore !== null) {
                assert.ok(rep.overallScore <= 89, `Caution verdict must cap score <= 89, got ${rep.overallScore}`);
                assert.notEqual(rep.grade, 'A', 'Caution verdict must never receive Grade A');
            }
        }

        // Adopt purity invariants
        if (rep.recommendation === 'adopt') {
            assert.ok(rep.overallScore !== null && rep.overallScore >= 75);
            assert.equal(rep.flags.isBlacklisted, false);
            assert.equal(rep.flags.isDatacenter, false);
            assert.equal(rep.flags.isProxyOrVpn, false);
            assert.equal(rep.flags.splitRoutingMismatch, false);
            assert.equal(rep.flags.tzMismatch, false);
            assert.notEqual(rep.flags.isNative, false);
        }

        // Shared UI presentation helpers (deriveShortReason & providerBadgeMeta) parity in zh & en
        assert.ok(deriveShortReason(rep, true).length > 0);
        assert.ok(deriveShortReason(rep, false).length > 0);
        for (const id of expectedIds) {
            const bZh = providerBadgeMeta(rep.providers[id], true);
            const bEn = providerBadgeMeta(rep.providers[id], false);
            assert.ok(['idle', 'adopt', 'caution', 'reject'].includes(bZh.cls));
            assert.equal(bZh.cls, bEn.cls);
        }
    }

    // 4) Cross-IP stitching guard in checkIpReputation (IPv4 & compressed/expanded IPv6)
    const crossIpReport = await checkIpReputation({
        ip: '203.0.113.200',
        force: true,
        resolve4Fn: async () => ['127.0.0.10'],
        fetchFn: async (url) => {
            if (url.includes('my.ippure.com')) {
                // Live proxy rotated to a DIFFERENT exit IP (198.51.100.250) with fraudScore=0!
                return {
                    ok: true, status: 200, headers: '', ms: 20,
                    body: JSON.stringify({ ip: '198.51.100.250', fraudScore: 0, isResidential: true, isBroadcast: false })
                };
            }
            if (url.includes('scamalytics.com')) {
                return {
                    ok: true, status: 200, headers: '', ms: 25,
                    body: '<pre>"ip":"203.0.113.200","score":"85","risk":"very high","is_blacklisted_external":true</pre>'
                };
            }
            if (url.includes('google.com/generate_204')) {
                return { ok: true, status: 204, headers: '', ms: 30, body: '' };
            }
            return { ok: false, status: 503, headers: '', ms: 10, body: '', error: 'unavailable' };
        }
    });
    assert.equal(crossIpReport.providers.ippure.status, 'partial');
    assert.equal(crossIpReport.providers.ippure.score, null);
    assert.equal(crossIpReport.providers.ippure.details.ipMismatch, true);
    assert.equal(crossIpReport.recommendation, 'reject');

    // 5) Start-page 9-provider HTML rendering + Cloud Gateway `/shared/proxy-qr.mjs` & `/api/profiles/:id/proxy-qr` RBAC parity
    const startPageDir = path.join(tmpDir, 'start-page-prof');
    fs.mkdirSync(startPageDir, { recursive: true, mode: 0o700 });
    const startHtmlPath = writeProfileStartPage(startPageDir, {
        profile: { id: 'prof-qr-9', name: 'JP 9-Source', serial_number: 9 },
        proxy: { id: 'px-9', kind: 'socks5', host: '203.0.113.9', port: 1080 },
        ipReputation: crossIpReport
    });
    const startHtml = fs.readFileSync(startHtmlPath, 'utf8');
    for (const id of expectedIds) {
        assert.ok(startHtml.includes(`id="ip-provider-${id}"`), `Start page missing provider card ${id}`);
    }

    // 6) Targeted 9-source regressions: IPQS elevated risk/flags cap & reasons, plus TrustIP/BrowserLeaks Tor/Proxy/Datacenter/DNSBL folding
    const clean9Base = {
        ippure: { id: 'ippure', status: 'ok', score: 98, riskScore: 2, details: { isResidential: true, isNative: true } },
        scamalytics: { id: 'scamalytics', status: 'ok', score: 98, riskScore: 2, details: { isBlacklistedExternal: false, flags: {} } },
        ipqs: { id: 'ipqs', status: 'ok', score: 98, riskScore: 2, details: {} },
        spamhaus: decodeSpamhausRecords([], '203.0.113.77', 10),
        trustip: { id: 'trustip', status: 'ok', score: 100, riskScore: 0, details: {} },
        browserleaks: { id: 'browserleaks', status: 'ok', score: 100, riskScore: 0, details: {} },
        skk: { id: 'skk', status: 'ok', score: 100, riskScore: 0, details: { googleReachable: true, splitRoutingMismatch: false } },
        whoer: { id: 'whoer', status: 'ok', score: 100, riskScore: 0, details: { tzMismatch: false } },
        ping0: { id: 'ping0', status: 'ok', score: 98, riskScore: 2, details: { ipType: 'residential', isNative: true, riskPercent: 2 } }
    };

    const ipqsCappedCaution = evaluateIpAdoption({
        ip: '203.0.113.77',
        providers: {
            ...clean9Base,
            ipqs: parseIpqsResponse(JSON.stringify({ success: true, fraud_score: 65, vpn: true, proxy: true, tor: false }), '203.0.113.77', 30)
        }
    });
    assert.equal(ipqsCappedCaution.recommendation, 'caution');
    assert.equal(ipqsCappedCaution.flags.isProxyOrVpn, true);
    assert.ok(ipqsCappedCaution.reasonsZh.length >= 2, 'IPQS elevated risk + VPN/proxy must populate descriptive cautionReasonsZh');
    assert.ok(ipqsCappedCaution.reasonsZh.some((r) => r.includes('IPQS 欺诈分偏高 (65)')));
    assert.ok(ipqsCappedCaution.overallScore <= 89, `Caution score must be capped <= 89, got ${ipqsCappedCaution.overallScore}`);
    assert.notEqual(ipqsCappedCaution.grade, 'A', 'Caution verdict must never receive Grade A');

    const ipqsBotAbuseCaution = evaluateIpAdoption({
        ip: '203.0.113.78',
        providers: {
            ...clean9Base,
            ipqs: parseIpqsResponse(JSON.stringify({ success: true, fraud_score: 30, recent_abuse: true, bot_status: true }), '203.0.113.78', 25)
        }
    });
    assert.equal(ipqsBotAbuseCaution.recommendation, 'caution');
    assert.ok(ipqsBotAbuseCaution.reasonsZh.some((r) => r.includes('近期滥用')));
    assert.ok(ipqsBotAbuseCaution.reasonsZh.some((r) => r.includes('Bot')));
    assert.ok(ipqsBotAbuseCaution.overallScore <= 89);
    assert.notEqual(ipqsBotAbuseCaution.grade, 'A');

    const trustipTorDnsblReject = evaluateIpAdoption({
        ip: '203.0.113.79',
        providers: {
            ...clean9Base,
            trustip: parseTrustIpResponse({
                data: {
                    ip: '203.0.113.79',
                    evidence: {
                        network: { status: 'checked', proxy: true, hosting: true },
                        reputation: { tor: { listed: true } }
                    },
                    mailServices: { blacklistCount: { blacklisted: 2 } }
                }
            }, '203.0.113.79', 35)
        }
    });
    assert.equal(trustipTorDnsblReject.recommendation, 'reject');
    assert.equal(trustipTorDnsblReject.flags.isProxyOrVpn, true);
    assert.equal(trustipTorDnsblReject.flags.isBlacklisted, true);
    assert.equal(trustipTorDnsblReject.flags.isDatacenter, true);
    assert.ok(trustipTorDnsblReject.overallScore <= 20);
    assert.equal(trustipTorDnsblReject.grade, 'D');
    assert.ok(trustipTorDnsblReject.reasonsZh.some((r) => r.includes('TrustIP DNSBL')));
    assert.ok(trustipTorDnsblReject.reasonsZh.some((r) => r.includes('Tor')));

    const browserleaksTorProxy = evaluateIpAdoption({
        ip: '203.0.113.80',
        providers: {
            ...clean9Base,
            browserleaks: parseBrowserLeaksHtml(
                '<table><tr><td>ISP</td><td>ExitISP</td></tr><tr><td>Network</td><td>AS9999 <span class="row-tag"><span title="Tor">TOR</span><span title="Proxy">PROXY</span><span title="VPS">VPSH</span></span></td></tr><tr><td>Usage Type</td><td>Data Center/Web Hosting/Transit</td></tr></table>',
                '203.0.113.80',
                30
            )
        }
    });
    assert.equal(browserleaksTorProxy.recommendation, 'reject');
    assert.equal(browserleaksTorProxy.flags.isProxyOrVpn, true);
    assert.equal(browserleaksTorProxy.flags.isDatacenter, true);
    assert.ok(browserleaksTorProxy.overallScore <= 15);
    assert.equal(browserleaksTorProxy.grade, 'D');

    // Verify Cloud Gateway serves /shared/proxy-qr.mjs byte-identically to fingerprint/shared/proxy-qr.mjs
    const gwDir = path.join(tmpDir, 'qr-gw');
    fs.mkdirSync(gwDir, { recursive: true });
    const gateway = createCloudGateway({
        dbPath: path.join(gwDir, 'cloud.sqlite'),
        credentialsFile: path.join(gwDir, 'admin.json'),
        useTls: false,
        disableDirectEgress: true,
        enableHostNicMeter: false,
        backendRpc: async () => [],
        streamManager: createNoopStreamManager()
    });
    await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
    try {
        const res = await fetch(`http://127.0.0.1:${gateway.server.address().port}/shared/proxy-qr.mjs`);
        assert.equal(res.status, 200);
        const servedText = await res.text();
        const diskText = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'shared', 'proxy-qr.mjs'), 'utf8');
        assert.equal(servedText, diskText);
    } finally {
        await gateway.close();
    }
});

// ===========================================================================
// Subtest 7: server.mjs migrated acct-* ephemeral window geometry & accounts_set_used boolean coercion chaos
// ===========================================================================
test('Chaos 7 [server.mjs]: buildVaultEphemeralProfileLaunchConfig migrated profile-<uuid>/acct-<12hex> 1360x900 geometry & accounts_set_used string/numeric boolean parsing', async () => {
    const rng = createPrng(INITIAL_SEED_U32 ^ 0x70707070);
    const profBase = makeSubTmpDir('ephemeral-acct-geom');

    // 1) Seeded trials over migrated pre-Dec-12 adopted profiles (`deviceId: "profile-<uuid>"`, `title: "acct-<12hex>"` / `acct_<email>`)
    for (let i = 0; i < 40; i++) {
        const uuid = `${rng.hex(4)}-${rng.hex(2)}-${rng.hex(2)}-${rng.hex(2)}-${rng.hex(6)}`;
        const acctHex = rng.hex(6);
        const migratedDeviceId = `profile-${uuid}`;
        const migratedTitle = i % 2 === 0 ? `acct-${acctHex}` : `acct_user_${acctHex}@gmail.com`;
        const profDir = path.join(profBase, migratedDeviceId);

        const builtMigrated = H.buildVaultEphemeralProfileLaunchConfig({
            deviceId: migratedDeviceId,
            profileSpec: {
                id: migratedDeviceId,
                title: migratedTitle,
                os: 'windows',
                presetId: 'win-dell-xps16-9640-rtx4070-32g'
            },
            profilesDir: profBase,
            profileDir: profDir,
            storageStatePath: path.join(profDir, 'storage-state.json')
        });
        assert.deepEqual(
            builtMigrated.profileData.window,
            [1360, 900],
            `Migrated ${migratedDeviceId} (${migratedTitle}) without persisted window/screen must default to [1360, 900]`
        );

        // Direct acct-* or acct_* deviceId without title also preserves [1360, 900]
        const directId = i % 2 === 0 ? `acct-${acctHex}` : `acct_${acctHex}`;
        const builtDirect = H.buildVaultEphemeralProfileLaunchConfig({
            deviceId: directId,
            profileSpec: { id: directId, os: 'windows' },
            profilesDir: profBase,
            profileDir: path.join(profBase, directId),
            storageStatePath: path.join(profBase, directId, 'storage-state.json')
        });
        assert.deepEqual(builtDirect.profileData.window, [1360, 900]);

        // Persisted window tuple still takes precedence over legacy 1360x900 fallback
        const customWin = [rng.int(1100, 1920), rng.int(720, 1080)];
        const builtCustom = H.buildVaultEphemeralProfileLaunchConfig({
            deviceId: migratedDeviceId,
            profileSpec: {
                id: migratedDeviceId,
                title: migratedTitle,
                window: customWin
            },
            profilesDir: profBase,
            profileDir: profDir,
            storageStatePath: path.join(profDir, 'storage-state.json')
        });
        assert.deepEqual(builtCustom.profileData.window, customWin);

        // Non-account general Studio profile without window/screen leaves window undefined
        const builtGeneral = H.buildVaultEphemeralProfileLaunchConfig({
            deviceId: migratedDeviceId,
            profileSpec: { id: migratedDeviceId, title: `General Studio #${i}` },
            profilesDir: profBase,
            profileDir: profDir,
            storageStatePath: path.join(profDir, 'storage-state.json')
        });
        assert.equal(builtGeneral.profileData.window, undefined);
    }

    // 2) accounts_set_used RPC boolean normalization across truthy and falsy string/number/nullish payloads
    // First verify locked Admin Gate still rejects accounts_set_used fail-closed
    await assert.rejects(
        () => H.handleRpc('accounts_set_used', { email: 'locked_gate@gmail.com', used: 'false' }),
        { code: 'admin_gate_locked' }
    );

    const prevEnforce = process.env.CAMOUFOX_ADMIN_GATE_ENFORCE;
    process.env.CAMOUFOX_ADMIN_GATE_ENFORCE = '0';
    try {
        const truthyInputs = [true, 1, 'true', 'TRUE', ' 1 ', 'yes', 'ON'];
        const falsyInputs = ['false', 'FALSE', ' false ', '0', 0, false, null, undefined, '', 'no', 'off'];

        for (let i = 0; i < falsyInputs.length; i++) {
            const email = `bool_check_${i}_${rng.hex(3)}@gmail.com`;
            const truthyVal = truthyInputs[i % truthyInputs.length];
            const setTrueRes = await H.handleRpc('accounts_set_used', { email, used: truthyVal });
            assert.equal(setTrueRes.email, email);
            assert.equal(setTrueRes.used, true, `Expected truthy used=${JSON.stringify(truthyVal)} to set used=true`);
            assert.ok(setTrueRes.usedAt);

            const falsyVal = falsyInputs[i];
            const setFalseRes = await H.handleRpc('accounts_set_used', { email, used: falsyVal });
            assert.equal(setFalseRes.email, email);
            assert.equal(
                setFalseRes.used,
                false,
                `Expected falsy used=${JSON.stringify(falsyVal)} (${typeof falsyVal}) to clear used=false`
            );
            assert.equal(setFalseRes.usedAt, null);
        }
    } finally {
        if (prevEnforce === undefined) delete process.env.CAMOUFOX_ADMIN_GATE_ENFORCE;
        else process.env.CAMOUFOX_ADMIN_GATE_ENFORCE = prevEnforce;
    }
});
