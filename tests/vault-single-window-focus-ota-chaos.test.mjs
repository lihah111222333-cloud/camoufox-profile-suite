// SPDX-License-Identifier: AGPL-3.0-or-later
// High-Intensity 6-Axis Chaos & Anti-Regression Suite for Account Vault Local Browser:
//   1. Seeded 60-trial non-intrusive storage checkpointing: ZERO context.newPage()/storageState() blank OS window pops
//      with 25 unopened historical Google origins, bounded timeout against frozen/modal-blocked tabs, sibling-tab
//      same-origin localStorage fallback, and 0-cookie transient race protection.
//   2. Real Xvfb + Real Camoufox Browser + Real X11 (libX11 XQueryTree) top-level window monitor + authenticated
//      RFC-1929 SOCKS5 proxy + continuous billing form typing focus preservation + OAuth/3DS/_blank single-window tab diversion
//      + xulstore window clamping + dead-PID ~native-exit-unconfirmed auto-healing.
//   3. Full end-to-end desktop handleRpc('cloud_vault_local_*') <-> real createCloudGateway (16 MiB Zstd-LDM CFX2 stream):
//      concurrent double-click launch storm, macOS red-button (zero-pages) auto-close & Zstd push + PG lease release,
//      and gateway 503 pending-queue recovery.
//   4. Seeded 36-trial multi-process dead-PID vs live-PID ~native-exit-unconfirmed lease storm & symlink trap defense.
//   5. Multi-platform universal OTA hot-patch (--pack-patch default --platform all) & SHA-256 deterministic integrity chaos
//      across darwin/arm64, darwin/x64, and win32/x64 for both admin and client editions.
//   6. Subaccount UI 120-tick polling DOM stability (zero redundant innerHTML rewrites) & local action button anti-regression.
//
// SAFETY GUARANTEES (AGENTS.md):
//   - Isolated GMAIL_CREATOR_STATE_DIR / CAMOUFOX_PROFILES_DIR inside os.tmpdir(); NEVER touches production state.
//   - Graceful browser stop (NEVER SIGKILL active Camoufox sessions per AGENTS.md §5).

import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { pathToFileURL } from 'node:url';

// ---------------------------------------------------------------------------
// 0. Strict Environment & Filesystem Isolation Before Importing Desktop Server
// ---------------------------------------------------------------------------
const TMP_BASE = fs.realpathSync(os.tmpdir());
const SUITE_ROOT = fs.mkdtempSync(path.join(TMP_BASE, 'cfx-win-focus-chaos-'));
const ISOLATED_STATE_DIR = path.join(SUITE_ROOT, 'studio-state');
const ISOLATED_PROFILES_DIR = path.join(SUITE_ROOT, 'studio-profiles');
fs.mkdirSync(ISOLATED_STATE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(ISOLATED_PROFILES_DIR, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_TEST_MODE = '1';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.CAMOUFOX_DISABLE_BROWSER_AUTOINSTALL = '1';
process.env.GMAIL_CREATOR_STATE_DIR = ISOLATED_STATE_DIR;
process.env.CAMOUFOX_STATE_DIR = ISOLATED_STATE_DIR;
process.env.CAMOUFOX_STORAGE_DIR = ISOLATED_PROFILES_DIR;
process.env.CAMOUFOX_PROFILES_DIR = ISOLATED_PROFILES_DIR;

const {
    VAULT_GRANT_PERMS,
    computeProfileIdentitySha256
} = await import('../ops/cloud-server/account-vault-contract.mjs');
const { generateKekRing } = await import('../ops/cloud-server/account-vault-crypto.mjs');
const { createAccountVaultBlobStore } = await import('../ops/cloud-server/account-vault-blobs.mjs');
const { createAccountVaultStore } = await import('../ops/cloud-server/account-vault-store.mjs');
const { createCloudGateway } = await import('../ops/cloud-server/gateway.mjs');
const { createCloudUpdater } = await import('../ops/cloud-server/updater.mjs');
const { createDesktopAppUpdater } = await import('../fingerprint/desktop/app-updater.mjs');
const {
    ALL_OTA_CLIENT_PLATFORMS,
    isUniversalAppPatchFile,
    parseArgs: parsePublishAppArgs,
    resolveTargetPlatforms
} = await import('../ops/scripts/publish-app-release.mjs');
const {
    REQUIRED_PROXY_HARDENING_PREFS,
    REQUIRED_SESSION_KEEP_PREFS,
    buildProfileSpecV2
} = await import('../farm/core/profile-spec-v2.mjs');
const { __serverTestHooks } = await import('../fingerprint/desktop/server.mjs');
const { CamoufoxProfile } = await import('../fingerprint/src/camoufox/profile.js');
const camoufoxClient = await import('../fingerprint/src/camoufox/client.js');
const {
    PROFILE_LEASE_DIRECTORY,
    acquireProfileLease,
    locateProfile
} = await import('../fingerprint/src/camoufox/profile-storage.js');

const {
    VAULT_INTERACTIVE_TAB_PREFS,
    buildVaultEphemeralProfileLaunchConfig,
    captureVaultContextFallbackState,
    recoverDeadVaultProfileLease,
    setVaultProfileFactoryForTests,
    setCloudSyncSessionCookie,
    loadState,
    saveState,
    handleRpc,
    stopAllEphemeralVaultSessions
} = __serverTestHooks;

const CHAOS_SEED = Number.isFinite(Number(process.env.CHAOS_SEED))
    ? (Number(process.env.CHAOS_SEED) >>> 0)
    : 0x20261219;

function createSeededRng(seed = CHAOS_SEED) {
    let state = (seed >>> 0) || 1;
    return {
        next() {
            state = (state + 0x6D2B79F5) >>> 0;
            let t = Math.imul(state ^ (state >>> 15), 1 | state);
            t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
            return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
        },
        int(min, max) {
            return Math.floor(this.next() * (max - min + 1)) + min;
        },
        pick(arr) {
            return arr[this.int(0, arr.length - 1)];
        },
        bool(prob = 0.5) {
            return this.next() < prob;
        }
    };
}

const trackedDirs = new Set([SUITE_ROOT]);
function makeTempDir(prefix = 'cfx-chaos-sub-') {
    const dir = fs.mkdtempSync(path.join(TMP_BASE, prefix));
    trackedDirs.add(dir);
    return dir;
}

test.after(async () => {
    setVaultProfileFactoryForTests(null);
    await stopAllEphemeralVaultSessions().catch(() => {});
    await camoufoxClient.stopAllActiveProfiles().catch(() => {});
    camoufoxClient.unregisterProcessCleanupHooks?.();
    camoufoxClient.setCamoufoxModule();
    for (const dir of [...trackedDirs].reverse()) {
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
    }
    trackedDirs.clear();
});

function makeHistoricalStorageState({ cookieCount = 12, originCount = 25, prefix = 'HIST_' } = {}) {
    const cookieNames = [
        'SID', 'HSID', 'SSID', 'APISID', 'SAPISID',
        '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PAPISID', '__Secure-3PAPISID',
        '__Secure-1PSIDTS', '__Secure-3PSIDTS', 'SIDCC', '__Secure-1PSIDCC', '__Secure-3PSIDCC'
    ];
    const exp = Math.floor(Date.now() / 1000) + 86400 * 30;
    const cookies = cookieNames.slice(0, cookieCount).map((name, idx) => ({
        name,
        value: `${prefix}${idx}_${name}`,
        domain: '.google.com',
        path: '/',
        secure: true,
        httpOnly: true,
        expires: exp
    }));
    const historicalDomains = [
        'https://accounts.google.com',
        'https://mail.google.com',
        'https://myaccount.google.com',
        'https://www.youtube.com',
        'https://studio.youtube.com',
        'https://drive.google.com',
        'https://console.cloud.google.com',
        'https://play.google.com'
    ];
    const origins = Array.from({ length: originCount }, (_, i) => {
        const base = historicalDomains[i % historicalDomains.length];
        const origin = i < historicalDomains.length ? base : `https://sub${i}.accounts.google.com`;
        return {
            origin,
            localStorage: [
                { name: 'hist_token', value: `${prefix}TOK_${i}` },
                { name: 'oauth_chooser', value: `acct_${i}` }
            ]
        };
    });
    return { cookies, origins };
}

function makeSampleProfileSpec(deviceId, proxyServer = 'socks5://198.51.100.25:1080') {
    return buildProfileSpecV2({
        id: deviceId,
        title: deviceId,
        os: 'windows',
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        camoufoxRelease: '146.0.1-beta.24',
        firefoxMajor: 146,
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0',
        hardwareProfile: { model: 'Dell XPS 16 9640', cores: 16, ramGb: 32, storageGb: 1024 },
        screen: { width: 1366, height: 768, devicePixelRatio: 1 },
        window: [1366, 768],
        seeds: { canvas: 334455, audio: 334566, webgl: 334677 },
        renderingPolicy: { canvasNoise: true, blockWebgpu: true },
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'America/Chicago',
        country: 'US',
        resolvedGeolocation: { latitude: 29.7604, longitude: -95.3698 },
        firefox_user_prefs: {
            ...REQUIRED_SESSION_KEEP_PREFS,
            ...REQUIRED_PROXY_HARDENING_PREFS,
            'gfx.blacklist.webgpu': 4
        },
        proxy: {
            server: proxyServer,
            username: 'scanner+SN_CHAOS',
            password: 'SYNTH_CHAOS_PROXY_SECRET_88'
        }
    });
}

// ===========================================================================
// AXIS 1: Seeded 60-Trial Non-Intrusive Checkpointing, Frozen-Tab Timeout,
//         Sibling-Tab Fallback & Zero-newPage() Blank-Window Tripwire Chaos
// ===========================================================================
test(`Chaos Axis 1 (seed=${CHAOS_SEED}): 60-trial non-intrusive checkpointing never calls newPage()/storageState(), survives hung/alert-blocked tabs within timeout, and falls back to healthy same-origin sibling tabs`, async () => {
    const rng = createSeededRng(CHAOS_SEED ^ 0x1111AAAA);
    const tmpDir = makeTempDir('cfx-axis1-ckpt-');

    for (let trial = 0; trial < 60; trial += 1) {
        const statePath = path.join(tmpDir, `storage-state-${trial}.json`);
        const initial = makeHistoricalStorageState({
            cookieCount: rng.int(8, 14),
            originCount: 25,
            prefix: `T${trial}_`
        });
        // Add an origin that will be cleared in an open tab on odd trials
        initial.origins.push({
            origin: 'https://clearme.example.test',
            localStorage: [{ name: 'stale_key', value: 'must_be_deleted_when_cleared' }]
        });
        fs.writeFileSync(statePath, JSON.stringify(initial, null, 2), { mode: 0o600 });

        let forbiddenCalls = 0;
        const tabMode = trial % 4;
        // Build multi-tab array on https://claude.ai + optional cleared tab + about:blank tab
        const pages = [];

        if (tabMode === 0) {
            // Tab 1 hangs forever (simulating window.alert() / synchronous JS freeze), Tab 2 is healthy!
            pages.push({
                isClosed: () => false,
                url: () => 'https://claude.ai/frozen-modal',
                evaluate: () => new Promise(() => {}) // NEVER resolves
            });
        } else if (tabMode === 1) {
            // Tab 1 throws Execution context destroyed (mid-navigation), Tab 2 is healthy!
            pages.push({
                isClosed: () => false,
                url: () => 'https://claude.ai/navigating',
                evaluate: async () => { throw new Error('Execution context was destroyed, most likely because of a navigation'); }
            });
        } else if (tabMode === 2) {
            // Closed tab + about:blank tab before healthy tab
            pages.push({
                isClosed: () => true,
                url: () => 'https://claude.ai/closed',
                evaluate: async () => { throw new Error('must not evaluate closed tab'); }
            });
            pages.push({
                isClosed: () => false,
                url: () => 'about:blank',
                evaluate: async () => { throw new Error('must not evaluate about:blank'); }
            });
        }

        let healthyTabEvalCount = 0;
        pages.push({
            isClosed: () => false,
            url: () => 'https://claude.ai/settings/billing',
            evaluate: async () => {
                healthyTabEvalCount += 1;
                return [
                    { name: 'claude_draft_cardholder', value: `KangShifu_${trial}` },
                    { name: 'session_step', value: String(trial) }
                ];
            }
        });
        // Second healthy sibling tab on SAME origin: must be skipped once first healthy tab succeeds!
        pages.push({
            isClosed: () => false,
            url: () => 'https://claude.ai/new',
            evaluate: async () => {
                healthyTabEvalCount += 1;
                return [{ name: 'duplicate_eval', value: 'should_not_run' }];
            }
        });

        const clearTabEmpty = trial % 2 === 1;
        pages.push({
            isClosed: () => false,
            url: () => 'https://clearme.example.test/logout',
            evaluate: async () => (clearTabEmpty ? [] : [{ name: 'kept_key', value: 'v1' }])
        });

        const liveCookies = [
            ...initial.cookies,
            {
                name: 'sessionKey',
                value: `sk-ant-sid01-chaos-${trial}`,
                domain: '.claude.ai',
                path: '/',
                secure: true,
                httpOnly: true,
                expires: Math.floor(Date.now() / 1000) + 3600
            }
        ];

        const mockContext = {
            isClosed: () => false,
            cookies: async () => liveCookies,
            pages: () => pages,
            newPage: async () => {
                forbiddenCalls += 1;
                throw new Error('CHAOS_FORBIDDEN_BLANK_WINDOW_POP: context.newPage() must NEVER be called during checkpoint');
            },
            storageState: async () => {
                forbiddenCalls += 1;
                throw new Error('CHAOS_FORBIDDEN_STORAGE_STATE_POP: context.storageState() must NEVER be called during checkpoint');
            }
        };

        const t0 = Date.now();
        const snap = await captureVaultContextFallbackState(
            { context: mockContext, storageStatePath: statePath },
            statePath,
            { evalTimeoutMs: 55 }
        );
        const elapsedMs = Date.now() - t0;

        assert.equal(forbiddenCalls, 0, `Trial ${trial}: newPage/storageState must NEVER be called`);
        assert.ok(elapsedMs < 600, `Trial ${trial}: hung tab must time out quickly (took ${elapsedMs}ms)`);
        assert.ok(snap, `Trial ${trial}: snapshot must succeed`);
        assert.equal(healthyTabEvalCount, 1, `Trial ${trial}: must evaluate healthy claude.ai tab exactly once (falling back past hung/broken tab and skipping redundant sibling)`);
        assert.equal(snap.cookies.length, liveCookies.length);

        const byOrigin = new Map(snap.origins.map((o) => [o.origin, o.localStorage]));
        assert.deepEqual(byOrigin.get('https://claude.ai'), [
            { name: 'claude_draft_cardholder', value: `KangShifu_${trial}` },
            { name: 'session_step', value: String(trial) }
        ]);
        // All 25 unopened historical Google origins MUST remain 100% intact without ever opening a tab for them!
        for (let i = 0; i < 25; i += 1) {
            const histOrigin = initial.origins[i].origin;
            assert.deepEqual(
                byOrigin.get(histOrigin),
                initial.origins[i].localStorage,
                `Trial ${trial}: unopened historical origin ${histOrigin} must be preserved without newPage()`
            );
        }
        if (clearTabEmpty) {
            assert.equal(byOrigin.has('https://clearme.example.test'), false, 'Cleared open-tab localStorage must remove origin');
        } else {
            assert.deepEqual(byOrigin.get('https://clearme.example.test'), [{ name: 'kept_key', value: 'v1' }]);
        }
    }

    // Also test client.js persistentContext saveProfileStorageState against a hung tab + tripwire newPage/storageState
    const profId = 'acct-axis1-client-persist';
    const profilesDir = path.join(tmpDir, 'client-profiles');
    const profDir = path.join(profilesDir, profId);
    fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
        path.join(profDir, 'profile.json'),
        JSON.stringify({ id: profId, title: profId, os: 'windows', _storageGeneration: crypto.randomUUID() }, null, 2),
        { mode: 0o600 }
    );
    const clientStatePath = path.join(profDir, 'storage-state.json');
    const seededHist = makeHistoricalStorageState({ cookieCount: 6, originCount: 10, prefix: 'CLIENT_' });
    fs.writeFileSync(clientStatePath, JSON.stringify(seededHist, null, 2), { mode: 0o600 });

    let clientForbiddenPops = 0;
    camoufoxClient.setCamoufoxModule({
        AsyncCamoufox: async (launchOpts) => {
            assert.equal(launchOpts.persistent_context, true);
            const emitter = new EventEmitter();
            let closed = false;
            const seedPage = Object.assign(new EventEmitter(), {
                isClosed: () => closed,
                url: () => 'https://claude.ai/billing',
                route: async () => {},
                unroute: async () => {},
                goto: async () => {},
                evaluate: async () => [{ name: 'client_persist_ok', value: '1' }],
                close: async () => { closed = true; }
            });
            const brokenSibling = Object.assign(new EventEmitter(), {
                isClosed: () => closed,
                url: () => 'https://broken.example.test/nav',
                evaluate: async () => { throw new Error('Execution context destroyed'); }
            });
            return Object.assign(emitter, {
                pages: () => [brokenSibling, seedPage],
                isClosed: () => closed,
                addInitScript: async () => {},
                clearCookies: async () => {},
                addCookies: async () => {},
                cookies: async () => [
                    ...seededHist.cookies,
                    { name: 'CFX_LIVE', value: 'ok', domain: '.claude.ai', path: '/' }
                ],
                newPage: async () => {
                    clientForbiddenPops += 1;
                    throw new Error('FORBIDDEN_CLIENT_NEWPAGE');
                },
                storageState: async () => {
                    clientForbiddenPops += 1;
                    throw new Error('FORBIDDEN_CLIENT_STORAGESTATE');
                },
                close: async () => {
                    closed = true;
                    emitter.emit('close');
                }
            });
        }
    });

    try {
        const mgr = new CamoufoxProfile(profId, {
            profilesDir,
            os: 'windows',
            headless: false,
            geoip: false,
            persistentContext: true,
            userDataDir: path.join(tmpDir, 'browser-data'),
            recoverUnconfirmedExit: true
        });
        await mgr.start();
        for (let k = 0; k < 5; k += 1) {
            await mgr.saveStorageState();
        }
        await mgr.stop();
        assert.equal(clientForbiddenPops, 0, 'persistentContext saveStorageState + stop must call newPage/storageState 0 times');
        const finalOnDisk = JSON.parse(fs.readFileSync(clientStatePath, 'utf8'));
        assert.equal(finalOnDisk.cookies.some((c) => c.name === 'CFX_LIVE'), true);
        assert.equal(finalOnDisk.origins.some((o) => o.origin === 'https://accounts.google.com'), true);
        assert.equal(finalOnDisk.origins.some((o) => o.origin === 'https://claude.ai'), true);
    } finally {
        camoufoxClient.setCamoufoxModule();
    }
});

// ===========================================================================
// AXIS 2: Real Xvfb + Real Camoufox + Real X11 XQueryTree Top-Level Window
//         Monitor + Authenticated SOCKS5 + Typing Focus + OAuth Tab Diversion
// ===========================================================================
function findXvfbBinary() {
    const res = spawnSync('which', ['Xvfb'], { encoding: 'utf8' });
    return res.status === 0 ? res.stdout.trim() : '';
}

function createRfc1929Socks5Server({ expectedUser, expectedPass, localHttpPort = 0 }) {
    const stats = { connections: 0, authOk: 0, authRejected: 0, noAuthRejected: 0, tunnels: 0 };
    const sockets = new Set();

    const server = net.createServer((clientSock) => {
        stats.connections += 1;
        sockets.add(clientSock);
        clientSock.on('close', () => sockets.delete(clientSock));
        clientSock.on('error', () => {});

        let stage = 'greeting';
        let buf = Buffer.alloc(0);
        let upstream = null;

        clientSock.on('data', (chunk) => {
            if (stage === 'tunnel') {
                upstream?.write(chunk);
                return;
            }
            buf = Buffer.concat([buf, chunk]);

            while (buf.length > 0) {
                if (stage === 'greeting') {
                    if (buf.length < 2) return;
                    const ver = buf[0];
                    const nmethods = buf[1];
                    if (ver !== 0x05 || buf.length < 2 + nmethods) return;
                    const methods = buf.subarray(2, 2 + nmethods);
                    buf = buf.subarray(2 + nmethods);
                    if (!methods.includes(0x02)) {
                        stats.noAuthRejected += 1;
                        clientSock.end(Buffer.from([0x05, 0xff]));
                        return;
                    }
                    stage = 'auth';
                    clientSock.write(Buffer.from([0x05, 0x02]));
                } else if (stage === 'auth') {
                    if (buf.length < 2) return;
                    const ulen = buf[1];
                    if (buf.length < 3 + ulen) return;
                    const plen = buf[2 + ulen];
                    if (buf.length < 3 + ulen + plen) return;
                    const user = buf.subarray(2, 2 + ulen).toString('utf8');
                    const pass = buf.subarray(3 + ulen, 3 + ulen + plen).toString('utf8');
                    buf = buf.subarray(3 + ulen + plen);
                    if (user === expectedUser && pass === expectedPass) {
                        stats.authOk += 1;
                        stage = 'request';
                        clientSock.write(Buffer.from([0x01, 0x00]));
                    } else {
                        stats.authRejected += 1;
                        clientSock.end(Buffer.from([0x01, 0x01]));
                        return;
                    }
                } else if (stage === 'request') {
                    if (buf.length < 4) return;
                    const cmd = buf[1];
                    const atyp = buf[3];
                    let host = '';
                    let offset = 4;
                    if (atyp === 0x01) {
                        if (buf.length < 10) return;
                        host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
                        offset = 8;
                    } else if (atyp === 0x03) {
                        if (buf.length < 5) return;
                        const dlen = buf[4];
                        if (buf.length < 5 + dlen + 2) return;
                        host = buf.subarray(5, 5 + dlen).toString('utf8');
                        offset = 5 + dlen;
                    } else {
                        clientSock.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                        return;
                    }
                    const port = buf.readUInt16BE(offset);
                    buf = buf.subarray(offset + 2);
                    if (cmd !== 0x01) {
                        clientSock.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                        return;
                    }
                    // Route standard port-80 *.chaos-vault.example synthetic test domain to our loopback HTTP test server
                    // so Ziniao intranet/non-standard-port probe guards remain active and unbypassed!
                    const isChaosDomain = host.endsWith('.chaos-vault.example');
                    const connectHost = isChaosDomain ? '127.0.0.1' : host;
                    const connectPort = isChaosDomain && localHttpPort > 0 ? localHttpPort : port;
                    stage = 'connecting';
                    upstream = net.connect(connectPort, connectHost, () => {
                        stats.tunnels += 1;
                        sockets.add(upstream);
                        clientSock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                        stage = 'tunnel';
                        if (buf.length > 0) {
                            upstream.write(buf);
                            buf = Buffer.alloc(0);
                        }
                        upstream.on('data', (d) => clientSock.write(d));
                        upstream.on('end', () => clientSock.end());
                        upstream.on('close', () => {
                            sockets.delete(upstream);
                            clientSock.destroy();
                        });
                    });
                    upstream.on('error', () => {
                        clientSock.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                    });
                    return;
                } else {
                    return;
                }
            }
        });
    });

    return {
        stats,
        async listen() {
            await new Promise((r) => server.listen(0, '127.0.0.1', r));
            return server.address().port;
        },
        async close() {
            for (const s of sockets) {
                try { s.destroy(); } catch {}
            }
            await new Promise((r) => server.close(() => r()));
        }
    };
}

function countX11VisibleTopLevelBrowserWindows(display) {
    // Uses ctypes against libX11.so.6 directly to count visible mapped top-level browser windows (>= 200x200)
    const pyScript = `
import ctypes
x11 = ctypes.cdll.LoadLibrary("libX11.so.6")
class XWindowAttributes(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_int), ("y", ctypes.c_int),
        ("width", ctypes.c_int), ("height", ctypes.c_int),
        ("border_width", ctypes.c_int), ("depth", ctypes.c_int),
        ("visual", ctypes.c_void_p), ("root", ctypes.c_ulong),
        ("c_class", ctypes.c_int), ("bit_gravity", ctypes.c_int),
        ("win_gravity", ctypes.c_int), ("backing_store", ctypes.c_int),
        ("backing_planes", ctypes.c_ulong), ("backing_pixel", ctypes.c_ulong),
        ("save_under", ctypes.c_int), ("colormap", ctypes.c_ulong),
        ("map_installed", ctypes.c_int), ("map_state", ctypes.c_int),
        ("all_event_masks", ctypes.c_long), ("your_event_mask", ctypes.c_long),
        ("do_not_propagate_mask", ctypes.c_long), ("override_redirect", ctypes.c_int),
        ("screen", ctypes.c_void_p)
    ]
x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
x11.XOpenDisplay.restype = ctypes.c_void_p
dpy = x11.XOpenDisplay(${JSON.stringify(display)}.encode())
if not dpy:
    print("0")
    raise SystemExit(0)
root = x11.XDefaultRootWindow(ctypes.c_void_p(dpy))
root_ret = ctypes.c_ulong()
parent_ret = ctypes.c_ulong()
children_ptr = ctypes.POINTER(ctypes.c_ulong)()
nchildren = ctypes.c_uint()
cnt = 0
if x11.XQueryTree(ctypes.c_void_p(dpy), ctypes.c_ulong(root), ctypes.byref(root_ret), ctypes.byref(parent_ret), ctypes.byref(children_ptr), ctypes.byref(nchildren)) != 0:
    for i in range(nchildren.value):
        w = children_ptr[i]
        attr = XWindowAttributes()
        if x11.XGetWindowAttributes(ctypes.c_void_p(dpy), ctypes.c_ulong(w), ctypes.byref(attr)) != 0:
            # IsViewable == 2, non-override-redirect top-level browser frame >= 200x200
            if attr.map_state == 2 and attr.override_redirect == 0 and attr.width >= 200 and attr.height >= 200:
                cnt += 1
    if children_ptr:
        x11.XFree(children_ptr)
x11.XCloseDisplay(ctypes.c_void_p(dpy))
print(cnt)
`;
    const res = spawnSync('python3', ['-c', pyScript], { encoding: 'utf8', timeout: 5000 });
    if (res.status !== 0) {
        throw new Error(`XQueryTree probe failed: ${res.stderr || res.stdout}`);
    }
    return Number.parseInt(res.stdout.trim(), 10) || 0;
}

test('Chaos Axis 2: Real Xvfb + Real Camoufox + Real X11 XQueryTree window count (strictly 1) + authenticated SOCKS5 + zero focus theft during typing/checkpoint storm + OAuth/3DS tab diversion + dead-lease healing', async (t) => {
    const xvfbBin = process.platform === 'linux' ? findXvfbBinary() : '';
    const isTp5OrRequired = os.hostname() === 'tp5' || process.env.CAMOUFOX_REQUIRE_XVFB === '1';
    if (!xvfbBin) {
        if (isTp5OrRequired) {
            assert.fail('Xvfb MUST be available on tp5 remote build/test host');
        }
        t.skip('Xvfb not available on non-Linux local host');
        return;
    }

    const tmpDir = makeTempDir('cfx-axis2-xvfb-');
    const profilesDir = path.join(tmpDir, 'profiles');
    const deviceId = 'acct-xvfb-singlewin';
    const profileDir = path.join(profilesDir, deviceId);
    const browserDataDir = path.join(tmpDir, 'browser-data', deviceId);
    const storageStatePath = path.join(profileDir, 'storage-state.json');
    fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(browserDataDir, { recursive: true, mode: 0o700 });

    // 1) Pre-plant an oversized maximized xulstore.json AND a real dead-PID ~native-exit-unconfirmed lock!
    fs.writeFileSync(
        path.join(browserDataDir, 'xulstore.json'),
        JSON.stringify({
            'chrome://browser/content/browser.xhtml': {
                'main-window': { screenX: '0', screenY: '0', width: '3840', height: '2160', sizemode: 'maximized' }
            }
        }),
        { mode: 0o600 }
    );

    const storageModHref = pathToFileURL(path.resolve('fingerprint/src/camoufox/profile-storage.js')).href;
    execFileSync(
        process.execPath,
        [
            '--input-type=module',
            '-e',
            `import { locateProfile, acquireProfileLease, retainProfileLeaseForNativeExit } from ${JSON.stringify(storageModHref)};
             const loc = locateProfile(${JSON.stringify(deviceId)}, ${JSON.stringify(profilesDir)}, true);
             const lease = acquireProfileLease(loc);
             retainProfileLeaseForNativeExit(lease);
             process.exit(0);`
        ],
        { stdio: 'inherit' }
    );
    const staleUnconfirmedPath = path.join(profilesDir, PROFILE_LEASE_DIRECTORY, deviceId, '~native-exit-unconfirmed');
    assert.equal(fs.existsSync(staleUnconfirmedPath), true, 'Pre-condition: ~native-exit-unconfirmed must exist on disk');

    // 2) Start real HTTP billing/OAuth/3DS web app + real RFC-1929 SOCKS5 proxy routing billing.chaos-vault.example:80 -> 127.0.0.1:webPort
    const webSockets = new Set();
    const webServer = http.createServer((req, res) => {
        const u = new URL(req.url || '/', 'http://billing.chaos-vault.example');
        if (u.pathname === '/billing') {
            res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8',
                'Set-Cookie': 'billing_sid=live_cookie_v1; Path=/'
            });
            res.end(`<!doctype html><html><head><title>Billing Form</title></head><body>
                <input id="billingCardInput" type="text" autocomplete="off" />
                <button id="btnOauth" type="button" onclick="window.open('/oauth/google', 'google_oauth', 'popup=yes,width=500,height=650')">Google OAuth</button>
                <button id="btnStripe3ds" type="button" onclick="window.open('/stripe-3ds', 'stripe_3ds', 'toolbar=0,location=0,menubar=0,width=420,height=600')">Stripe 3DS</button>
                <a id="linkTerms" href="/terms" target="_blank" rel="noopener">Terms</a>
                <script>
                    window.__blurCount = 0;
                    const inp = document.getElementById('billingCardInput');
                    inp.addEventListener('blur', () => { window.__blurCount += 1; });
                    localStorage.setItem('draft_plan', 'claude_max_20x');
                </script>
            </body></html>`);
            return;
        }
        if (u.pathname === '/oauth/google' || u.pathname === '/stripe-3ds' || u.pathname === '/terms') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(`<!doctype html><html><head><title>${u.pathname}</title></head><body data-route="${u.pathname}" data-cookie="">
                <div id="cookieEcho"></div>
                <script>document.getElementById('cookieEcho').textContent = document.cookie;</script>
            </body></html>`);
            return;
        }
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('ok');
    });
    webServer.on('connection', (s) => {
        webSockets.add(s);
        s.on('close', () => webSockets.delete(s));
    });
    await new Promise((r) => webServer.listen(0, '127.0.0.1', r));
    const webPort = webServer.address().port;

    const socksUser = 'vault_user_chaos';
    const socksPass = 'vault_pass_chaos_99';
    const socksServer = createRfc1929Socks5Server({
        expectedUser: socksUser,
        expectedPass: socksPass,
        localHttpPort: webPort
    });
    const socksPort = await socksServer.listen();

    // 3) Launch dedicated Xvfb display
    const displayNum = 140 + (process.pid % 400);
    const display = `:${displayNum}`;
    const xvfbProc = spawn(xvfbBin, [display, '-screen', '0', '1600x1000x24', '-nolisten', 'tcp'], {
        stdio: 'ignore'
    });
    await new Promise((r) => setTimeout(r, 450));

    let mgr1 = null;
    let mgr2 = null;
    try {
        // Seed 12 unopened historical Google origins so any accidental Playwright context.storageState()
        // WOULD immediately spawn a 2nd blank OS window and steal focus!
        const histState = makeHistoricalStorageState({ cookieCount: 8, originCount: 12, prefix: 'XVFB_' });
        fs.writeFileSync(storageStatePath, JSON.stringify(histState, null, 2), { mode: 0o600 });

        const spec = makeSampleProfileSpec(deviceId, `socks5://127.0.0.1:${socksPort}`);
        const { profileData, launchOptions } = buildVaultEphemeralProfileLaunchConfig({
            deviceId,
            accountId: '3c06003f-7c6e-44e7-aedf-fbfed8d717fa',
            email: 'hhwa743483@gmail.com',
            display,
            profileSpec: spec,
            proxy: {
                server: `socks5://127.0.0.1:${socksPort}`,
                username: socksUser,
                password: socksPass
            },
            profilesDir,
            profileDir,
            storageStatePath
        });
        // Disable HTTPS-First upgrade ONLY for plain-HTTP local chaos test domain
        launchOptions.firefox_user_prefs = {
            ...launchOptions.firefox_user_prefs,
            'dom.security.https_first': false,
            'dom.security.https_first_pbm': false
        };
        launchOptions.persistentContext = true;
        launchOptions.userDataDir = browserDataDir;
        launchOptions.recoverUnconfirmedExit = true;
        launchOptions.humanize = false;
        __serverTestHooks.clampVaultPersistentWindowBounds(browserDataDir, profileData);

        const clampedXul = JSON.parse(fs.readFileSync(path.join(browserDataDir, 'xulstore.json'), 'utf8'));
        const mw = clampedXul['chrome://browser/content/browser.xhtml']['main-window'];
        assert.equal(mw.sizemode, 'normal', 'Maximized xulstore frame must be clamped back to normal');
        assert.ok(Number(mw.width) <= 1366, `Clamped xulstore width (${mw.width}) must fit ProfileSpecV2 1366`);

        fs.writeFileSync(path.join(profileDir, 'profile.json'), JSON.stringify(profileData, null, 2), { mode: 0o600 });

        mgr1 = new CamoufoxProfile(deviceId, launchOptions);
        await mgr1.start();

        // Wait briefly for initial persistent profile extension warm-up
        await new Promise((r) => setTimeout(r, 1800));

        const initialPages = mgr1.context.pages();
        assert.equal(initialPages.length, 1, 'Persistent context must open with exactly 1 tab in 1 window');
        const billingPage = initialPages[0];
        await billingPage.goto('http://billing.chaos-vault.example/billing', { waitUntil: 'domcontentloaded', timeout: 20_000 });

        assert.ok(socksServer.stats.authOk > 0, 'Camoufox persistent_context MUST authenticate RFC-1929 SOCKS5 proxy');
        assert.equal(socksServer.stats.noAuthRejected, 0, 'Must not fail SOCKS5 auth');
        assert.equal(countX11VisibleTopLevelBrowserWindows(display), 1, 'Must have strictly 1 visible top-level X11 window');

        // Focus #billingCardInput and type 20 characters continuously WHILE hammering checkpointing 6 times
        // and sampling X11 top-level window count!
        await billingPage.click('#billingCardInput');
        const expectedTyped = 'KangShifu-4242-8888!';
        let maxObservedWindows = 1;
        let focusLostTicks = 0;

        const checkpointHammer = (async () => {
            for (let c = 0; c < 6; c += 1) {
                await mgr1.saveStorageState();
                await captureVaultContextFallbackState(mgr1, storageStatePath);
                const wCount = countX11VisibleTopLevelBrowserWindows(display);
                if (wCount > maxObservedWindows) maxObservedWindows = wCount;
                await new Promise((r) => setTimeout(r, 90));
            }
        })();

        for (const ch of expectedTyped) {
            const activeId = await billingPage.evaluate(() => document.activeElement?.id || '');
            if (activeId !== 'billingCardInput') focusLostTicks += 1;
            await billingPage.keyboard.type(ch);
            await new Promise((r) => setTimeout(r, 55));
        }
        await checkpointHammer;

        const typedValue = await billingPage.inputValue('#billingCardInput');
        const blurCount = await billingPage.evaluate(() => window.__blurCount || 0);

        assert.equal(maxObservedWindows, 1, 'Periodic/manual checkpointing MUST NEVER pop a 2nd X11 OS window');
        assert.equal(focusLostTicks, 0, 'Active form input MUST NEVER lose focus during background checkpoints');
        assert.equal(blurCount, 0, 'Input blur event count must remain 0 throughout checkpoint storm');
        assert.equal(typedValue, expectedTyped, 'Every keystroke during checkpoint storm must land in input');

        // 4) Trigger OAuth popup (width=500,height=650), Stripe 3DS popup (width=420,height=600), and target="_blank" link!
        const openNewTabVia = async (selector) => {
            const pPromise = mgr1.context.waitForEvent('page', { timeout: 15_000 });
            await billingPage.click(selector);
            const newPg = await pPromise;
            await newPg.waitForLoadState('domcontentloaded', { timeout: 15_000 });
            return newPg;
        };

        const oauthTab = await openNewTabVia('#btnOauth');
        const stripeTab = await openNewTabVia('#btnStripe3ds');
        const termsTab = await openNewTabVia('#linkTerms');

        await new Promise((r) => setTimeout(r, 250));
        const winsAfterPopups = countX11VisibleTopLevelBrowserWindows(display);
        assert.equal(winsAfterPopups, 1, 'OAuth popup, Stripe 3DS popup, and target=_blank MUST all open as tabs in the SINGLE X11 window');
        assert.equal(mgr1.context.pages().length, 4, 'All 4 tabs must live inside the single default persistent context');

        // Verify all diverted tabs share userContextId=0 session cookies!
        for (const tab of [oauthTab, stripeTab, termsTab]) {
            const cookieEcho = await tab.textContent('#cookieEcho');
            assert.match(String(cookieEcho || ''), /billing_sid=live_cookie_v1/, 'Diverted tab must share cookies in userContextId=0');
        }

        // 5) Graceful stop + immediate relaunch verification (zero ~native-exit-unconfirmed!)
        await mgr1.stop();
        mgr1 = null;
        assert.equal(fs.existsSync(staleUnconfirmedPath), false, 'Clean persistent stop must leave zero ~native-exit-unconfirmed marker');

        const savedDisk = JSON.parse(fs.readFileSync(storageStatePath, 'utf8'));
        assert.equal(savedDisk.cookies.some((c) => c.name === 'billing_sid'), true);
        assert.equal(savedDisk.origins.some((o) => o.origin === 'https://accounts.google.com'), true);
        assert.equal(savedDisk.origins.some((o) => o.origin === 'http://billing.chaos-vault.example'), true);

        mgr2 = new CamoufoxProfile(deviceId, launchOptions);
        await mgr2.start();
        assert.equal(countX11VisibleTopLevelBrowserWindows(display), 1, 'Immediate relaunch must open cleanly in 1 window');
        await mgr2.stop();
        mgr2 = null;
    } finally {
        if (mgr1) await mgr1.stop().catch(() => {});
        if (mgr2) await mgr2.stop().catch(() => {});
        try { xvfbProc.kill('SIGTERM'); } catch {}
        for (const s of webSockets) {
            try { s.destroy(); } catch {}
        }
        await new Promise((r) => webServer.close(() => r()));
        await socksServer.close();
    }
});

// ===========================================================================
// AXIS 3: End-to-End handleRpc('cloud_vault_local_*') + Real createCloudGateway
//         + Concurrent Double-Click Storm + macOS Red-Button Zero-Pages Close
//         + Gateway 503 Pending-Queue Recovery
// ===========================================================================
function createMinimalVaultPgSim() {
    const ALL_TABLES = [
        'vault.accounts', 'vault.account_credentials', 'vault.account_oauth_tokens',
        'vault.devices', 'vault.device_snapshots', 'vault.account_events',
        'vault.phone_usage_events', 'vault.account_leases', 'vault.resource_leases',
        'vault.machine_tokens', 'vault.audit_logs', 'vault.account_grants',
        'vault.cloud_stream_sessions'
    ];
    const state = {
        tables: new Set(ALL_TABLES),
        accounts: [],
        account_credentials: [],
        account_oauth_tokens: [],
        devices: [],
        device_snapshots: [],
        account_leases: [],
        resource_leases: [],
        audit_logs: [],
        account_grants: [],
        cloud_stream_sessions: [],
        seq: { audit: 1 }
    };
    let txChain = Promise.resolve();

    async function execSql(rawSql, params = []) {
        const norm = String(rawSql || '').replace(/\s+/g, ' ').trim();
        if (norm === 'BEGIN' || norm === 'COMMIT' || norm === 'ROLLBACK') return { rows: [] };
        if (norm === 'SELECT NOW() AS db_now') return { rows: [{ db_now: new Date() }] };
        if (norm.includes('to_regclass(') && norm.includes('AS v1_ready')) {
            return { rows: [{ v1_ready: true, v2_ready: true, v3_ready: true, v4_ready: true }] };
        }
        if ((norm.startsWith('SELECT 1 FROM vault.') || norm.startsWith('SELECT proxy_override_meta_json FROM vault.account_grants')) && norm.endsWith('LIMIT 0')) {
            return { rows: [] };
        }
        if (norm.includes('CREATE SCHEMA') || norm.includes('CREATE TABLE') || norm.includes('ALTER TABLE')) {
            return { rows: [] };
        }
        if (norm.startsWith('INSERT INTO vault.audit_logs')) {
            const row = { id: state.seq.audit++, action: params[0], actor: params[1], account_id: params[5], ok: Boolean(params[8]), created_at: new Date().toISOString() };
            state.audit_logs.push(row);
            return { rows: [row] };
        }
        if (norm.startsWith('INSERT INTO vault.accounts (')) {
            const [id, email, acctId, stage, lastEvent, nowIso] = params;
            const row = {
                id, email, acct_id: acctId, stage, last_event: lastEvent,
                gmail_ok: true, primary_device_id: null,
                exit_sn: null, exit_ip: null, exit_org: null, exit_city: null, exit_country: null, exit_carrier: null,
                validation_required: false, risk_flags: [], row_version: 1, created_at: nowIso, updated_at: nowIso
            };
            state.accounts.push(row);
            return { rows: [structuredClone(row)] };
        }
        if (norm.startsWith('UPDATE vault.accounts SET stage = $2,')) {
            const row = state.accounts.find((a) => a.id === params[0]);
            if (row) {
                row.stage = params[1];
                row.last_event = params[2];
                row.gmail_ok = params[3];
                row.primary_device_id = params[4];
                row.exit_sn = params[5];
                row.exit_ip = params[6];
                row.exit_country = params[9];
                row.updated_at = params[27];
            }
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.accounts SET primary_device_id = COALESCE(')) {
            const row = state.accounts.find((a) => a.id === params[0]);
            if (row && !row.primary_device_id) row.primary_device_id = params[1];
            return { rows: [] };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE id = $1::uuid')) {
            const row = state.accounts.find((a) => a.id === params[0]);
            return { rows: row ? [structuredClone(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE lower(email) = $1')) {
            const row = state.accounts.find((a) => a.email.toLowerCase() === params[0]);
            return { rows: row ? [structuredClone(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE acct_id = $1 OR lower(email) = $2')) {
            const row = state.accounts.find((a) => a.acct_id === params[0] || a.email.toLowerCase() === params[1]);
            return { rows: row ? [structuredClone(row)] : [] };
        }
        if (norm.includes('FROM vault.accounts a LEFT JOIN vault.account_oauth_tokens ot')) {
            let rows = state.accounts.map((a) => {
                const dev = state.devices.find((d) => d.device_id === a.primary_device_id || d.account_id === a.id) || null;
                const ls = dev?.latest_snapshot_id ? state.device_snapshots.find((s) => s.id === dev.latest_snapshot_id) : null;
                const gs = dev?.good_snapshot_id ? state.device_snapshots.find((s) => s.id === dev.good_snapshot_id) : null;
                const lease = state.account_leases.find((l) => l.account_id === a.id) || null;
                return {
                    ...structuredClone(a),
                    has_password: false, has_2fa: false, has_rt: false,
                    effective_device_id: dev?.device_id ?? null,
                    device_model: dev?.device_model ?? null,
                    latest_snapshot_id: dev?.latest_snapshot_id ?? null,
                    good_snapshot_id: dev?.good_snapshot_id ?? null,
                    latest_login_cookie_count: ls ? ls.login_cookie_count : null,
                    good_login_cookie_count: gs ? gs.login_cookie_count : null,
                    lease_status: lease?.status ?? null,
                    lease_holder_machine_id: lease?.holder_machine_id ?? null,
                    lease_holder_hostname: lease?.holder_hostname ?? null,
                    lease_holder_pid: lease?.holder_pid ?? null,
                    lease_holder_actor: lease?.holder_actor ?? null,
                    lease_expires_at: lease?.expires_at ?? null,
                    lease_fencing_token: lease?.fencing_token ?? null
                };
            });
            if (norm.includes('WHERE a.id = $1::uuid')) rows = rows.filter((r) => r.id === params[0]);
            return { rows };
        }
        if (norm.startsWith('SELECT device_id') && norm.includes('FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [{ device_id: row.device_id, account_id: row.account_id }] : [] };
        }
        if (norm.startsWith('SELECT account_id FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [{ account_id: row.account_id }] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [structuredClone(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE account_id = $1::uuid')) {
            const row = state.devices.find((d) => d.account_id === params[0]);
            return { rows: row ? [structuredClone(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.devices (')) {
            state.devices.push({
                device_id: params[0], account_id: params[1], storage_mode: params[2],
                device_model: params[3], os: params[4], resolved_locale: params[5], resolved_timezone: params[6],
                exit_sn_origin: params[7], camoufox_version: params[8],
                profile_spec_enc: Buffer.from(params[9]), iv: Buffer.from(params[10]),
                auth_tag: Buffer.from(params[11]), wrapped_dek: Buffer.from(params[12]),
                kek_version: Number(params[13]), spec_sha256: params[14], spec_version: 1,
                identity_sha256: params[16] || null,
                spec_schema_version: params[17] !== undefined ? Number(params[17]) : 1,
                latest_snapshot_id: null, good_snapshot_id: null, created_at: params[15], updated_at: params[15]
            });
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.devices SET account_id = COALESCE')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            if (row) {
                row.account_id = row.account_id ?? params[1];
                row.storage_mode = params[2];
                row.device_model = params[3] ?? row.device_model;
                row.os = params[4] ?? row.os;
                row.resolved_locale = params[5] ?? row.resolved_locale;
                row.resolved_timezone = params[6] ?? row.resolved_timezone;
                row.exit_sn_origin = params[7] ?? row.exit_sn_origin;
                row.camoufox_version = params[8] ?? row.camoufox_version;
                row.profile_spec_enc = Buffer.from(params[9]);
                row.iv = Buffer.from(params[10]);
                row.auth_tag = Buffer.from(params[11]);
                row.wrapped_dek = Buffer.from(params[12]);
                row.kek_version = Number(params[13]);
                row.spec_sha256 = params[14];
                row.spec_version = Number(row.spec_version || 1) + 1;
                row.updated_at = params[15];
                if (params[16]) row.identity_sha256 = params[16];
                if (params[17] !== undefined) row.spec_schema_version = Number(params[17]);
            }
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.devices SET latest_snapshot_id =')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            if (row) {
                row.latest_snapshot_id = params[1];
                row.good_snapshot_id = params[2];
                row.updated_at = params[3];
                if (params[4]) row.identity_sha256 = params[4];
                if (params[5]) row.camoufox_version = params[5];
            }
            return { rows: [] };
        }
        if (norm.includes('MAX(revision), 0) AS max_rev FROM vault.device_snapshots WHERE device_id = $1')) {
            const maxRev = state.device_snapshots
                .filter((s) => s.device_id === params[0])
                .reduce((m, s) => Math.max(m, Number(s.revision || 0)), 0);
            return { rows: [{ max_rev: maxRev }] };
        }
        if (norm.startsWith('SELECT id, content_sha256, login_cookie_count FROM vault.device_snapshots WHERE id = $1::uuid')) {
            const row = state.device_snapshots.find((s) => s.id === params[0]);
            return {
                rows: row ? [{ id: row.id, content_sha256: row.content_sha256, login_cookie_count: row.login_cookie_count }] : []
            };
        }
        if (norm.startsWith('SELECT * FROM vault.device_snapshots WHERE id = $1::uuid')) {
            const row = state.device_snapshots.find((s) => s.id === params[0]);
            return { rows: row ? [structuredClone(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.device_snapshots (')) {
            state.device_snapshots.push({
                id: params[0], device_id: params[1], revision: Number(params[2]), snapshot_kind: params[3],
                blob_key: params[4], content_sha256: params[5], raw_bytes: Number(params[6]),
                cipher_bytes: Number(params[7]), wrapped_dek: Buffer.from(params[8]),
                iv: Buffer.from(params[9]), auth_tag: Buffer.from(params[10]), kek_version: Number(params[11]),
                total_cookie_count: Number(params[12]), login_cookie_count: Number(params[13]),
                uploaded_by_machine_id: params[14], lease_fencing_token: params[15], created_at: params[16]
            });
            return { rows: [] };
        }
        if (norm.includes('FROM vault.device_snapshots WHERE device_id = $1')) {
            return { rows: [] };
        }
        if (norm.startsWith('INSERT INTO vault.account_events')) {
            return { rows: [] };
        }
        if (norm.startsWith('SELECT * FROM vault.account_leases WHERE account_id = $1::uuid')) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            return { rows: row ? [structuredClone(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.account_leases (')) {
            if (norm.includes("'force_released'")) {
                const [accountId, deviceId, nextFencing, actor, nowIso] = params;
                const existing = state.account_leases.find((l) => l.account_id === accountId);
                const row = existing || { account_id: accountId, device_id: deviceId };
                row.status = 'force_released';
                row.fencing_token = Number(nextFencing);
                row.lease_token_hash = null;
                row.holder_actor = actor;
                row.released_at = nowIso;
                row.expires_at = nowIso;
                if (!existing) state.account_leases.push(row);
                return { rows: [] };
            }
            const [accountId, deviceId, tokenHash, fencingToken, machineId, hostname, pid, actor, nowIso, expiresIso, uncleanFlag] = params;
            const existing = state.account_leases.find((l) => l.account_id === accountId);
            const next = {
                account_id: accountId, device_id: deviceId, lease_token_hash: tokenHash,
                fencing_token: Number(fencingToken), holder_machine_id: machineId, holder_hostname: hostname,
                holder_pid: pid, holder_actor: actor, status: 'active', acquired_at: nowIso,
                last_heartbeat_at: nowIso, expires_at: expiresIso, released_at: null, unclean_exit_flag: Boolean(uncleanFlag)
            };
            if (existing) Object.assign(existing, next);
            else state.account_leases.push(next);
            return { rows: [] };
        }
        if (norm.startsWith("UPDATE vault.account_leases SET status = 'released'")) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            if (row) {
                row.status = 'released';
                row.lease_token_hash = null;
                row.released_at = params[1];
            }
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.account_leases SET last_heartbeat_at =')) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            if (row) {
                row.last_heartbeat_at = params[1];
                row.expires_at = params[2];
            }
            return { rows: [] };
        }
        if (norm.startsWith('INSERT INTO vault.resource_leases (')) {
            const [key, tokenHash, machineId, hostname, pid, actor, metaJson, nowOrTtl, maybeExpires] = params;
            const usingDbClock = norm.includes('make_interval');
            const nowMs = usingDbClock ? Date.now() : Date.parse(nowOrTtl);
            const expiresIso = usingDbClock ? new Date(nowMs + Number(nowOrTtl) * 1000).toISOString() : maybeExpires;
            const existing = state.resource_leases.find((r) => r.resource_key === key);
            if (existing && Date.parse(existing.expires_at) > nowMs) return { rows: [] };
            const row = existing || { resource_key: key, fencing_token: 0 };
            row.lease_token_hash = tokenHash;
            row.fencing_token += 1;
            row.holder_machine_id = machineId;
            row.holder_hostname = hostname;
            row.holder_pid = pid;
            row.holder_actor = actor;
            row.meta_json = typeof metaJson === 'string' ? JSON.parse(metaJson) : (metaJson || {});
            row.expires_at = expiresIso;
            if (!existing) state.resource_leases.push(row);
            return { rows: [{ resource_key: row.resource_key, fencing_token: row.fencing_token, expires_at: row.expires_at, holder_machine_id: row.holder_machine_id }] };
        }
        if (norm.startsWith('SELECT * FROM vault.resource_leases WHERE resource_key = $1')) {
            const found = state.resource_leases.find((r) => r.resource_key === params[0]);
            return { rows: found ? [structuredClone(found)] : [] };
        }
        if (norm.startsWith('UPDATE vault.resource_leases SET lease_token_hash = $5')) {
            const [key, tokenHash, , , scrubbedHash, pastIso] = params;
            const row = state.resource_leases.find((r) => r.resource_key === key && r.lease_token_hash === tokenHash);
            if (!row) return { rows: [] };
            row.lease_token_hash = scrubbedHash;
            row.expires_at = pastIso || new Date(0).toISOString();
            return { rows: [{ resource_key: row.resource_key }] };
        }
        if (norm.startsWith('SELECT * FROM vault.account_grants WHERE id = $1::uuid')) {
            const mustBeActive = norm.includes('revoked_at IS NULL');
            const row = state.account_grants.find((g) => g.id === params[0] && (!mustBeActive || g.revoked_at === null));
            return { rows: row ? [structuredClone(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.account_grants WHERE user_id = $1 AND account_id = $2::uuid')) {
            const row = state.account_grants.find((g) => g.user_id === params[0] && g.account_id === params[1] && g.revoked_at === null);
            return { rows: row ? [structuredClone(row)] : [] };
        }
        if (norm.startsWith('UPDATE vault.account_grants SET username_snapshot = $2,')) {
            const row = state.account_grants.find((g) => g.id === params[0]);
            if (!row) return { rows: [] };
            row.username_snapshot = params[1];
            row.perms = Array.isArray(params[2]) ? [...params[2]] : [];
            row.execution_mode = params[3];
            row.max_session_minutes = Number(params[4]);
            row.expires_at = params[5];
            row.note = params[6];
            row.granted_by = params[7];
            row.updated_at = params[8];
            if (params.length >= 10) row.allow_proxy_geo_mismatch = Boolean(params[9]);
            return { rows: [structuredClone(row)] };
        }
        if (norm.startsWith('INSERT INTO vault.account_grants (')) {
            const [
                id, userId, usernameSnapshot, accountId, perms, executionMode,
                maxSessionMinutes, expiresAt, grantedBy, note, nowIso, allowProxyGeoMismatch
            ] = params;
            const row = {
                id, user_id: userId, username_snapshot: usernameSnapshot, account_id: accountId,
                perms: Array.isArray(perms) ? [...perms] : [], execution_mode: executionMode,
                max_session_minutes: Number(maxSessionMinutes), expires_at: expiresAt,
                revoked_at: null, revoked_by: null, granted_by: grantedBy, note,
                allow_proxy_geo_mismatch: Boolean(allowProxyGeoMismatch),
                proxy_override_enc: null, proxy_override_meta_json: null,
                proxy_override_kek_version: null, proxy_override_updated_at: null, proxy_override_updated_by: null,
                created_at: nowIso, updated_at: nowIso
            };
            state.account_grants.push(row);
            return { rows: [structuredClone(row)] };
        }
        if (norm.includes('FROM vault.account_grants g JOIN vault.accounts a ON a.id = g.account_id')) {
            if (norm.includes('LEFT JOIN LATERAL (')) {
                const [userId, nowIso] = params;
                const nowMs = Date.parse(nowIso);
                const matching = state.account_grants
                    .filter((g) => g.user_id === userId && g.revoked_at === null && (!g.expires_at || Date.parse(g.expires_at) > nowMs))
                    .map((g) => {
                        const a = state.accounts.find((x) => x.id === g.account_id);
                        if (!a) return null;
                        const d = state.devices.find((dev) => dev.device_id === a.primary_device_id || dev.account_id === a.id) || null;
                        const l = state.account_leases.find((lease) => lease.account_id === a.id) || null;
                        return {
                            grant_id: g.id, account_id: g.account_id, perms: structuredClone(g.perms),
                            execution_mode: g.execution_mode, max_session_minutes: g.max_session_minutes,
                            grant_expires_at: g.expires_at, grant_note: g.note,
                            ...structuredClone(a),
                            device_id: d?.device_id ?? null, os: d?.os ?? null, device_model: d?.device_model ?? null,
                            resolved_locale: d?.resolved_locale ?? null, resolved_timezone: d?.resolved_timezone ?? null,
                            lease_status: l?.status ?? null, lease_expires_at: l?.expires_at ?? null,
                            stream_session_id: null, stream_user_id: null, stream_display_num: null, stream_status: null, stream_started_at: null
                        };
                    })
                    .filter(Boolean);
                return { rows: matching };
            }
            const rows = state.account_grants.map((g) => {
                const a = state.accounts.find((x) => x.id === g.account_id);
                return a ? { ...structuredClone(g), email: a.email, acct_id: a.acct_id, stage: a.stage, primary_device_id: a.primary_device_id } : null;
            }).filter(Boolean);
            return { rows };
        }
        if (norm.includes('FROM vault.cloud_stream_sessions')) {
            return { rows: [] };
        }
        throw new Error(`Unhandled SQL in Axis 3 simulator: ${norm}`);
    }

    return {
        state,
        pool: {
            query: (sql, params) => execSql(sql, params),
            connect: async () => {
                let releaseLock;
                const prev = txChain;
                txChain = new Promise((r) => { releaseLock = r; });
                await prev;
                return {
                    query: (sql, params) => execSql(sql, params),
                    release: () => releaseLock()
                };
            },
            end: async () => {}
        }
    };
}

test('Chaos Axis 3: End-to-end handleRpc(cloud_vault_local_*) <-> real createCloudGateway (16M Zstd-LDM stream), concurrent double-click storm, macOS red-button zero-pages close, and 503 pending-queue recovery', async () => {
    const tmpDir = makeTempDir('cfx-axis3-rpc-');
    const pgSim = createMinimalVaultPgSim();
    const kekRing = generateKekRing(1);
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmpDir, 'vault-blobs') });
    const vaultStore = createAccountVaultStore({
        db: pgSim.pool,
        kekRing,
        blobStore
    });
    await vaultStore.runMigrations();

    const gw = createCloudGateway({
        dbPath: path.join(tmpDir, 'gw.sqlite'),
        credentialsFile: path.join(tmpDir, 'admin-creds.json'),
        dataDir: path.join(tmpDir, 'gw-data'),
        host: '127.0.0.1',
        port: 0,
        useTls: false,
        httpsEnabled: false,
        disableDirectEgress: false,
        accountVaultStore: vaultStore,
        vaultStreamRunner: {
            getSession: () => null,
            listActiveSessions: () => [],
            stopSession: async () => ({ ok: true }),
            shutdownAll: async () => {}
        },
        streamManager: {
            getSession: () => null,
            listSessions: () => [],
            registerWsClient: () => false,
            disconnectUserSockets: () => {},
            terminateUserSessions: async () => [],
            shutdownAll: async () => {}
        },
        backendRpc: async (method) => {
            if (method === 'profiles' || method === 'projects' || method === 'proxies') return [];
            return { ok: true };
        }
    });

    await new Promise((r) => gw.server.listen(0, '127.0.0.1', r));
    const gwBase = `http://127.0.0.1:${gw.server.address().port}`;

    // Inject an optional 503 fault switch proxy in front of gwBase to test close-time network outage!
    let failPushWith503 = false;
    const proxySockets = new Set();
    const faultProxy = http.createServer((req, res) => {
        if (failPushWith503 && req.url?.includes('/local/push')) {
            req.resume();
            res.writeHead(503, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'Simulated upstream 503 outage during window close' }));
            return;
        }
        const targetUrl = new URL(req.url, gwBase);
        const fwdHeaders = { ...req.headers, host: targetUrl.host };
        if (fwdHeaders.origin) fwdHeaders.origin = gwBase;
        const fwd = http.request(
            targetUrl,
            { method: req.method, headers: fwdHeaders },
            (upRes) => {
                res.writeHead(upRes.statusCode || 500, upRes.headers);
                upRes.pipe(res);
            }
        );
        fwd.on('error', (err) => {
            if (!res.headersSent) res.writeHead(502);
            res.end(String(err));
        });
        req.pipe(fwd);
    });
    faultProxy.on('connection', (s) => {
        proxySockets.add(s);
        s.on('close', () => proxySockets.delete(s));
    });
    await new Promise((r) => faultProxy.listen(0, '127.0.0.1', r));
    const serverUrl = `http://127.0.0.1:${faultProxy.address().port}`;

    try {
        const adminCreds = JSON.parse(fs.readFileSync(path.join(tmpDir, 'admin-creds.json'), 'utf8'));
        const loginUser = async (username, password) => {
            const res = await fetch(`${serverUrl}/api/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Origin: serverUrl },
                body: JSON.stringify({ username, password })
            });
            assert.equal(res.status, 200);
            const rawCookie = res.headers.get('set-cookie') || '';
            return rawCookie.split(';')[0];
        };

        const adminCookie = await loginUser(adminCreds.username, adminCreds.password);
        const createMemberRes = await fetch(`${serverUrl}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: serverUrl, Cookie: adminCookie },
            body: JSON.stringify({ username: 'cujaq9nhu6d4', password: 'SubUserPass!2026', display_name: '康师傅', role: 'member' })
        });
        assert.equal(createMemberRes.status, 201);
        const memberId = (await createMemberRes.json()).user.id;
        const memberCookie = await loginUser('cujaq9nhu6d4', 'SubUserPass!2026');

        // Seed bzkx291798@gmail.com / acct-c6649525b98c in Vault + grant to member
        const deviceId = 'acct-c6649525b98c';
        const ingested = await vaultStore.ingestAccount({
            email: 'bzkx291798@gmail.com',
            acctId: deviceId,
            stage: 'ready',
            gmailOk: true,
            primaryDeviceId: deviceId,
            exitSn: 'SN_VNPT_01',
            exitIp: '198.51.100.77',
            exitCountry: 'US'
        });
        const accountId = ingested.accountId;
        const spec = makeSampleProfileSpec(deviceId);
        const initialCookies = makeHistoricalStorageState({ cookieCount: 9, originCount: 10, prefix: 'INIT_VAULT_' });
        await vaultStore.pushDeviceBundle({
            accountIdOrEmail: accountId,
            deviceId,
            profileSpec: spec,
            storageState: initialCookies,
            machineId: 'seed-host'
        });
        const grantRes = await fetch(`${serverUrl}/api/admin/account-grants`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: serverUrl, Cookie: adminCookie },
            body: JSON.stringify({
                userId: memberId,
                accountIds: [accountId],
                perms: [...VAULT_GRANT_PERMS]
            })
        });
        assert.equal(grantRes.status, 200);

        // Point desktop server.mjs cloudConfig & session cookie to our real gateway proxy
        const st = loadState();
        st.cloudConfig = {
            ...(st.cloudConfig || {}),
            serverUrl,
            serverUrlUserSet: true,
            tlsFingerprintSha256: '',
            knockToken: ''
        };
        saveState(st);
        setCloudSyncSessionCookie(serverUrl, memberCookie);

        // 1) Test cloud_vault_local_pull (⬇ 同步到本地) + 0-byte cache hit on repeat
        const pull1 = await handleRpc('cloud_vault_local_pull', { accountId, email: 'bzkx291798@gmail.com' });
        assert.equal(pull1.ok, true);
        assert.equal(pull1.deviceId, deviceId);
        assert.equal(pull1.pull.cacheHit, false);

        const pull2 = await handleRpc('cloud_vault_local_pull', { accountId, email: 'bzkx291798@gmail.com' });
        assert.equal(pull2.ok, true);
        assert.equal(pull2.pull.cacheHit, true, 'Second pull with unchanged revision must hit 0-byte archiveUnchanged cache');

        // 2) Install mock persistent CamoufoxProfile factory with strict zero-newPage/zero-storageState tripwires
        let factoryStartCount = 0;
        let forbiddenWindowPopCount = 0;
        let activeFakePages = [];
        let liveFakeCookies = [];

        setVaultProfileFactoryForTests((devId, runtimeOpts) => {
            assert.equal(devId, deviceId);
            assert.equal(runtimeOpts.persistentContext, true, 'cloud_vault_local_launch MUST enforce persistentContext: true');
            assert.equal(runtimeOpts.recoverUnconfirmedExit, true, 'cloud_vault_local_launch MUST enforce recoverUnconfirmedExit: true');
            assert.ok(runtimeOpts.userDataDir, 'cloud_vault_local_launch MUST configure persistent userDataDir');
            for (const [k, v] of Object.entries(VAULT_INTERACTIVE_TAB_PREFS)) {
                assert.equal(runtimeOpts.firefox_user_prefs[k], v, `Missing single-window pref ${k}`);
            }

            let running = false;
            let ctxClosed = false;
            const ctxEmitter = new EventEmitter();
            const storageStatePath = path.join(runtimeOpts.profilesDir, devId, 'storage-state.json');

            const makeTab = (url, lsPairs) => {
                let tabClosed = false;
                const pg = Object.assign(new EventEmitter(), {
                    isClosed: () => tabClosed,
                    url: () => url,
                    mainFrame: () => pg,
                    evaluate: async () => lsPairs,
                    closeTabFromOsUi: () => {
                        tabClosed = true;
                        pg.emit('close');
                    }
                });
                return pg;
            };

            const context = Object.assign(ctxEmitter, {
                isClosed: () => ctxClosed,
                pages: () => activeFakePages.filter((p) => !p.isClosed()),
                cookies: async () => liveFakeCookies,
                newPage: async () => {
                    forbiddenWindowPopCount += 1;
                    throw new Error('FORBIDDEN_NEW_WINDOW_POP');
                },
                storageState: async () => {
                    forbiddenWindowPopCount += 1;
                    throw new Error('FORBIDDEN_STORAGE_STATE_POP');
                }
            });

            return {
                storageStatePath,
                get context() { return context; },
                isRunning: () => running,
                async start() {
                    factoryStartCount += 1;
                    await new Promise((r) => setTimeout(r, 35));
                    const disk = JSON.parse(fs.readFileSync(storageStatePath, 'utf8'));
                    liveFakeCookies = [
                        ...disk.cookies,
                        {
                            name: 'CLAUDE_BILLING_OK',
                            value: `run_${factoryStartCount}`,
                            domain: '.claude.ai',
                            path: '/',
                            secure: true,
                            httpOnly: true,
                            expires: Math.floor(Date.now() / 1000) + 7200
                        }
                    ];
                    activeFakePages = [
                        makeTab('https://claude.ai/settings/billing', [{ name: 'form_filled', value: `yes_${factoryStartCount}` }])
                    ];
                    running = true;
                },
                async saveStorageState() {
                    // Mirror persistentContext CamoufoxProfile.saveStorageState -> captureNonIntrusiveStorageState
                    const snap = await captureVaultContextFallbackState({ context, storageStatePath }, storageStatePath);
                    if (snap) {
                        fs.writeFileSync(storageStatePath, JSON.stringify(snap, null, 2), { mode: 0o600 });
                    }
                },
                async stop() {
                    running = false;
                    ctxClosed = true;
                }
            };
        });

        // 3) Fire 5 concurrent cloud_vault_local_launch calls (double-click storm!)
        const stormResults = await Promise.all(
            Array.from({ length: 5 }, () => handleRpc('cloud_vault_local_launch', {
                accountId,
                email: 'bzkx291798@gmail.com'
            }))
        );
        for (const r of stormResults) {
            assert.equal(r.ok, true);
            assert.equal(r.launched, true);
        }
        assert.equal(factoryStartCount, 1, '5 concurrent launch clicks MUST deduplicate to 1 browser spawn');

        // Verify PG lease is active
        assert.equal(pgSim.state.account_leases.find((l) => l.account_id === accountId)?.status, 'active');

        // 4) Simulate macOS red close button (🔴): close the open tab so remaining pages === 0!
        //    Within ~450ms, desktop/server.mjs must detect zero pages, flush cookies non-intrusively,
        //    stream Zstd-LDM CFX2 push to gateway, and release the PG lease!
        activeFakePages[0].closeTabFromOsUi();

        const deadline = Date.now() + 5000;
        while (Date.now() < deadline) {
            const leaseRow = pgSim.state.account_leases.find((l) => l.account_id === accountId);
            if (leaseRow?.status === 'released') break;
            await new Promise((r) => setTimeout(r, 80));
        }
        assert.equal(
            pgSim.state.account_leases.find((l) => l.account_id === accountId)?.status,
            'released',
            'macOS red-button window close (0 remaining pages) MUST auto-finalize session and release PG lease'
        );
        assert.equal(forbiddenWindowPopCount, 0, 'Session close & checkpoint must trigger 0 newPage/storageState window pops');

        const cloudAfterRedClose = await vaultStore.pullDeviceBundle({ accountIdOrEmail: accountId, deviceId });
        assert.equal(
            cloudAfterRedClose.storageState.cookies.some((c) => c.name === 'CLAUDE_BILLING_OK' && c.value === 'run_1'),
            true,
            'Cookies mutated before macOS red-button close MUST be Zstd-streamed back to Cloud Vault'
        );
        assert.equal(
            cloudAfterRedClose.identitySha256,
            computeProfileIdentitySha256(spec),
            'ProfileSpecV2 identitySha256 MUST remain 100% immutable across pull -> launch -> red-button close -> push'
        );

        // 5) Relaunch immediately AND inject a 503 cloud outage during stop -> verify pendingQueue & sync_now recovery!
        const relaunchRes = await handleRpc('cloud_vault_local_launch', {
            accountId,
            email: 'bzkx291798@gmail.com'
        });
        assert.equal(relaunchRes.ok, true);
        assert.equal(factoryStartCount, 2, 'Immediate relaunch after red-button close must succeed without stale lock error');

        failPushWith503 = true;
        await assert.rejects(
            () => handleRpc('cloud_vault_local_stop', { accountId }),
            /503|outage|回传失败/i
        );

        const statusDuringOutage = await handleRpc('cloud_local_status', {});
        const pendingVault = statusDuringOutage.vaultLocal?.pendingQueue || [];
        assert.equal(
            pendingVault.some((item) => item.accountId === accountId),
            true,
            '503 outage during close MUST preserve dirty snapshot in vaultLocal.pendingQueue'
        );

        // Heal gateway, expire/release the interrupted lease (and resource leases), and drain pendingQueue via cloud_vault_local_sync_now
        failPushWith503 = false;
        await vaultStore.forceReleaseLease({
            accountIdOrEmail: accountId,
            reason: 'chaos-503-recovery',
            actor: 'admin'
        });
        for (const rl of pgSim.state.resource_leases) {
            rl.expires_at = new Date(0).toISOString();
        }
        const syncNowRes = await handleRpc('cloud_vault_local_sync_now', { accountId });
        assert.equal(syncNowRes.ok, true);

        const statusAfterHeal = await handleRpc('cloud_local_status', {});
        assert.equal(
            (statusAfterHeal.vaultLocal?.pendingQueue || []).some((item) => item.accountId === accountId),
            false,
            'cloud_vault_local_sync_now must drain pendingQueue once gateway recovers'
        );
        const cloudAfterHeal = await vaultStore.pullDeviceBundle({ accountIdOrEmail: accountId, deviceId });
        assert.equal(
            cloudAfterHeal.storageState.cookies.some((c) => c.name === 'CLAUDE_BILLING_OK' && c.value === 'run_2'),
            true
        );
    } finally {
        setVaultProfileFactoryForTests(null);
        for (const s of proxySockets) {
            try { s.destroy(); } catch {}
        }
        await new Promise((r) => faultProxy.close(() => r()));
        await gw.close();
    }
});

// ===========================================================================
// AXIS 4: Seeded 30-Trial Multi-Process Dead-PID vs Live-PID Lease Storm &
//         Symlink / Corrupted-Marker Defense
// ===========================================================================
test(`Chaos Axis 4 (seed=${CHAOS_SEED}): 30-trial multi-process dead-PID vs live-PID ~native-exit-unconfirmed storm & symlink tampering defense`, async () => {
    const rng = createSeededRng(CHAOS_SEED ^ 0x4444DDDD);
    const tmpDir = makeTempDir('cfx-axis4-leases-');
    const profilesDir = path.join(tmpDir, 'profiles');
    fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
    const storageModHref = pathToFileURL(path.resolve('fingerprint/src/camoufox/profile-storage.js')).href;

    // Install lightweight mock Camoufox for startProfile/stopProfile lease verification
    camoufoxClient.setCamoufoxModule({
        AsyncCamoufox: async () => {
            let closed = false;
            const emitter = new EventEmitter();
            const pg = Object.assign(new EventEmitter(), {
                isClosed: () => closed,
                url: () => 'about:blank',
                route: async () => {},
                unroute: async () => {},
                goto: async () => {},
                evaluate: async () => []
            });
            return Object.assign(emitter, {
                pages: () => [pg],
                isClosed: () => closed,
                addInitScript: async () => {},
                clearCookies: async () => {},
                addCookies: async () => {},
                cookies: async () => [],
                close: async () => {
                    closed = true;
                    emitter.emit('close');
                }
            });
        }
    });

    const liveChildren = [];
    try {
        for (let i = 0; i < 30; i += 1) {
            const devId = `acct-leasechaos-${String(i).padStart(2, '0')}`;
            const mode = rng.pick(['dead_unconfirmed_exit0', 'dead_unconfirmed_sigkill', 'live_holder', 'symlink_trap']);

            if (mode === 'dead_unconfirmed_exit0' || mode === 'dead_unconfirmed_sigkill') {
                const child = spawn(
                    process.execPath,
                    [
                        '--input-type=module',
                        '-e',
                        `import { locateProfile, acquireProfileLease, retainProfileLeaseForNativeExit } from ${JSON.stringify(storageModHref)};
                         const loc = locateProfile(${JSON.stringify(devId)}, ${JSON.stringify(profilesDir)}, true);
                         const lease = acquireProfileLease(loc);
                         retainProfileLeaseForNativeExit(lease);
                         if (${JSON.stringify(mode)} === 'dead_unconfirmed_sigkill') {
                             process.stdout.write('READY\\n');
                             setInterval(() => {}, 1000);
                         } else {
                             process.exit(0);
                         }`
                    ],
                    { stdio: ['ignore', 'pipe', 'ignore'] }
                );
                if (mode === 'dead_unconfirmed_sigkill') {
                    await new Promise((resolve) => {
                        child.stdout.on('data', (d) => {
                            if (String(d).includes('READY')) resolve();
                        });
                    });
                    try { child.kill('SIGKILL'); } catch {}
                }
                await new Promise((resolve) => child.once('exit', resolve));

                // Strict default startProfile MUST still reject ~native-exit-unconfirmed
                await assert.rejects(
                    () => camoufoxClient.startProfile(devId, { profilesDir, headless: true, geoip: false }),
                    (err) => err?.code === 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED'
                );

                // Vault local startProfile with recoverUnconfirmedExit: true MUST heal and launch cleanly!
                const session = await camoufoxClient.startProfile(devId, {
                    profilesDir,
                    headless: false,
                    geoip: false,
                    persistentContext: true,
                    userDataDir: path.join(tmpDir, 'ud', devId),
                    recoverUnconfirmedExit: true
                });
                assert.ok(session.context);
                await camoufoxClient.stopProfile(devId, { profilesDir });
            } else if (mode === 'live_holder') {
                const child = spawn(
                    process.execPath,
                    [
                        '--input-type=module',
                        '-e',
                        `import { locateProfile, acquireProfileLease, retainProfileLeaseForNativeExit } from ${JSON.stringify(storageModHref)};
                         const loc = locateProfile(${JSON.stringify(devId)}, ${JSON.stringify(profilesDir)}, true);
                         const lease = acquireProfileLease(loc);
                         retainProfileLeaseForNativeExit(lease);
                         process.stdout.write('HOLDING\\n');
                         setInterval(() => {}, 1000);`
                    ],
                    { stdio: ['ignore', 'pipe', 'ignore'] }
                );
                liveChildren.push(child);
                await new Promise((resolve) => {
                    child.stdout.on('data', (d) => {
                        if (String(d).includes('HOLDING')) resolve();
                    });
                });

                // Live owner MUST NEVER be evicted by recoverDeadVaultProfileLease OR recoverUnconfirmedExit: true!
                const rec = recoverDeadVaultProfileLease(devId, profilesDir);
                assert.equal(rec.recovered, false);
                assert.equal(rec.reason, 'active_owner');

                await assert.rejects(
                    () => camoufoxClient.startProfile(devId, {
                        profilesDir,
                        headless: false,
                        geoip: false,
                        persistentContext: true,
                        userDataDir: path.join(tmpDir, 'ud', devId),
                        recoverUnconfirmedExit: true
                    }),
                    (err) => err?.code === 'ERR_CAMOUFOX_PROFILE_BUSY' || err?.code === 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED'
                );

                try { child.kill('SIGTERM'); } catch {}
                await new Promise((resolve) => child.once('exit', resolve));
            } else if (mode === 'symlink_trap') {
                const leaseRoot = path.join(profilesDir, PROFILE_LEASE_DIRECTORY);
                fs.mkdirSync(leaseRoot, { recursive: true, mode: 0o700 });
                const decoyTarget = path.join(tmpDir, `decoy-${i}`);
                fs.mkdirSync(decoyTarget, { recursive: true, mode: 0o700 });
                const victimFile = path.join(decoyTarget, 'important.json');
                fs.writeFileSync(victimFile, '{"keep":true}');
                const symlinkLeaseDir = path.join(leaseRoot, devId);
                fs.symlinkSync(decoyTarget, symlinkLeaseDir);

                const rec = recoverDeadVaultProfileLease(devId, profilesDir);
                assert.equal(rec.recovered, false);
                assert.equal(rec.reason, 'unsafe_path');
                assert.equal(fs.existsSync(victimFile), true, 'Symlink trap target MUST NEVER be unlinked');
                fs.unlinkSync(symlinkLeaseDir);
            }
        }
    } finally {
        for (const c of liveChildren) {
            try { c.kill('SIGKILL'); } catch {}
        }
        camoufoxClient.setCamoufoxModule();
    }
});

// ===========================================================================
// AXIS 5: Multi-Platform Universal OTA Hot-Patch & SHA-256 Determinism Chaos
// ===========================================================================
function buildTestTarGzPatch(tmpDir, outName, filesMap) {
    const stageDir = path.join(tmpDir, `stage-${crypto.randomBytes(4).toString('hex')}`);
    fs.mkdirSync(stageDir, { recursive: true });
    const entries = Object.keys(filesMap).sort();
    for (const rel of entries) {
        const abs = path.join(stageDir, rel);
        fs.mkdirSync(path.dirname(abs), { recursive: true });
        fs.writeFileSync(abs, filesMap[rel]);
    }
    const tarBuf = execFileSync('tar', ['-cf', '-', '-C', stageDir, ...entries], {
        env: { ...process.env, COPYFILE_DISABLE: '1' }
    });
    // Deterministic OS-independent gzip header (mtime=0, OS=0xFF) matching GZIP=-n
    const gzBuf = zlib.gzipSync(tarBuf, { level: 9 });
    if (gzBuf.length >= 10) {
        gzBuf.writeUInt32LE(0, 4);
        gzBuf[9] = 0xff;
    }
    const outPath = path.join(tmpDir, outName);
    fs.writeFileSync(outPath, gzBuf);
    const sha256 = crypto.createHash('sha256').update(gzBuf).digest('hex');
    return { outPath, buf: gzBuf, sha256 };
}

test('Chaos Axis 5: publish-app-release --pack-patch defaults to all platforms, synchronizes SHA-256 across same-version universal hot-patch overwrites, and passes client OTA SHA-256 verification across macOS ARM64 / Intel x64 / Windows x64', async () => {
    // 1) CLI argument guard: omitting --platform with --pack-patch MUST default to 'all' (macos-arm64, macos-x64, windows-x64)!
    const parsedPackArgs = parsePublishAppArgs(['--pack-patch', '--version', '1.1.99']);
    assert.equal(parsedPackArgs.platform, 'all');
    assert.deepEqual(resolveTargetPlatforms(parsedPackArgs), [...ALL_OTA_CLIENT_PLATFORMS]);

    // Native binary (.dmg / .exe) with --platform all MUST still fail closed!
    assert.throws(
        () => resolveTargetPlatforms({ file: '/tmp/Camoufox-Studio-1.1.99.dmg', platform: 'all' }),
        /Refusing to upload a single native binary/
    );
    // Universal app-patch tarball (*-patch-*.tar.gz) with --platform all MUST be allowed!
    assert.equal(isUniversalAppPatchFile('/tmp/Camoufox-Studio-patch-1.1.99.tar.gz'), true);
    assert.deepEqual(
        resolveTargetPlatforms({ file: '/tmp/Camoufox-Studio-patch-1.1.99.tar.gz', platform: 'all' }),
        [...ALL_OTA_CLIENT_PLATFORMS]
    );

    // 2) Full multi-round publish + overwrite + multi-platform client OTA downloadAndInstall verification
    const tmpDir = makeTempDir('cfx-axis5-ota-');
    const appRoot = path.join(tmpDir, 'cloud-root');
    const dataDir = path.join(appRoot, 'cloud-server', 'data');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(path.join(appRoot, 'package.json'), JSON.stringify({ version: '1.1.90' }));

    const cloudUpdater = createCloudUpdater({ appRoot, dataDir });

    const otaSockets = new Set();
    const otaServer = http.createServer((req, res) => {
        const u = new URL(req.url || '/', 'http://127.0.0.1');
        if (u.pathname === '/api/releases/latest') {
            const edition = u.searchParams.get('edition') || 'admin';
            const manifest = cloudUpdater.getLatestClientRelease();
            const edBlock = manifest?.editions?.[edition] || null;
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                ok: true,
                edition,
                release: edBlock,
                editions: manifest?.editions || {}
            }));
            return;
        }
        if (u.pathname.startsWith('/api/releases/download/')) {
            const filename = decodeURIComponent(u.pathname.slice('/api/releases/download/'.length));
            const resolved = cloudUpdater.resolveReleaseAsset(filename);
            if (!resolved) {
                res.writeHead(404);
                res.end('not found');
                return;
            }
            res.writeHead(200, {
                'Content-Type': 'application/gzip',
                'Content-Length': resolved.size,
                ETag: resolved.etag
            });
            fs.createReadStream(resolved.filePath).pipe(res);
            return;
        }
        res.writeHead(404);
        res.end();
    });
    otaServer.on('connection', (s) => {
        otaSockets.add(s);
        s.on('close', () => otaSockets.delete(s));
    });
    await new Promise((r) => otaServer.listen(0, '127.0.0.1', r));
    const otaUrl = `http://127.0.0.1:${otaServer.address().port}`;

    try {
        // Simulate the exact v1.1.75 hazard: publish build A to macos-arm64, then overwrite same filename with build B on windows-x64!
        for (const edition of ['admin', 'client']) {
            const prefix = edition === 'admin' ? 'Camoufox-Studio' : 'Camoufox-Cloud';
            const filename = `${prefix}-patch-1.1.95.tar.gz`;

            const buildA = buildTestTarGzPatch(tmpDir, `A-${filename}`, {
                'desktop/package.json': JSON.stringify({ name: 'camoufox-studio', version: '1.1.95' }),
                'desktop/cloud-bridge.mjs': 'export const BUILD = "A";\n',
                'desktop/dist/index.html': '<!doctype html><html><body>Build A</body></html>'
            });
            for (const plat of ALL_OTA_CLIENT_PLATFORMS) {
                cloudUpdater.publishClientRelease({
                    version: '1.1.95',
                    edition,
                    platform: plat,
                    filename,
                    kind: 'app-patch',
                    buffer: buildA.buf,
                    notes: 'Build A'
                });
            }

            // Now overwrite just windows-x64 with rebuilt universal patch B sharing the same filename!
            const buildB = buildTestTarGzPatch(tmpDir, `B-${filename}`, {
                'desktop/package.json': JSON.stringify({ name: 'camoufox-studio', version: '1.1.95' }),
                'desktop/cloud-bridge.mjs': 'export const BUILD = "B_HOTFIX";\n',
                'desktop/dist/index.html': '<!doctype html><html><body>Build B Hotfix</body></html>'
            });
            assert.notEqual(buildA.sha256, buildB.sha256);
            cloudUpdater.publishClientRelease({
                version: '1.1.95',
                edition,
                platform: 'windows-x64',
                filename,
                kind: 'app-patch',
                buffer: buildB.buf,
                notes: 'Build B Hotfix'
            });

            // Verify every platform slot (macos-arm64, macos-x64, windows-x64) in /api/releases/latest
            // synchronizes to buildB's exact SHA-256 (zero stale buildA SHA-256 left behind!)
            const latestRes = await fetch(`${otaUrl}/api/releases/latest?edition=${encodeURIComponent(edition)}`);
            assert.equal(latestRes.status, 200);
            const latestJson = await latestRes.json();
            assert.equal(latestJson.release?.version, '1.1.95');
            for (const plat of ALL_OTA_CLIENT_PLATFORMS) {
                assert.equal(
                    latestJson.release?.platforms?.[plat]?.sha256,
                    buildB.sha256,
                    `${edition}/${plat} manifest SHA-256 MUST synchronize to overwritten universal hot-patch B`
                );
            }

            // Now exercise REAL createDesktopAppUpdater checkUpdate + installUpdate (full streaming download + SHA-256 verification + syntax preflight + patch extraction)!
            const suiteDir = path.join(tmpDir, `client-suite-${edition}`);
            const desktopBaseDir = path.join(suiteDir, 'desktop');
            fs.mkdirSync(path.join(desktopBaseDir, 'dist'), { recursive: true });
            fs.writeFileSync(path.join(desktopBaseDir, 'package.json'), JSON.stringify({ version: '1.1.72' }));
            fs.writeFileSync(path.join(desktopBaseDir, 'cloud-bridge.mjs'), 'export const BUILD = "OLD";\n');

            const appUpdater = createDesktopAppUpdater({
                edition,
                currentVersion: '1.1.72',
                baseDir: desktopBaseDir,
                cacheDir: path.join(tmpDir, `upd-cache-${edition}`),
                getCloudConfig: () => ({ serverUrl: otaUrl, knockToken: '', tlsFingerprintSha256: '' })
            });

            const check = await appUpdater.checkUpdate({ force: true });
            assert.equal(check.status, 'available', `${edition} updater must detect v1.1.95`);
            assert.equal(check.latest, '1.1.95');
            assert.equal(check.asset.sha256, buildB.sha256);

            const applied = await appUpdater.installUpdate();
            assert.equal(applied.ok, true);
            assert.equal(applied.mode, 'app-patch');
            assert.equal(applied.version, '1.1.95');
            assert.match(fs.readFileSync(path.join(desktopBaseDir, 'cloud-bridge.mjs'), 'utf8'), /B_HOTFIX/);
        }
    } finally {
        for (const s of otaSockets) {
            try { s.destroy(); } catch {}
        }
        await new Promise((r) => otaServer.close(() => r()));
    }
});

// ===========================================================================
// AXIS 6: Subaccount UI 120-Tick Polling DOM Stability & Local Action Button
//         Anti-Regression Chaos (Direct VM Execution of index.html Renderers)
// ===========================================================================
test('Chaos Axis 6: Subaccount UI renderProfiles / renderVaultWorkspaces preserves DOM across 100 unchanged 2s polls (0 redundant innerHTML writes) and never drops local launch / pull / stop-and-sync buttons', () => {
    const indexHtml = fs.readFileSync(
        new URL('../ops/cloud-server/public/index.html', import.meta.url),
        'utf8'
    );
    const startIdx = indexHtml.indexOf('function setHtmlIfChanged(el, nextHtml)');
    const endIdx = indexHtml.indexOf('function renderProjects()');
    assert.ok(startIdx > 0 && endIdx > startIdx, 'Must locate setHtmlIfChanged .. renderProfiles in ops/cloud-server/public/index.html');
    const extractedJs = indexHtml.slice(startIdx, endIdx);

    const makeMockElement = (id) => {
        let html = '';
        let writeCount = 0;
        const classes = new Set();
        return {
            id,
            value: '',
            textContent: '',
            classList: {
                add: (c) => classes.add(c),
                remove: (c) => classes.delete(c),
                toggle: (c, force) => {
                    if (force === undefined) {
                        if (classes.has(c)) classes.delete(c);
                        else classes.add(c);
                    } else if (force) classes.add(c);
                    else classes.delete(c);
                },
                contains: (c) => classes.has(c)
            },
            get innerHTML() { return html; },
            set innerHTML(val) {
                html = String(val ?? '');
                writeCount += 1;
            },
            get writeCount() { return writeCount; },
            resetWrites() { writeCount = 0; }
        };
    };

    const elements = {
        vaultWorkspacesCard: makeMockElement('vaultWorkspacesCard'),
        vaultWorkspacesBody: makeMockElement('vaultWorkspacesBody'),
        vaultWorkspacesCount: makeMockElement('vaultWorkspacesCount'),
        lineAProfilesCard: makeMockElement('lineAProfilesCard'),
        filterProject: makeMockElement('filterProject'),
        localSyncBar: makeMockElement('localSyncBar'),
        profilesSubtitle: makeMockElement('profilesSubtitle'),
        profilesBody: makeMockElement('profilesBody')
    };

    const state = {
        isAdmin: false,
        me: { id: 'u-sub-1', username: 'cujaq9nhu6d4', role: 'member' },
        vaultWorkspaces: [
            {
                accountId: '3c06003f-7c6e-44e7-aedf-fbfed8d717fa',
                email: 'hhwa743483@gmail.com',
                acctId: 'acct-ec9db017ab7a',
                deviceId: 'acct-ec9db017ab7a',
                stage: 'done',
                gmailOk: true,
                eligibility: 'ready',
                perms: ['view', 'launch_cloud', 'reveal_credentials'],
                status: 'idle'
            },
            {
                accountId: '662565f1-15c7-4196-8889-0ae2083c31cd',
                email: 'bzkx291798@gmail.com',
                acctId: 'acct-c6649525b98c',
                deviceId: 'acct-c6649525b98c',
                stage: 'done',
                gmailOk: true,
                eligibility: 'ready',
                perms: ['view', 'launch_cloud', 'reveal_credentials'],
                status: 'idle'
            }
        ],
        profiles: [
            {
                id: 'prof-line-a-1',
                serial_number: 1,
                name: '常规环境1',
                project_id: 'p1',
                project_name: '默认组',
                persona_id: 'win11-rtx4070',
                proxy_id: 'px-1',
                permissions: ['view', 'launch']
            }
        ],
        localSync: {
            localRunnerReady: true,
            autoSyncOnClose: true,
            runningLocalIds: [],
            activeSessions: [],
            inFlight: [],
            pendingQueue: [],
            manualSyncableIds: [],
            recentSyncs: [],
            vaultLocal: {
                runningAccountIds: [],
                activeSessions: [],
                inFlight: [],
                pendingQueue: [],
                manualSyncableIds: []
            }
        }
    };

    const sandbox = {
        document: { getElementById: (id) => elements[id] || null },
        state,
        vaultLaunchingIds: new Set(),
        vaultStoppingIds: new Set(),
        vaultRotatingIds: new Set(),
        launchingIds: new Set(),
        localBusyIds: new Set(),
        leaseReleaseInFlight: new Set(),
        esc: (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
        hasActiveProxyOverride: (po) => Boolean(po && po.enabled),
        formatShortIsoTime: (iso) => String(iso || ''),
        formatSyncBytes: (b) => `${Number(b || 0)} B`,
        renderVaultCredentialControls: () => '<span>creds</span>',
        renderVaultExitCell: () => '<span>exit</span>',
        renderProfileProxyCell: () => '<span>proxy</span>',
        canCreateProfile: () => false
    };

    vm.createContext(sandbox);
    vm.runInContext(`${extractedJs}\nthis.renderProfiles = renderProfiles;`, sandbox);

    // Initial render
    sandbox.renderProfiles();
    assert.equal(elements.vaultWorkspacesBody.writeCount, 1);
    assert.equal(elements.profilesBody.writeCount, 1);

    // Verify all mandatory local buttons exist for both Account Vault and regular Line-A profiles!
    assert.match(elements.vaultWorkspacesBody.innerHTML, /data-action="launch-local-vault-workspace"[^>]*>⚡ 本地打开</);
    assert.match(elements.vaultWorkspacesBody.innerHTML, /data-action="pull-local-vault-workspace"[^>]*>⬇ 同步到本地</);
    assert.match(elements.vaultWorkspacesBody.innerHTML, /data-action="launch-vault-workspace"[^>]*>☁️ 云端打开</);
    assert.match(elements.profilesBody.innerHTML, /data-action="launch-local-profile"[^>]*>⚡ 本地打开</);
    assert.match(elements.profilesBody.innerHTML, /data-action="pull-local-profile"[^>]*>⬇ 同步到本地</);

    // Simulate 100 consecutive 2-second refreshLocalSyncStatus polls with unchanged state:
    // innerHTML MUST NOT be rewritten even ONCE (preserving user text selection, hover, and click events)!
    elements.vaultWorkspacesBody.resetWrites();
    elements.profilesBody.resetWrites();
    for (let tick = 0; tick < 100; tick += 1) {
        sandbox.renderProfiles();
    }
    assert.equal(elements.vaultWorkspacesBody.writeCount, 0, '100 unchanged 2s polls MUST trigger 0 vaultWorkspacesBody innerHTML writes');
    assert.equal(elements.profilesBody.writeCount, 0, '100 unchanged 2s polls MUST trigger 0 profilesBody innerHTML writes');

    // Transition account 1 to locally running -> DOM updates immediately once to show "关闭并同步"
    state.localSync.vaultLocal.runningAccountIds = ['3c06003f-7c6e-44e7-aedf-fbfed8d717fa'];
    sandbox.renderProfiles();
    assert.equal(elements.vaultWorkspacesBody.writeCount, 1);
    assert.match(elements.vaultWorkspacesBody.innerHTML, /data-action="stop-local-vault-workspace"[^>]*>关闭并同步</);

    // Another 20 polls while locally running -> 0 redundant innerHTML writes!
    elements.vaultWorkspacesBody.resetWrites();
    for (let tick = 0; tick < 20; tick += 1) {
        sandbox.renderProfiles();
    }
    assert.equal(elements.vaultWorkspacesBody.writeCount, 0);
});
