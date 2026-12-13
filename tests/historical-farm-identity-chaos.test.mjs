// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded Historical Farm, Identity, Tunnel/IP Lock, QR Decode,
// VPhone/SMS Freshness & Vision/Flow Resilience Chaos Test Suite.
// Targets historical commits: 60fdecf, 15d2aa6, b32875a, 9003cc6, 750fd04,
// 289fba6, 1f46de5, f9173fe, 292b3cf, b1d4415, 369e38f, c24edb2, 92dbfa9,
// 76592b2, 1a376f2, 5d60923.
// 100% isolated on 127.0.0.1 loopback + temporary directories (zero external network / browser spawns).

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import Module, { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const { PNG } = require('pngjs');
const jsQR = require('jsqr');

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

// ---------------------------------------------------------------------------
// 0. Strict Environment Snapshot & Isolation BEFORE Importing Production Code
// ---------------------------------------------------------------------------
const ENV_KEYS_TO_RESTORE = [
    'NODE_ENV',
    'PING0_GATE',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_STORAGE_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'VPHONE_API',
    'VPHONE_API_TOKEN',
    'PHONE_EDGE_BASE',
    'QR_SCAN_TIMEOUT_MS',
    'FARM_VISION_DEBUG'
];
const savedEnv = new Map(
    ENV_KEYS_TO_RESTORE.map((k) => [k, Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined])
);

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'hist-farm-id-chaos-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
delete process.env.FARM_VISION_DEBUG;

const qrVerifyMod = await import('../farm/core/qr-verify.mjs');
const qrSignupMod = await import('../farm/src/gmail/qr-signup.mjs');
const accountProfileMod = await import('../farm/core/account-profile.mjs');
const dpvSmsMod = await import('../farm/core/dpv-sms.mjs');
const { FlowRunner, FarmError, FAILURE } = await import('../farm/core/flow.js');
const { TARGETS, resolveTarget } = await import('../farm/core/registry.js');
const { runFarm } = await import('../farm/core/runner.js');
const { OS_FONT_CATALOG } = await import('../fingerprint/src/camoufox/device-presets.js');

// Load real production QR matrix encoder from fingerprint/desktop/src/qrCode.ts using Node's stripTypeScriptTypes
async function loadProductionQrEncoder() {
    const qrTsPath = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'src', 'qrCode.ts');
    const tsSource = fs.readFileSync(qrTsPath, 'utf8');
    if (typeof Module.stripTypeScriptTypes === 'function') {
        const jsSource = Module.stripTypeScriptTypes(tsSource, { mode: 'transform', sourceUrl: qrTsPath });
        const outMjs = path.join(tmpRoot, 'qrCode-transpiled.mjs');
        fs.writeFileSync(outMjs, jsSource, 'utf8');
        return import(pathToFileURL(outMjs).href);
    }
    const ts = require(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'node_modules', 'typescript'));
    const transpiled = ts.transpileModule(tsSource, {
        compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 }
    });
    const outMjs = path.join(tmpRoot, 'qrCode-transpiled.mjs');
    fs.writeFileSync(outMjs, transpiled.outputText, 'utf8');
    return import(pathToFileURL(outMjs).href);
}
const { encodeQrMatrix } = await loadProductionQrEncoder();

// ---------------------------------------------------------------------------
// 1. Deterministic PRNG, Real PNG/QR Builders & Resource Tracking
// ---------------------------------------------------------------------------
const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261214;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261214;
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

const cleanups = new Set();
function trackCleanup(fn) {
    cleanups.add(fn);
    return fn;
}

const unhandledRejections = [];
const onUnhandledRejection = (err) => unhandledRejections.push(err);
process.on('unhandledRejection', onUnhandledRejection);

test.after(async () => {
    process.off('unhandledRejection', onUnhandledRejection);
    for (const fn of [...cleanups]) {
        cleanups.delete(fn);
        try { await fn(); } catch { /* ignore */ }
    }
    for (const [k, v] of savedEnv.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
    }
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }
    assert.equal(unhandledRejections.length, 0, `Unhandled rejections: ${unhandledRejections.length}`);
});

/** Render a real QR code PNG buffer (standalone or embedded inside a full-page 1360x812 viewport PNG). */
function renderRealQrPngBuffer(text, {
    scale = 6,
    quietZone = 4,
    canvasWidth = null,
    canvasHeight = null,
    offsetX = 0,
    offsetY = 0
} = {}) {
    const matrix = encodeQrMatrix(text, 'M');
    const qrModules = matrix.size + quietZone * 2;
    const qrPx = qrModules * scale;
    const width = canvasWidth || qrPx;
    const height = canvasHeight || qrPx;
    const png = new PNG({ width, height });
    // Fill white background
    png.data.fill(255);

    for (let r = 0; r < matrix.size; r += 1) {
        for (let c = 0; c < matrix.size; c += 1) {
            if (!matrix.modules[r][c]) continue;
            const startX = offsetX + (c + quietZone) * scale;
            const startY = offsetY + (r + quietZone) * scale;
            for (let dy = 0; dy < scale; dy += 1) {
                for (let dx = 0; dx < scale; dx += 1) {
                    const px = startX + dx;
                    const py = startY + dy;
                    if (px < 0 || py < 0 || px >= width || py >= height) continue;
                    const idx = (py * width + px) << 2;
                    png.data[idx] = 0;
                    png.data[idx + 1] = 0;
                    png.data[idx + 2] = 0;
                    png.data[idx + 3] = 255;
                }
            }
        }
    }
    return PNG.sync.write(png);
}

function renderSolidOrPatternPng({ width = 120, height = 240, blankContent = true } = {}) {
    const png = new PNG({ width, height });
    for (let y = 0; y < height; y += 1) {
        for (let x = 0; x < width; x += 1) {
            const idx = (y * width + x) << 2;
            if (y < Math.floor(height * 0.11)) {
                // Dark titlebar/statusbar at top (<12%)
                png.data[idx] = 20;
                png.data[idx + 1] = 20;
                png.data[idx + 2] = 25;
            } else if (y >= Math.floor(height * 0.91)) {
                // Contrasting bottom Safari toolbar (>90%)
                png.data[idx] = 35;
                png.data[idx + 1] = 35;
                png.data[idx + 2] = 40;
            } else if (blankContent) {
                // Almost uniform white content area (delta < 40)
                png.data[idx] = 250;
                png.data[idx + 1] = 250;
                png.data[idx + 2] = 252;
            } else {
                // High-contrast rendered button/text inside content area
                const dark = (x > 20 && x < 100 && y > 90 && y < 140 && ((x + y) % 7 < 3));
                const v = dark ? 15 : 248;
                png.data[idx] = v;
                png.data[idx + 1] = v;
                png.data[idx + 2] = v;
            }
            png.data[idx + 3] = 255;
        }
    }
    return PNG.sync.write(png);
}

async function startLocalHttpServer(handler) {
    const sockets = new Set();
    const server = http.createServer(handler);
    server.on('connection', (s) => {
        sockets.add(s);
        s.once('close', () => sockets.delete(s));
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const close = async () => {
        for (const s of [...sockets]) { try { s.destroy(); } catch { /* ignore */ } }
        sockets.clear();
        await new Promise((resolve) => server.close(() => resolve()));
    };
    trackCleanup(close);
    return { port, baseUrl: `http://127.0.0.1:${port}`, close };
}

/** Create a mock Playwright Page executing `page.evaluate(fn)` against simulated DOM descriptors. */
function createQrDomMockPage({ imgSrcs = [], screenshotBuf = null, screenshotThrows = false, pathname = '/v3/signin/challenge/dpv' } = {}) {
    let screenshotCalls = 0;
    let currentPathname = pathname;
    return {
        getScreenshotCalls: () => screenshotCalls,
        setPathname: (p) => { currentPathname = p; },
        waitForTimeout: async () => {},
        evaluate: async (fn) => {
            const src = Function.prototype.toString.call(fn);
            if (src.includes('location.pathname')) {
                return currentPathname;
            }
            if (src.includes('innerText')) {
                return 'Scan the QR code with your iPhone camera';
            }
            const fakeDocument = {
                querySelectorAll: (sel) => {
                    if (sel === 'img') {
                        return imgSrcs.map((s) => ({ src: s }));
                    }
                    return [];
                },
                body: { innerText: 'Scan the QR code with your iPhone camera' }
            };
            const compiled = new Function('document', 'location', `return (${src})();`);
            return compiled(fakeDocument, { pathname: currentPathname });
        },
        screenshot: async () => {
            screenshotCalls += 1;
            if (screenshotThrows) throw new Error('Simulated screenshot failure');
            return screenshotBuf;
        }
    };
}

// ---------------------------------------------------------------------------
// Suite 1A: QR Heterogeneous Decoding & Full-Page PNG Screenshot Fallback (60fdecf)
// ---------------------------------------------------------------------------
test(`Historical Chaos 1A (seed=${CHAOS_SEED}) [60fdecf]: decodeQrFromPage (both qr-verify.mjs & qr-signup.mjs) decodes inline PNG, multi-img icon+QR, and falls back to full-page 1360x812 PNG screenshot on Canvas/SVG/blob/corrupt dataURL`, async () => {
    const targetUrlA = `https://accounts.google.com/v3/signin/challenge/dpv?TL=chaos_inline_${CHAOS_SEED}`;
    const targetUrlB = `https://accounts.google.com/v3/signin/challenge/dpv?TL=chaos_fullshot_${CHAOS_SEED}`;

    const inlineQrBuf = renderRealQrPngBuffer(targetUrlA, { scale: 5, quietZone: 4 });
    // Sanity-verify our rendered PNG buffer with raw jsQR
    const rawCheck = PNG.sync.read(inlineQrBuf);
    assert.equal(jsQR(new Uint8ClampedArray(rawCheck.data), rawCheck.width, rawCheck.height)?.data, targetUrlA);

    const fullPageShotBuf = renderRealQrPngBuffer(targetUrlB, {
        scale: 5,
        quietZone: 4,
        canvasWidth: 1360,
        canvasHeight: 812,
        offsetX: 780,
        offsetY: 210
    });
    const tiny1x1IconBuf = renderSolidOrPatternPng({ width: 8, height: 8, blankContent: true });

    const decoders = [
        { name: 'farm/core/qr-verify.mjs', decode: qrVerifyMod.decodeQrFromPage },
        { name: 'farm/src/gmail/qr-signup.mjs', decode: qrSignupMod.decodeQrFromPage }
    ];

    for (const { name, decode } of decoders) {
        // 1. Primary valid data:image/png inline <img> -> decodes without needing full-page screenshot
        const p1 = createQrDomMockPage({
            imgSrcs: [`data:image/png;base64,${inlineQrBuf.toString('base64')}`],
            screenshotBuf: fullPageShotBuf
        });
        assert.equal(await decode(p1), targetUrlA, `[${name}] primary inline data:image/png must decode`);
        assert.equal(p1.getScreenshotCalls(), 0, `[${name}] primary inline decode must not take redundant full-page screenshot`);

        // 2. Canvas-rendered QR (zero <img> elements on page) -> must fall back to full-page PNG screenshot
        const p2 = createQrDomMockPage({ imgSrcs: [], screenshotBuf: fullPageShotBuf });
        assert.equal(await decode(p2), targetUrlB, `[${name}] Canvas-only QR (no <img>) must decode via full-page screenshot fallback`);
        assert.equal(p2.getScreenshotCalls(), 1);

        // 3. SVG data:image/svg+xml & blob: URLs -> must fall back to full-page PNG screenshot
        const p3 = createQrDomMockPage({
            imgSrcs: [
                'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=',
                'blob:https://accounts.google.com/9f1c2e3a-1111-4222-8333-abcdef123456'
            ],
            screenshotBuf: fullPageShotBuf
        });
        assert.equal(await decode(p3), targetUrlB, `[${name}] SVG/blob QR must decode via full-page screenshot fallback`);

        // 4. Preceding non-QR data:image/png logo/tracking pixel followed by actual QR data:image/png <img>
        const p4 = createQrDomMockPage({
            imgSrcs: [
                `data:image/png;base64,${tiny1x1IconBuf.toString('base64')}`,
                `data:image/png;base64,${inlineQrBuf.toString('base64')}`
            ],
            screenshotThrows: true
        });
        assert.equal(
            await decode(p4),
            targetUrlA,
            `[${name}] must inspect subsequent data:image/png <img> elements when first inline PNG is a non-QR icon`
        );

        // 5. Corrupt / truncated data:image/png base64 -> must NOT throw and must recover via full-page screenshot fallback
        const p5 = createQrDomMockPage({
            imgSrcs: ['data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAUA_CORRUPT_TRUNCATED!!!'],
            screenshotBuf: fullPageShotBuf
        });
        assert.equal(await decode(p5), targetUrlB, `[${name}] corrupt inline data:image/png must fall back to full-page screenshot`);

        // 6. Both inline & screenshot fail / blank -> returns '' safely without throwing
        const p6 = createQrDomMockPage({
            imgSrcs: ['data:image/png;base64,NOT_A_PNG'],
            screenshotThrows: true
        });
        assert.equal(await decode(p6), '', `[${name}] dual failure must safely return empty string`);
    }

    // 7. waitForQr delayed appearance + waitForPhoneScan regex-special pathname & AbortSignal cancellation
    let pollRound = 0;
    const delayedPage = createQrDomMockPage({ imgSrcs: [], screenshotBuf: tiny1x1IconBuf });
    const origShot = delayedPage.screenshot.bind(delayedPage);
    delayedPage.screenshot = async () => {
        pollRound += 1;
        return pollRound >= 3 ? fullPageShotBuf : origShot();
    };
    assert.equal(await qrVerifyMod.waitForQr(delayedPage, { tries: 5, gapMs: 1 }), targetUrlB);
    assert.equal(pollRound, 3);

    // Regex metacharacters in start pathname must be escaped in default blockedRe, and advancing URL returns new path
    const scanPage = createQrDomMockPage({ pathname: '/signin/v2/challenge/dpv(1)+[test]' });
    let scanChecks = 0;
    scanPage.waitForTimeout = async () => {
        scanChecks += 1;
        if (scanChecks >= 2) scanPage.setPathname('/signin/v2/createpassword');
    };
    const nextPath = await qrVerifyMod.waitForPhoneScan(scanPage, { timeoutMs: 2000 });
    assert.equal(nextPath, '/signin/v2/createpassword');

    // AbortSignal cancellation must immediately abort waitForPhoneScan
    const ac = new AbortController();
    ac.abort(new Error('CHAOS_QR_ABORT'));
    await assert.rejects(
        () => qrVerifyMod.waitForPhoneScan(scanPage, { timeoutMs: 5000, signal: ac.signal }),
        /CHAOS_QR_ABORT/
    );
});

// ---------------------------------------------------------------------------
// Suite 1B: QR Fingerprint Coherence Hard-Gate & Username Collision Resolution (b1d4415)
// ---------------------------------------------------------------------------
test(`Historical Chaos 1B (seed=${CHAOS_SEED}) [b1d4415]: assertFingerprintCoherent blocks OS/platform contradictions & impossible core counts (FINGERPRINT_INCOHERENT); resolveUsernameIfTaken resolves collisions without infinite loop`, async () => {
    const { assertFingerprintCoherent, resolveUsernameIfTaken, randomUsername, randomPassword, randomIdentity } = qrSignupMod;

    const mockProbePage = (probeResult, shouldThrow = false) => ({
        evaluate: async () => {
            if (shouldThrow) throw new Error('Execution context destroyed');
            return probeResult;
        }
    });

    // 1. Coherent baselines MUST pass
    const coherentMatrix = [
        { ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'MacIntel', cores: 8 },
        { ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'MacIntel', cores: 16 },
        { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Win32', cores: 8 },
        { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Win32', cores: 32 },
        { ua: 'Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Linux x86_64', cores: 16 }
    ];
    for (const c of coherentMatrix) {
        const res = await assertFingerprintCoherent(mockProbePage(c));
        assert.equal(res.ok, true, `Coherent profile ${JSON.stringify(c)} must pass`);
        assert.equal(res.cores, c.cores);
    }

    // Unreadable page degrades gracefully with skipped: true
    const skipped = await assertFingerprintCoherent(mockProbePage(null, true));
    assert.deepEqual(skipped, { ok: true, skipped: true });

    // 2. Incoherent profiles MUST throw err.code === 'FINGERPRINT_INCOHERENT' (zero fake greens!)
    const incoherentMatrix = [
        {
            label: 'macOS UA with 24 cores (Apple Silicon leak)',
            probe: { ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'MacIntel', cores: 24 }
        },
        {
            label: 'macOS platform with 18 cores',
            probe: { ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'MacIntel', cores: 18 }
        },
        {
            label: 'Windows UA with 64 server cores',
            probe: { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Win32', cores: 64 }
        },
        {
            label: 'Windows UA paired with MacIntel navigator.platform contradiction',
            probe: { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'MacIntel', cores: 8 }
        },
        {
            label: 'Macintosh UA paired with Win32 navigator.platform contradiction',
            probe: { ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Win32', cores: 8 }
        },
        {
            label: 'Macintosh UA paired with Linux x86_64 navigator.platform contradiction',
            probe: { ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Linux x86_64', cores: 8 }
        },
        {
            label: 'zero / missing hardwareConcurrency (cores=0)',
            probe: { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Win32', cores: 0 }
        },
        {
            label: 'negative hardwareConcurrency (cores=-4)',
            probe: { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Win32', cores: -4 }
        },
        {
            label: 'fractional non-integer hardwareConcurrency (cores=3.5)',
            probe: { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Win32', cores: 3.5 }
        }
    ];
    for (const tc of incoherentMatrix) {
        await assert.rejects(
            () => assertFingerprintCoherent(mockProbePage(tc.probe)),
            (err) => err && err.code === 'FINGERPRINT_INCOHERENT',
            `Incoherent case [${tc.label}] MUST throw FINGERPRINT_INCOHERENT`
        );
    }

    // [P1-15] Positive desktop UA -> navigator.platform checks (block empty "", "iPhone", "FreeBSD", "Linux Android")
    for (const badPlatProbe of [
        { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: '', cores: 8 },
        { ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'iPhone', cores: 8 },
        { ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:146.0) Gecko/20100101 Firefox/146.0', platform: '', cores: 8 },
        { ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'FreeBSD amd64', cores: 8 },
        { ua: 'Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0', platform: 'Linux armv8l Android', cores: 8 }
    ]) {
        await assert.rejects(
            () => assertFingerprintCoherent(mockProbePage(badPlatProbe)),
            (err) => err && err.code === 'FINGERPRINT_INCOHERENT',
            `[P1-15] Empty/mobile/foreign platform ${JSON.stringify(badPlatProbe.platform)} must throw FINGERPRINT_INCOHERENT`
        );
    }

    // [P1-15] fillSignupForm: taken presetUsername MUST rotate to randomUsername() on retry,
    //         and incomplete password stage MUST throw without writing fake 'form-done' to QR ledger!
    {
        const { fillSignupForm } = qrSignupMod;
        const isolatedQrLedger = path.join(tmpRoot, `qr-ledger-${CHAOS_SEED}.jsonl`);
        const makeSignupMockPage = ({ alwaysRejectUsername = false, recoverAfterFirstUsername = false, ConcurrentInterleave = false } = {}) => {
            let stage = 'name';
            const triedUsernames = [];
            let pwFills = 0;
            return {
                triedUsernames,
                getPwFills: () => pwFills,
                waitForSelector: async () => {},
                waitForTimeout: async () => {},
                evaluate: async () => stage,
                locator: (sel) => {
                    const obj = {
                        fill: async (val) => {
                            if (sel === 'input[name="Username"]') triedUsernames.push(val);
                            if (sel === 'input[type="password"]') pwFills += 1;
                        },
                        count: async () => (sel === 'input[type="password"]' ? 2 : 1),
                        nth: () => ({
                            click: async () => {},
                            fill: async () => { pwFills += 1; }
                        }),
                        first: () => ({
                            click: async () => {
                                if (stage === 'name') stage = 'birthday';
                                else if (stage === 'birthday') stage = 'username';
                                else if (stage === 'username') {
                                    if (!alwaysRejectUsername && (!recoverAfterFirstUsername || triedUsernames.length >= 2)) {
                                        stage = 'password';
                                    }
                                } else if (stage === 'password') {
                                    stage = null; // advanced to QR verification screen
                                    if (ConcurrentInterleave) {
                                        fs.mkdirSync(path.dirname(isolatedQrLedger), { recursive: true });
                                        fs.appendFileSync(isolatedQrLedger, JSON.stringify({ email: 'other.worker@gmail.com', password: 'pw' }) + '\n');
                                    }
                                }
                            }
                        }),
                        filter: () => obj
                    };
                    return obj;
                }
            };
        };

        // Case A: presetUsername is permanently taken across all 6 rounds -> rotates away from presetUsername AND throws USERNAME_TAKEN without writing ledger
        const pBlocked = makeSignupMockPage({ alwaysRejectUsername: true });
        await assert.rejects(
            () => fillSignupForm(pBlocked, { username: 'takenpreset123', ledgerPath: isolatedQrLedger }),
            (err) => err && err.code === 'USERNAME_TAKEN'
        );
        assert.equal(pBlocked.triedUsernames[0], 'takenpreset123');
        assert.ok(pBlocked.triedUsernames.slice(1).every((u) => u !== 'takenpreset123'), '[P1-15] Retry rounds must rotate away from taken presetUsername');
        assert.equal(pBlocked.getPwFills(), 0);
        assert.equal(fs.existsSync(isolatedQrLedger), false, '[P1-15] Failed username stage MUST NEVER write fake form-done to ledger');

        // Case B: presetUsername taken on round 1 -> rotates on round 2 -> fills password -> advances & persists real email
        const pRecovered = makeSignupMockPage({ recoverAfterFirstUsername: true, ConcurrentInterleave: true });
        const doneRes = await fillSignupForm(pRecovered, { username: 'takenpreset123', ledgerPath: isolatedQrLedger });
        assert.notEqual(doneRes.email, 'takenpreset123@gmail.com');
        assert.ok(pRecovered.getPwFills() >= 2);
        const ledgerRows = fs.readFileSync(isolatedQrLedger, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
        assert.equal(ledgerRows.some((r) => r.email === doneRes.email && r.stage === 'form-done'), true);
    }

    // 3. Identity / credential generator invariants across 100 samples
    for (let i = 0; i < 100; i += 1) {
        const u = randomUsername();
        assert.match(u, /^[a-z]{4}\d{6}$/);
        const pw = randomPassword();
        assert.match(pw, /^[A-Za-z]/, 'Password must start with ASCII letter');
        assert.ok(pw.length >= 14 && /[A-Z]/.test(pw) && /[a-z]/.test(pw) && /\d/.test(pw) && /[!@#$%&*?]/.test(pw));
        const id = randomIdentity();
        assert.ok(id.firstName && id.lastName && ['Female', 'Male'].includes(id.gender));
        assert.ok(Number(id.birthday.day) >= 1 && Number(id.birthday.day) <= 28);
    }

    // 4. resolveUsernameIfTaken collision state machine (collision -> retry -> resolved vs 3-round cap)
    let inputVal = 'takenuser123';
    let collisionsLeft = 1;
    const collisionPage = {
        waitForTimeout: async () => {},
        evaluate: async (fn) => {
            const src = Function.prototype.toString.call(fn);
            if (src.includes('innerText')) {
                return collisionsLeft > 0 ? 'That username is taken. Try another.' : 'Create a strong password';
            }
            return inputVal;
        },
        locator: (sel) => ({
            first: () => ({
                count: async () => 1,
                click: async () => {
                    if (sel.includes('Next') && inputVal && inputVal !== 'takenuser123') {
                        collisionsLeft -= 1;
                    }
                },
                fill: async (v) => { inputVal = v; },
                type: async (v) => { inputVal = v; }
            })
        })
    };
    const resolved = await resolveUsernameIfTaken(collisionPage);
    assert.equal(resolved.resolved, true);
    assert.equal(resolved.rounds, 1);
    assert.ok(resolved.username && resolved.username !== 'takenuser123');

    // Persistent collision caps strictly at 3 rounds (no infinite loop)
    collisionsLeft = 99;
    const exhausted = await resolveUsernameIfTaken(collisionPage);
    assert.deepEqual(exhausted, { resolved: false, rounds: 3 });
});

// ---------------------------------------------------------------------------
// Suite 2A: Tunnel SN/IP Lock & "Empty Probe != Consistent" Chaos (15d2aa6, b32875a, 9003cc6)
// ---------------------------------------------------------------------------
test(`Historical Chaos 2A (seed=${CHAOS_SEED}) [15d2aa6/b32875a/9003cc6]: judgeExit never treats empty/null/HTML/malformed probe as consistent, hard-rejects SN drift or missing SN, and handles partial exitOrg+exitCity carrier drift offline`, async () => {
    const { judgeExit } = accountProfileMod;
    const origPath = process.env.PATH || '';
    const curlShimDir = path.join(tmpRoot, 'no-curl-bin-2a');
    const curlHitsFile = path.join(curlShimDir, 'hits.log');
    fs.mkdirSync(curlShimDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
        path.join(curlShimDir, 'curl'),
        `#!/bin/sh\necho "$@" >> "${curlHitsFile}"\nexit 28\n`,
        { mode: 0o755 }
    );
    process.env.PATH = `${curlShimDir}:${origPath}`;

    try {
        let externalLookupCalls = 0;

        const ipCatalog = new Map([
            ['116.97.109.204', { org: 'AS45899 VNPT Corp', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' }],
            ['116.97.110.55', { org: '  as45899 vnpt corp ', city: 'ho chi minh city', region: 'Ho Chi Minh', country: 'vn' }],
            ['14.161.22.88', { org: 'AS45899 VNPT Corp', city: 'Hanoi', region: 'Hanoi', country: 'VN' }],
            ['171.244.10.9', { org: 'AS7552 Viettel Group', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' }]
        ]);
        const mockMetaLookup = async (ip) => {
            externalLookupCalls += 1;
            return ipCatalog.get(ip) || null;
        };

        const baseRecord = {
            email: 'yki539039@gmail.com',
            exit: 'F2LVF9E5JCM4',
            exitIp: '116.97.109.204',
            exitOrg: 'AS45899 VNPT Corp',
            exitCity: 'Ho Chi Minh City',
            exitCountry: 'VN'
        };

        // 1. Empty / null / whitespace / timeout / HTML error / truncated IP probes MUST NEVER return 'same' or 'drift',
        //    and MUST NOT invoke external ipinfo lookup on non-IP garbage strings!
        const badProbes = [
            '',
            '   ',
            '\n\t',
            null,
            undefined,
            'FAIL',
            '<html><head><title>502 Bad Gateway</title></head></html>',
            'curl: (28) Operation timed out after 12001 milliseconds',
            '116.97.109',
            '999.999.999.999',
            '116.97.109.204/../../evil'
        ];
        for (const badIp of badProbes) {
            const beforeCalls = externalLookupCalls;
            const v = await judgeExit(baseRecord, { sn: 'F2LVF9E5JCM4', ip: badIp }, () => {}, { metaLookup: mockMetaLookup });
            assert.notEqual(v.verdict, 'same', `Bad probe ${JSON.stringify(badIp)} MUST NEVER be judged 'same'`);
            assert.notEqual(v.verdict, 'drift', `Bad probe ${JSON.stringify(badIp)} MUST NEVER be judged 'drift'`);
            assert.equal(v.verdict, 'dead', `Empty/malformed probe ${JSON.stringify(badIp)} must be judged 'dead', got '${v.verdict}'`);
            assert.equal(externalLookupCalls, beforeCalls, `Malformed probe ${JSON.stringify(badIp)} must not trigger IP metadata lookup`);
        }
        const externalCurlHits = fs.existsSync(curlHitsFile)
            ? fs.readFileSync(curlHitsFile, 'utf8').trim().split('\n').filter(Boolean).length
            : 0;
        assert.equal(externalCurlHits, 0, 'judgeExit must NEVER spawn external curl to ipinfo.io/ip-api.com on malformed probes');

        // 2. SN drift OR missing current.sn MUST be hard-rejected (even if IP happens to match!)
        for (const badSn of ['F4GV3K76HG6Y', 'vn-a06', '', '   ', null, undefined]) {
            const v = await judgeExit(baseRecord, { sn: badSn, ip: '116.97.109.204' }, () => {}, { metaLookup: mockMetaLookup });
            assert.equal(
                v.verdict,
                'foreign',
                `Mismatched or missing current.sn=${JSON.stringify(badSn)} MUST be rejected as 'foreign' even when IP matches`
            );
        }

        // 3. Missing ledger exit SN or exitIp, or null/undefined record/current -> 'unknown' without throwing
        for (const [rec, cur] of [
            [null, { sn: 'F2LVF9E5JCM4', ip: '116.97.109.204' }],
            [baseRecord, null],
            [{ email: 'a@gmail.com', exit: '', exitIp: '116.97.109.204' }, { sn: 'F2LVF9E5JCM4', ip: '116.97.109.204' }],
            [{ email: 'a@gmail.com', exit: 'F2LVF9E5JCM4', exitIp: '' }, { sn: 'F2LVF9E5JCM4', ip: '116.97.109.204' }]
        ]) {
            const v = await judgeExit(rec, cur, () => {}, { metaLookup: mockMetaLookup });
            assert.equal(v.verdict, 'unknown');
        }

        // 4. Exact SN + exact IP -> 'same'
        const exact = await judgeExit(baseRecord, { sn: 'F2LVF9E5JCM4', ip: '116.97.109.204' }, () => {}, { metaLookup: mockMetaLookup });
        assert.equal(exact.verdict, 'same');
        assert.equal(exact.prevIp, '116.97.109.204');

        // 5. Same SN + same carrier + same city IP drift — including partial ledger rows from keepalive/open-account
        //    that recorded exitOrg + exitCity WITHOUT exitCountry!
        const partialLedgerRecord = {
            email: 'yki539039@gmail.com',
            exit: 'F2LVF9E5JCM4',
            exitIp: '116.97.109.204',
            exitOrg: 'AS45899 VNPT Corp',
            exitCity: 'Ho Chi Minh City'
            // exitCountry intentionally omitted, matching keepalive.mjs:97 & open-account.mjs:133!
        };
        const driftSameCarrier = await judgeExit(
            partialLedgerRecord,
            { sn: 'F2LVF9E5JCM4', ip: '116.97.110.55' },
            () => {},
            { metaLookup: mockMetaLookup }
        );
        assert.equal(
            driftSameCarrier.verdict,
            'drift',
            `Same-SN same-carrier same-city drift with omitted exitCountry must be allowed as 'drift', got ${JSON.stringify(driftSameCarrier)}`
        );

        // 6. Same SN + different city (Hanoi) or different carrier (Viettel) -> 'foreign'
        const driftDiffCity = await judgeExit(
            partialLedgerRecord,
            { sn: 'F2LVF9E5JCM4', ip: '14.161.22.88' },
            () => {},
            { metaLookup: mockMetaLookup }
        );
        assert.equal(driftDiffCity.verdict, 'foreign');

        const driftDiffCarrier = await judgeExit(
            partialLedgerRecord,
            { sn: 'F2LVF9E5JCM4', ip: '171.244.10.9' },
            () => {},
            { metaLookup: mockMetaLookup }
        );
        assert.equal(driftDiffCarrier.verdict, 'foreign');

        // 7. [P1-13] Single-field partial ledger (only exitOrg OR only exitCity), case-insensitive SN, and equivalent IPv6 notation
        const orgOnlyDrift = await judgeExit(
            { exit: 'F2LVF9E5JCM4', exitIp: '116.97.109.204', exitOrg: 'AS45899 VNPT Corp' },
            { sn: 'f2lvf9e5jcm4', ip: '116.97.110.55' },
            () => {},
            { metaLookup: mockMetaLookup }
        );
        assert.equal(orgOnlyDrift.verdict, 'drift', '[P1-13] Single-field exitOrg-only ledger + lowercase SN must lookup missing city and allow same-carrier drift');

        const ipv6LookupsBefore = externalLookupCalls;
        const ipv6Same = await judgeExit(
            { exit: 'VN-IPV6-01', exitIp: '2001:DB8::1' },
            { sn: 'vn-ipv6-01', ip: '2001:0db8:0000:0000:0000:0000:0000:0001' },
            () => {},
            { metaLookup: mockMetaLookup }
        );
        assert.equal(ipv6Same.verdict, 'same', '[P1-13] Equivalent compressed vs expanded IPv6 + mixed-case SN must return same');
        assert.equal(externalLookupCalls, ipv6LookupsBefore, 'Equivalent IPv6 must short-circuit as same before external lookup');
        const finalCurlHits = fs.existsSync(curlHitsFile)
            ? fs.readFileSync(curlHitsFile, 'utf8').trim().split('\n').filter(Boolean).length
            : 0;
        assert.equal(finalCurlHits, 0);
    } finally {
        process.env.PATH = origPath;
    }
});

// ---------------------------------------------------------------------------
// Suite 2B: Hard IP Guard Refusal & http2socks --upstream CONNECT Retry Backoff (9003cc6, b1d4415)
// ---------------------------------------------------------------------------
test(`Historical Chaos 2B (seed=${CHAOS_SEED}) [9003cc6/b1d4415]: open-account.mjs refuses missing tunnel SN with exit(2) when V_ALLOW_IP_CHANGE!=1; http2socks.mjs --upstream retries transient SOCKS5 CONNECT rejections`, async () => {
    // 1. open-account.mjs HARD_IP_GUARD subprocess verification in isolated HOME
    const fakeHome = path.join(tmpRoot, `fake-home-${CHAOS_SEED}`);
    fs.mkdirSync(path.join(fakeHome, '.local', 'state', 'gmail-account-creator', 'profiles'), { recursive: true });
    const guardRun = await new Promise((resolve) => {
        const child = spawn(process.execPath, [path.join(REPO_ROOT, 'ops', 'scripts', 'open-account.mjs')], {
            env: {
                ...process.env,
                HOME: fakeHome,
                CAMOUFOX_STORAGE_DIR: path.join(fakeHome, '.local', 'state', 'gmail-account-creator', 'profiles'),
                CAMOUFOX_PROFILES_DIR: path.join(fakeHome, '.local', 'state', 'gmail-account-creator', 'profiles'),
                V_EMAIL: `untracked.guard.${CHAOS_SEED}@gmail.com`,
                V_SN: '',
                V_ALLOW_IP_CHANGE: '0'
            },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        let out = '';
        child.stdout.on('data', (d) => { out += d; });
        child.stderr.on('data', (d) => { out += d; });
        child.on('exit', (code) => resolve({ code, out }));
    });
    assert.equal(guardRun.code, 2, `open-account.mjs must exit(2) when signup tunnel SN is missing; output=${guardRun.out}`);
    assert.match(guardRun.out, /拒绝打开：找不到建号隧道记录/);

    // 2. http2socks.mjs --upstream with transient SOCKS5 CONNECT rejections (rejects first 2 attempts, succeeds on 3rd)
    let socksAttempts = 0;
    const socksSockets = new Set();
    const mockSocksServer = net.createServer((sock) => {
        socksSockets.add(sock);
        sock.once('close', () => socksSockets.delete(sock));
        sock.on('error', () => {});
        let stage = 0;
        sock.on('data', (chunk) => {
            if (stage === 0 && chunk[0] === 0x05) {
                stage = 1;
                sock.write(Buffer.from([0x05, 0x02])); // username/password auth
                return;
            }
            if (stage === 1 && chunk[0] === 0x01) {
                stage = 2;
                sock.write(Buffer.from([0x01, 0x00])); // auth ok
                return;
            }
            if (stage === 2 && chunk[0] === 0x05 && chunk[1] === 0x01) {
                socksAttempts += 1;
                if (socksAttempts < 3) {
                    // Reject first 2 CONNECT attempts with general SOCKS failure (0x01)
                    sock.end(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                    return;
                }
                stage = 3;
                sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                return;
            }
            if (stage === 3) {
                sock.end('UPSTREAM_TUNNEL_OK\n');
            }
        });
    });
    await new Promise((resolve) => mockSocksServer.listen(0, '127.0.0.1', resolve));
    const socksPort = mockSocksServer.address().port;

    // Pick a free port for http2socks
    const freePortSrv = net.createServer();
    await new Promise((resolve) => freePortSrv.listen(0, '127.0.0.1', resolve));
    const h2sPort = freePortSrv.address().port;
    await new Promise((resolve) => freePortSrv.close(resolve));

    const h2sChild = spawn(
        process.execPath,
        [
            path.join(REPO_ROOT, 'ops', 'scripts', 'http2socks.mjs'),
            '--upstream',
            `socks5h://scanner+F2TEST:secretPass@127.0.0.1:${socksPort}`,
            '--port',
            String(h2sPort)
        ],
        {
            env: { ...process.env, H2S_RETRY: '3' },
            stdio: ['ignore', 'pipe', 'pipe']
        }
    );

    try {
        await new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error('http2socks startup timeout')), 4000);
            let outBuf = '';
            h2sChild.stdout.on('data', (d) => {
                outBuf += String(d);
                if (outBuf.includes('局域网可用地址:')) {
                    clearTimeout(timer);
                    resolve();
                }
            });
            h2sChild.once('exit', (code) => {
                clearTimeout(timer);
                reject(new Error(`http2socks exited early (${code})`));
            });
        });

        // Issue HTTP CONNECT to public target 198.51.100.88:443 through http2socks
        const tunnelReply = await new Promise((resolve, reject) => {
            const clientSock = net.connect({ host: '127.0.0.1', port: h2sPort }, () => {
                clientSock.write('CONNECT 198.51.100.88:443 HTTP/1.1\r\nHost: 198.51.100.88:443\r\n\r\n');
            });
            let buf = '';
            let sentPayload = false;
            clientSock.on('data', (d) => {
                buf += d.toString('utf8');
                if (!sentPayload && buf.includes('200 Connection Established\r\n\r\n')) {
                    sentPayload = true;
                    clientSock.write('PING_THROUGH_RETRY\n');
                }
            });
            clientSock.on('end', () => resolve(buf));
            clientSock.on('error', reject);
        });

        assert.equal(socksAttempts, 3, 'http2socks must retry transient SOCKS5 rejections up to 3rd attempt');
        assert.match(tunnelReply, /200 Connection Established/);
        assert.match(tunnelReply, /UPSTREAM_TUNNEL_OK/);
    } finally {
        try { h2sChild.kill('SIGKILL'); } catch { /* ignore */ }
        for (const s of [...socksSockets]) { try { s.destroy(); } catch { /* ignore */ } }
        await new Promise((resolve) => mockSocksServer.close(() => resolve()));
    }
});

// ---------------------------------------------------------------------------
// Suite 3A: VPhone Normalized [0..1] Touch Clamping & NaN Defense (1f46de5)
// ---------------------------------------------------------------------------
test(`Historical Chaos 3A (seed=${CHAOS_SEED}) [1f46de5]: vphone-gate tapDevice enforces strict [0..1] clamping, blocks NaN/Infinity touches, and isMostlyBlank ignores titlebar/toolbar chrome`, async () => {
    const touchEvents = [];
    let rejectedTouches = 0;

    const mockVphone = await startLocalHttpServer((req, res) => {
        const auth = req.headers.authorization || '';
        if (auth !== 'Bearer chaos-vphone-token') {
            res.writeHead(401, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ code: 'unauthorized' }));
            return;
        }
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
            if (req.method === 'POST' && req.url === '/v1/input/touch') {
                const body = JSON.parse(raw || '{}');
                const validCoord = (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1;
                if (!validCoord(body.x) || !validCoord(body.y)) {
                    rejectedTouches += 1;
                    res.writeHead(400, { 'content-type': 'application/json' });
                    res.end(JSON.stringify({ code: 'failed', message: 'normalized coordinates 0..1 required' }));
                    return;
                }
                touchEvents.push(body);
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ ok: true }));
                return;
            }
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ result: 'ok' }));
        });
    });

    process.env.VPHONE_API = mockVphone.baseUrl;
    process.env.VPHONE_API_TOKEN = 'chaos-vphone-token';
    const vphoneMod = await import('../ops/scripts/vphone-gate.mjs');

    try {
        // 1. Standard mid-screen tap (196.5, 426) -> ~ (0.5, 0.5)
        touchEvents.length = 0;
        assert.equal(await vphoneMod.tapDevice(196.5, 426), true);
        assert.equal(touchEvents.length, 2);
        assert.equal(touchEvents[0].phase, 'down');
        assert.equal(touchEvents[1].phase, 'up');
        assert.ok(Math.abs(touchEvents[0].x - 0.5) <= 0.001 && Math.abs(touchEvents[0].y - 0.5) <= 0.001);

        // 2. Out-of-bounds negative & overflow pixel coordinates MUST be clamped to [0, 1] and accepted by /v1/input/touch
        const outOfBoundsCoords = [
            [-50, -100, 0, 0],
            [520, 1200, 1, 1],
            [-12, 426, 0, 0.5],
            [393, 9999, 1, 1],
            [0, 852, 0, 1]
        ];
        for (const [dx, dy, expectX, expectY] of outOfBoundsCoords) {
            touchEvents.length = 0;
            const ok = await vphoneMod.tapDevice(dx, dy);
            assert.equal(ok, true, `Out-of-bounds tapDevice(${dx}, ${dy}) must clamp to [0..1] and succeed`);
            assert.equal(rejectedTouches, 0, `Mock vphone must receive 0 un-clamped out-of-range coordinates`);
            assert.equal(touchEvents.length, 2);
            assert.equal(touchEvents[0].x, expectX);
            assert.equal(touchEvents[0].y, expectY);
            assert.equal(touchEvents[1].x, expectX);
            assert.equal(touchEvents[1].y, expectY);
        }

        // 3. Adversarial NaN / Infinity / undefined / non-numeric coordinates MUST fast-fail (false) without sending null JSON touches
        const invalidCoords = [
            [Number.NaN, 100],
            [100, Number.NaN],
            [Number.POSITIVE_INFINITY, 200],
            [200, Number.NEGATIVE_INFINITY],
            [undefined, 100],
            ['not-a-number', 200]
        ];
        for (const [badX, badY] of invalidCoords) {
            touchEvents.length = 0;
            const ok = await vphoneMod.tapDevice(badX, badY);
            assert.equal(ok, false, `Invalid tapDevice(${String(badX)}, ${String(badY)}) must return false`);
            assert.equal(touchEvents.length, 0, 'Invalid non-finite coordinates must not emit touch requests');
            assert.equal(rejectedTouches, 0, 'Invalid non-finite coordinates must be blocked client-side before HTTP POST');
        }

        // 4. isMostlyBlank skips top 12% titlebar + bottom 10% Safari toolbar
        const blankPngPath = path.join(tmpRoot, 'vphone-blank.png');
        const contentPngPath = path.join(tmpRoot, 'vphone-content.png');
        fs.writeFileSync(blankPngPath, renderSolidOrPatternPng({ blankContent: true }));
        fs.writeFileSync(contentPngPath, renderSolidOrPatternPng({ blankContent: false }));
        assert.equal(await vphoneMod.isMostlyBlank(blankPngPath), true, 'Uniform body with dark titlebar/toolbar must be detected as blank');
        assert.equal(await vphoneMod.isMostlyBlank(contentPngPath), false, 'Rendered body content must not be detected as blank');

        // 5. [P2-6] Synchronous capture() must genuinely block settleMs before invoking screencapture,
        //    and resolveNormalizedVisionTap must reject >1 pixel coordinates instead of clamping to (1, 1)
        const tCapture0 = Date.now();
        let capturedArgs = null;
        vphoneMod.capture(path.join(tmpRoot, 'sync-cap.png'), {
            settleMs: 35,
            execFn: (_cmd, args) => { capturedArgs = args; }
        });
        const captureElapsed = Date.now() - tCapture0;
        assert.ok(captureElapsed >= 25, `[P2-6] Synchronous capture(settleMs=35) must genuinely block before screencapture (elapsed=${captureElapsed}ms)`);
        assert.ok(Array.isArray(capturedArgs));

        assert.deepEqual(vphoneMod.resolveNormalizedVisionTap({ found: true, x: 0.5, y: 0.25 }), { devX: 197, devY: 213 });
        for (const badVisionHit of [
            { found: true, x: 196, y: 620 },
            { found: true, x: -0.1, y: 0.5 },
            { found: true, x: 0.5, y: 1.01 },
            { found: true, x: Number.NaN, y: 0.5 }
        ]) {
            assert.throws(
                () => vphoneMod.resolveNormalizedVisionTap(badVisionHit),
                RangeError,
                `[P2-6] Out-of-range vision tap ${JSON.stringify(badVisionHit)} must throw RangeError rather than clamping to (1, 1)`
            );
        }
    } finally {
        await mockVphone.close();
    }
});

// ---------------------------------------------------------------------------
// Suite 3B: SMS 30-Min Sliding-Window Card Freshness & DPV-SMS Edge Chaos (f9173fe)
// ---------------------------------------------------------------------------
test(`Historical Chaos 3B (seed=${CHAOS_SEED}) [f9173fe]: card-freshness 30-min sliding window ranks Tier A > B > C accurately under clock skew/negative latency, and dpv-sms handles protobuf bodies & 502/503 edge retries`, async () => {
    // 1. Import evaluateCardFreshness from ops/scripts/card-freshness.mjs (must NOT run top-level curl or process.exit on import!)
    const origExit = process.exit;
    const origPath = process.env.PATH || '';
    const curlShimDir = path.join(tmpRoot, 'no-curl-bin-3b');
    const curlHitsFile = path.join(curlShimDir, 'hits.log');
    fs.mkdirSync(curlShimDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
        path.join(curlShimDir, 'curl'),
        `#!/bin/sh\necho "$@" >> "${curlHitsFile}"\nexit 28\n`,
        { mode: 0o755 }
    );
    process.env.PATH = `${curlShimDir}:${origPath}`;
    let cardFreshnessMod;
    try {
        process.exit = (code) => {
            throw new Error(`ops/scripts/card-freshness.mjs invoked top-level process.exit(${code}) on import`);
        };
        cardFreshnessMod = await import('../ops/scripts/card-freshness.mjs');
    } finally {
        process.exit = origExit;
        process.env.PATH = origPath;
    }
    const importCurlHits = fs.existsSync(curlHitsFile)
        ? fs.readFileSync(curlHitsFile, 'utf8').trim().split('\n').filter(Boolean).length
        : 0;
    assert.equal(importCurlHits, 0, 'ops/scripts/card-freshness.mjs must NOT spawn top-level curl on import');
    assert.equal(
        typeof cardFreshnessMod.evaluateCardFreshness,
        'function',
        'ops/scripts/card-freshness.mjs must export evaluateCardFreshness without executing top-level curl/exit on import'
    );

    const nowMs = Date.parse('2026-12-13T08:00:00.000Z');
    const isoAtOffsetSec = (offsetSec) => new Date(nowMs + offsetSec * 1000).toISOString();

    const syntheticTasks = [
        // Card A1: 2 fast deliveries inside 30m window (20s, 30s -> median 25s or 30s)
        { sys_device_uid: 'CARD_FAST_1', status: 'delivered', created_at: isoAtOffsetSec(-600), executed_at: isoAtOffsetSec(-580) },
        { sys_device_uid: 'CARD_FAST_1', status: 'pending', result_message: 'ok:sent_sms', created_at: isoAtOffsetSec(-300), executed_at: isoAtOffsetSec(-270) },
        // Card A2: 1 fast delivery right on exact -30m boundary (85s <= 90s)
        { sys_device_uid: 'CARD_FAST_2', status: 'delivered', created_at: isoAtOffsetSec(-1800), executed_at: isoAtOffsetSec(-1715) },
        // Card SKEW: clock-skewed negative latency (executed_at 20s BEFORE created_at!) -> MUST NOT be counted as fast Tier A!
        { sys_device_uid: 'CARD_CLOCK_SKEW', status: 'delivered', created_at: isoAtOffsetSec(-200), executed_at: isoAtOffsetSec(-220) },
        // Card HIST_ONLY (Tier B!): fast 8s delivery 45 minutes ago (outside 30m window), ZERO tasks inside 30m window!
        { sys_device_uid: 'CARD_HIST_TIER_B', status: 'delivered', created_at: isoAtOffsetSec(-2700), executed_at: isoAtOffsetSec(-2692) },
        // Card SLOW_FAIL (Tier C): historical fast 10s, but failed / slow (>90s) inside 30m window
        { sys_device_uid: 'CARD_FAIL_TIER_C', status: 'delivered', created_at: isoAtOffsetSec(-3600), executed_at: isoAtOffsetSec(-3590) },
        { sys_device_uid: 'CARD_FAIL_TIER_C', status: 'failed', result_message: 'smc_unreachable', created_at: isoAtOffsetSec(-120), executed_at: isoAtOffsetSec(-100) },
        { sys_device_uid: 'CARD_SLOW_OVER_90S', status: 'delivered', created_at: isoAtOffsetSec(-500), executed_at: isoAtOffsetSec(-320) }, // 180s > 90s
        // Malformed records without device uid or garbage timestamps must not crash
        { sys_device_uid: '', status: 'delivered', created_at: 'not-a-date', executed_at: 'not-a-date' },
        {}
    ];

    const report = cardFreshnessMod.evaluateCardFreshness(syntheticTasks, {
        nowMs,
        windowMin: 30,
        fastS: 90
    });

    assert.deepEqual(
        report.tierA,
        ['CARD_FAST_1', 'CARD_FAST_2'],
        `Tier A must contain ONLY genuine fast in-window cards sorted by median latency, got ${JSON.stringify(report.tierA)}`
    );
    assert.equal(
        report.tierA.includes('CARD_CLOCK_SKEW'),
        false,
        'Negative-latency clock-skewed task MUST NEVER qualify as Tier A fast delivery'
    );

    const tierBEntry = report.rows.find((r) => r.dev === 'CARD_HIST_TIER_B');
    assert.ok(tierBEntry, 'Idle card with historical fast delivery and 0 in-window tasks MUST be present in rows as Tier B');
    assert.equal(tierBEntry.tier, 'B', `Expected CARD_HIST_TIER_B to be Tier B, got ${tierBEntry?.tier}`);
    assert.equal(tierBEntry.histFast, 1);

    const tierCEntry = report.rows.find((r) => r.dev === 'CARD_FAIL_TIER_C');
    assert.equal(tierCEntry?.tier, 'C', 'Card with in-window failure and 0 in-window fast must be Tier C despite historical fast');

    // Empty Tier A detection when all cards in window failed
    const stallReport = cardFreshnessMod.evaluateCardFreshness(
        [{ sys_device_uid: 'CARD_DEAD', status: 'failed', created_at: isoAtOffsetSec(-60) }],
        { nowMs, windowMin: 30, fastS: 90 }
    );
    assert.deepEqual(stallReport.tierA, []);

    // [P2-6] Missing/NaN --window CLI argument or NaN options MUST NEVER promote 2020 historical tasks into Tier A!
    assert.equal(cardFreshnessMod.parsePositiveCliNum(['--window'], '--window', 30), 30);
    assert.equal(cardFreshnessMod.parsePositiveCliNum(['--window', '--fast', '90'], '--window', 30), 30);
    assert.equal(cardFreshnessMod.parsePositiveCliNum(['--window', '-5'], '--window', 30), 30);
    const nanSafeReport = cardFreshnessMod.evaluateCardFreshness(
        [{ sys_device_uid: 'OLD_2020_CARD', status: 'delivered', created_at: '2020-01-01T00:00:00Z', executed_at: '2020-01-01T00:00:10Z' }],
        { nowMs, windowMin: Number.NaN, fastS: Number.NaN }
    );
    assert.deepEqual(nanSafeReport.tierA, [], '[P2-6] NaN windowMin must default to 30m and never promote 2020 historical card to Tier A');
    assert.equal(nanSafeReport.rows[0]?.tier, 'B');
    const atomicReportTarget = path.join(tmpRoot, 'atomic-card-freshness.json');
    cardFreshnessMod.atomicWriteJsonReportSync(atomicReportTarget, nanSafeReport, 0o600);
    assert.deepEqual(JSON.parse(fs.readFileSync(atomicReportTarget, 'utf8')).tierA, []);

    // [P2-6] dpv-sms anchored hostname check (blocks query-param spoof) + 504 retry + >20 queue limit
    assert.equal(dpvSmsMod.isDpvAccountHostUrl('https://accounts.google.com/v3/signin/challenge/dpv'), true);
    assert.equal(dpvSmsMod.isDpvAccountHostUrl('https://evil.example.com/cb?continue=https://accounts.google.com'), false);

    // 2. dpv-sms.mjs parseSmsTargetFromBody + sendSmsViaEdge 502/503 retry + waitSmsResult polling
    const { parseSmsTargetFromBody, sendSmsViaEdge, waitSmsResult } = dpvSmsMod;
    const validBatchBody = `)]}'\n\n148\n[["wrb.fr","MTflnb","[\\"+27639092022\\",\\"Send this message without editing. (v0fKwNRfusyt)\\"]",null,null,null,"generic"]]`;
    assert.deepEqual(parseSmsTargetFromBody(validBatchBody), {
        number: '+27639092022',
        body: 'Send this message without editing. (v0fKwNRfusyt)'
    });
    for (const badBody of [null, undefined, '', '<html>error</html>', '[["wrb.fr","MTflnb","[\\"not-a-phone\\",\\"x\\"]",null]]']) {
        assert.equal(parseSmsTargetFromBody(badBody), null);
    }

    let postCount = 0;
    let pollCount = 0;
    const receivedPayloads = [];
    const mockEdge = await startLocalHttpServer((req, res) => {
        if (req.method === 'POST' && req.url === '/api/v1/sms/tasks') {
            let raw = '';
            req.on('data', (c) => { raw += c; });
            req.on('end', () => {
                postCount += 1;
                receivedPayloads.push(JSON.parse(raw));
                if (postCount === 1) {
                    res.writeHead(502, { 'content-type': 'application/json' });
                    res.end(JSON.stringify({ error: 'bad_gateway' }));
                    return;
                }
                res.writeHead(201, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ task_id: 'task-chaos-901' }));
            });
            return;
        }
        if (req.method === 'GET' && req.url.startsWith('/api/v1/sms/tasks')) {
            pollCount += 1;
            const status = pollCount >= 2 ? 'delivered' : 'queued';
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ items: [{ task_id: 'task-chaos-901', status }] }));
            return;
        }
        res.writeHead(404);
        res.end();
    });

    try {
        const sent = await sendSmsViaEdge(mockEdge.baseUrl, {
            sn: 'DX3WN9YEHFY7',
            number: '+27639092022',
            body: 'Send this message (tok)',
            attempts: 2,
            retryDelayMs: 10
        });
        assert.equal(sent.ok, true);
        assert.equal(postCount, 2, 'sendSmsViaEdge must retry 502 Bad Gateway');
        assert.equal(receivedPayloads[0].service_center, 'SMS', 'service_center must strictly equal SMS (never iMessage)');

        const finalTask = await waitSmsResult(mockEdge.baseUrl, 'task-chaos-901', { timeoutMs: 2000, stepMs: 15 });
        assert.equal(finalTask?.status, 'delivered');
        assert.equal(pollCount, 2);
    } finally {
        await mockEdge.close();
    }
});

// ---------------------------------------------------------------------------
// Suite 4A: Vision Capability Probing, Page-vs-ElementHandle shot() & Arkose Main-Doc-First (369e38f, c24edb2, 76592b2)
// ---------------------------------------------------------------------------
test(`Historical Chaos 4A (seed=${CHAOS_SEED}) [369e38f/c24edb2/76592b2]: FlowRunner.trySolveWithVision prevents Page.boundingBox sync TypeError, falls back on zero-size clip boxes, prioritizes main-doc Arkose Start puzzle, and probes visionFallback for both matchDirectionVoted & classifyGrid`, async () => {
    const samplePng = renderSolidOrPatternPng({ width: 90, height: 90, blankContent: false });

    const buildVisionMockPage = ({
        mainDocHasStartPuzzle = false,
        iframeHasStartPuzzle = false,
        containerBoundingBox = 'none' // 'none' | 'zero-box' | 'valid-box'
    } = {}) => {
        const clickedScopes = [];
        let fullShots = 0;
        let clipShots = 0;

        const makeLocator = (scopeTag) => (sel) => ({
            first: () => ({
                count: async () => {
                    if (/Start puzzle/i.test(sel)) {
                        if (scopeTag === 'main') return mainDocHasStartPuzzle ? 1 : 0;
                        if (scopeTag === 'iframe') return iframeHasStartPuzzle ? 1 : 0;
                    }
                    return 0;
                },
                isVisible: async () => true,
                click: async () => { clickedScopes.push(`${scopeTag}:${sel}`); }
            })
        });

        const mainFrame = { url: () => 'https://www.figma.com/signup' };
        const arkoseIframe = {
            url: () => 'https://client-api.arkoselabs.com/fc/gc/',
            evaluate: async (fn) => {
                const src = Function.prototype.toString.call(fn);
                if (src.includes('childElementCount')) return true;
                if (src.includes('rc-imageselect')) return 'Select all images with crosswalks';
                return true;
            },
            locator: makeLocator('iframe'),
            waitForFunction: async () => {}
        };

        const page = {
            // Deliberately NO boundingBox property on Page (exact Playwright Page contract!)
            url: () => 'https://www.figma.com/signup',
            mainFrame: () => mainFrame,
            frames: () => [mainFrame, arkoseIframe],
            locator: makeLocator('main'),
            waitForFunction: async () => {},
            waitForTimeout: async () => {},
            mouse: { click: async () => {}, move: async () => {}, down: async () => {}, up: async () => {} },
            $: async () => (containerBoundingBox === 'valid-box'
                ? { boundingBox: async () => ({ x: 10, y: 10, width: 90, height: 90 }) }
                : null),
            screenshot: async (opts) => {
                if (opts && opts.clip) {
                    clipShots += 1;
                    if (opts.clip.width <= 0 || opts.clip.height <= 0 || !Number.isFinite(opts.clip.width)) {
                        throw new Error('Clipped area is either empty or outside the resulting image');
                    }
                    return samplePng;
                }
                fullShots += 1;
                return samplePng;
            }
        };

        return { page, clickedScopes, getStats: () => ({ fullShots, clipShots }) };
    };

    // 1. Arkose Start puzzle in main document (even when Arkose iframe also has one!) -> MUST click main document FIRST (369e38f),
    //    container missing -> shot(this.page) MUST NOT throw sync TypeError `el.boundingBox is not a function` (76592b2),
    //    and primary DeepSeek adapter lacking matchDirectionVoted MUST route to visionFallback Qwen adapter (c24edb2)!
    let fallbackDirCalled = 0;
    const h1 = buildVisionMockPage({ mainDocHasStartPuzzle: true, iframeHasStartPuzzle: true, containerBoundingBox: 'none' });
    const runner1 = new FlowRunner({
        page: h1.page,
        target: { id: 'figma', captcha: 'arkose', selectors: {} },
        env: { country: 'US' },
        identity: { email: 'a@b.com' },
        deps: {
            // DeepSeek primary: ONLY has askJson, NO matchDirectionVoted!
            vision: { askJson: async () => ({ ok: true }) },
            visionFallback: {
                matchDirectionVoted: async ({ imageBase64 }) => {
                    fallbackDirCalled += 1;
                    assert.ok(typeof imageBase64 === 'string' && imageBase64.length > 20);
                    return { reliable: false, reason: 'chaos-low-conf' };
                }
            }
        }
    });
    runner1.find = async () => null;
    assert.equal(await runner1.trySolveWithVision({}), false);
    assert.equal(h1.clickedScopes.length, 1);
    assert.equal(h1.clickedScopes[0].startsWith('main:'), true, 'Main document Start puzzle must take priority over iframe');
    assert.equal(fallbackDirCalled, 1, 'Must fall back to visionFallback.matchDirectionVoted when primary vision lacks it');
    assert.equal(h1.getStats().fullShots, 1, 'shot(this.page) must cleanly take full-page screenshot without boundingBox TypeError');

    // 2. Degenerate zero-size ElementHandle boundingBox ({ width: 0, height: 0 }) -> shot(el) must fall back to full-page screenshot!
    const h2 = buildVisionMockPage({ mainDocHasStartPuzzle: false, iframeHasStartPuzzle: true, containerBoundingBox: 'zero-box' });
    let dirCalls2 = 0;
    const runner2 = new FlowRunner({
        page: h2.page,
        target: { id: 'digitalocean', captcha: 'arkose', selectors: {} },
        env: { country: 'US' },
        identity: { email: 'a@b.com' },
        deps: {
            vision: null,
            visionFallback: {
                matchDirectionVoted: async () => {
                    dirCalls2 += 1;
                    return { reliable: false, reason: 'shell' };
                }
            }
        }
    });
    runner2.find = async (key) => (key === 'captchaFrames'
        ? { el: { boundingBox: async () => ({ x: 5, y: 5, width: 0, height: 0 }) } }
        : null);
    assert.equal(await runner2.trySolveWithVision({}), false);
    assert.equal(h2.clickedScopes[0]?.startsWith('iframe:'), true, 'Must fall back to iframe Start puzzle when absent in main document');
    assert.equal(dirCalls2, 1, 'Zero-size ElementHandle boundingBox must fall back to full-page screenshot rather than aborting vision');

    // 3. reCAPTCHA grid capability probing: primary DeepSeek lacks classifyGrid, visionFallback has classifyGrid -> must NOT throw TypeError!
    const h3 = buildVisionMockPage({ containerBoundingBox: 'valid-box' });
    let gridFallbackCalled = 0;
    const runner3 = new FlowRunner({
        page: h3.page,
        target: { id: 'notion', captcha: 'recaptcha-v2', selectors: {} },
        env: { country: 'US' },
        identity: { email: 'a@b.com' },
        deps: {
            vision: { askJson: async () => ({ ok: true }) }, // no classifyGrid!
            visionFallback: {
                classifyGrid: async ({ cells, target }) => {
                    gridFallbackCalled += 1;
                    assert.equal(cells.length, 9);
                    assert.equal(target, 'crosswalks');
                    return { ok: false, picked: [], reason: 'none-matched' };
                }
            }
        }
    });
    runner3.find = async (key) => (key === 'captchaFrames'
        ? { el: { boundingBox: async () => ({ x: 10, y: 10, width: 90, height: 90 }) } }
        : null);
    assert.equal(await runner3.trySolveWithVision({ gridSelector: '#rc-grid' }), false);
    assert.equal(gridFallbackCalled, 1, 'Grid captcha must probe [vision, visionFallback] for classifyGrid without TypeError');
});

// ---------------------------------------------------------------------------
// Suite 4B: Registry Optional Captcha/pressHold, waitVisible Regex URL Fuzzing & Windows CJK Fonts (292b3cf, 92dbfa9, 1a376f2, 5d60923)
// ---------------------------------------------------------------------------
test(`Historical Chaos 4B (seed=${CHAOS_SEED}) [292b3cf/92dbfa9/1a376f2/5d60923]: registry enforces 3x optional pressHold & optional post-submit captchas, waitVisible/waitVisibleLegacy preserve regex urlPattern semantics without SyntaxError crashes, and Windows CJK fonts stay active`, async () => {
    // 1. Registry historical structural invariants (292b3cf, 92dbfa9, 369e38f)
    const outlook = resolveTarget('outlook');
    const pressHoldSteps = outlook.flow.filter((s) => s.kind === 'pressHold');
    assert.equal(pressHoldSteps.length, 3, 'outlook flow must contain all 3 pressHold insertion points (after OTP, after birth, around name)');
    assert.equal(pressHoldSteps.every((s) => s.optional === true), true, 'All 3 pressHold steps must be optional: true');

    for (const targetId of ['notion', 'figma']) {
        const t = resolveTarget(targetId);
        const submitIdx = t.flow.findIndex((s) => s.kind === 'click' && s.to === 'submitButton');
        assert.ok(submitIdx >= 0, `${targetId} must have submitButton click step`);
        const postSubmitCaptcha = t.flow[submitIdx + 1];
        assert.equal(postSubmitCaptcha?.kind, 'captcha', `${targetId} must have post-submit captcha check`);
        assert.equal(postSubmitCaptcha?.optional, true, `${targetId} post-submit captcha MUST be optional: true to prevent false CAPTCHA_BLOCKED when no challenge pops`);
    }

    assert.equal(TARGETS.google.emailDomain, 'gmail.com');
    assert.equal(TARGETS.google.identityBound, true);

    // 2. FlowRunner.handlePressHold skip when absent
    let currentUrl = 'https://www.canva.com/templates?onboarding=1';
    const regexMockPage = {
        url: () => currentUrl,
        frames: () => [],
        waitForTimeout: async () => {},
        evaluate: async () => ({ hit: false, text: 'Add your name' }),
        locator: () => ({
            count: async () => 0,
            first: () => ({ count: async () => 0, isVisible: async () => false })
        })
    };
    const runner = new FlowRunner({
        page: regexMockPage,
        target: { id: 'canva', selectors: { dummyField: ['#never'] }, flow: [] },
        env: { country: 'US' },
        identity: { email: 'u@example.com' }
    });
    runner.debugSnapshot = async () => '';

    assert.equal(await runner.handlePressHold({ timeout: 5 }), false, 'handlePressHold must skip cleanly when challenge text is absent');

    // 3. waitVisible & waitVisibleLegacy regex urlPattern matching (1a376f2 — must NOT escape | ( ) ? ^ $ metacharacters!)
    const regexCases = [
        { pattern: 'canva\\.com/(projects|folder|design|templates|\\?)', testUrl: 'https://www.canva.com/templates' },
        { pattern: '^https://workspace\\.example\\.org/?$', testUrl: 'https://workspace.example.org/' },
        { pattern: 'figma\\.com/(files|team/[^/]+/recents)', testUrl: 'https://www.figma.com/team/991/recents' },
        { pattern: /https:\/\/app\.example\.com\/(welcome|dashboard)\b/i, testUrl: 'https://app.example.com/dashboard' }
    ];
    for (const tc of regexCases) {
        currentUrl = tc.testUrl;
        const rNew = await runner.waitVisible({ ready: [{ urlPattern: tc.pattern }], timeout: 200 });
        assert.equal(rNew.matched, 'ready');
        assert.equal(rNew.branch, 'url');

        const rLegacyUrl = await runner.waitVisible({ url: tc.pattern, timeout: 200 });
        assert.equal(rLegacyUrl.matched, 'ready');

        const rLegacyMethod = await runner.waitVisibleLegacy({ url: tc.pattern, timeout: 200 });
        assert.equal(rLegacyMethod.ready, 'url', `waitVisibleLegacy must also honour regex url pattern ${String(tc.pattern)}`);
    }

    // Adversarial malformed regex strings in urlPattern / errorText must NOT throw uncaught SyntaxError!
    currentUrl = 'https://www.canva.com/unclosed(group';
    const litFallback = await runner.waitVisible({
        ready: [{ urlPattern: 'unclosed(group' }],
        errorText: '[unclosed-char-class',
        timeout: 100
    });
    assert.equal(litFallback.matched, 'ready', 'Malformed regex urlPattern must safely degrade to literal match without SyntaxError crash');

    // 4. Windows CJK font availability contract (5d60923 -> native Windows CJK font catalog preservation)
    const winFonts = OS_FONT_CATALOG.windows;
    for (const requiredCjkFont of ['Microsoft YaHei', 'Microsoft JhengHei', 'SimSun', 'MS Gothic', 'Malgun Gothic']) {
        assert.equal(
            winFonts.includes(requiredCjkFont),
            true,
            `Windows OS_FONT_CATALOG must include CJK font "${requiredCjkFont}" so :has-text("中文") never renders as hex boxes`
        );
    }

    // Verify runFarm launchBaseOpts on Windows does not pass an incomplete non-Windows custom fonts override that wipes OS_FONT_CATALOG.windows
    let capturedLaunchOpts = null;
    await runFarm({
        targets: ['canva'],
        count: 1,
        countries: ['US'],
        emailDomain: 'catchall.example',
        useEmailPool: false,
        ledgerPath: path.join(tmpRoot, 'font-check-ledger.jsonl'),
        noThrottle: true,
        skipWarmup: true,
        captchaPolicy: 'skip',
        startProfile: async (_id, _proxy, opts) => {
            capturedLaunchOpts = opts;
            throw new Error('STOP_AFTER_LAUNCH_OPTS_CAPTURE');
        },
        log: () => {}
    });
    assert.ok(capturedLaunchOpts);
    assert.equal(capturedLaunchOpts.os, 'windows');
    assert.equal(
        capturedLaunchOpts.fonts,
        undefined,
        'Windows launch options must preserve native Windows 11 font catalog (which includes Microsoft YaHei & SimSun) rather than wiping it with macOS-only font overrides'
    );
});
