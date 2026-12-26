// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Cross-Module Combinatorial & 3rd-Order Residual Chaos Test Suite (2026-12-13 Fix Series)
 *
 * Covers commits:
 *   - 53dc08c ([v1.0.110] Gecko native CanvasRandomization FPP replacing per-read BFP canvas placeholder)
 *   - 08d1df6 ([v1.0.111] PING0_GATE=off hermetic test isolation preventing outbound probe hangs)
 *   - 2101dd7 ([v1.0.114] Fingerprint / gate / proxy-relay / telemetry chaos & 22 latent bug fixes)
 *   - 0ea616e ([v1.0.116] Historical 10-suite chaos & 23-file fingerprint/camera/sync/ops fixes)
 *   - 154eb74 ([v1.0.118] Final review 29 P0/P1/P2 residual & 2nd-order regression fixes)
 *
 * Strict compliance:
 *   - 100% offline: process.env.PING0_GATE = 'off' enforced before imports + net.Socket connect tripwire
 *     forbidding any non-loopback (127.0.0.1 / ::1 / localhost) outbound network traffic.
 *   - Zero external or browser CAPTCHA challenges touched or solved.
 *   - 100% temp files, timers, mock handles, and local sockets cleaned up in after / finally.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------------------
// 0. Hermetic Environment & Non-Loopback Outbound Socket Tripwire
// ---------------------------------------------------------------------------
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ENV_KEYS = [
    'NODE_ENV',
    'PING0_GATE',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'CAMOUFOX_DISABLE_AUTO_IP_CHECK',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_STORAGE_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'CAMOUFOX_CANVAS_NOISE',
    'CAMOUFOX_HEADLESS',
    'CAMERA_INJECT_URL',
    'CAMERA_INJECT_FPS',
    'CAMOUFOX_FACECAM_DIR',
    'VPHONE_API',
    'VPHONE_API_TOKEN'
];

const ORIGINAL_ENV = new Map(
    ENV_KEYS.map((k) => [k, Object.hasOwn(process.env, k) ? process.env[k] : undefined])
);

function restoreProcessEnv() {
    for (const [k, v] of ORIGINAL_ENV.entries()) {
        if (v === undefined) {
            delete process.env[k];
        } else {
            process.env[k] = v;
        }
    }
}

const SUITE_TMP_ROOT = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-recent-fp-cam-residual-chaos-'))
);
const isolatedStateDir = path.join(SUITE_TMP_ROOT, 'state');
const isolatedStorageDir = path.join(SUITE_TMP_ROOT, 'storage');
const isolatedProfilesDir = path.join(SUITE_TMP_ROOT, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
delete process.env.CAMOUFOX_DISABLE_AUTO_IP_CHECK;
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
delete process.env.CAMOUFOX_CANVAS_NOISE;
delete process.env.CAMOUFOX_HEADLESS;
delete process.env.CAMERA_INJECT_URL;
delete process.env.CAMERA_INJECT_FPS;
delete process.env.CAMOUFOX_FACECAM_DIR;

// Non-loopback TCP tripwire: guarantees zero accidental external internet probes
const ORIGINAL_SOCKET_CONNECT = net.Socket.prototype.connect;
const blockedExternalConnections = [];

function isAllowedLoopbackHost(host) {
    if (!host) return true; // default localhost in Node net.connect({ port })
    const h = String(host).trim().toLowerCase().replace(/^\[|\]$/g, '');
    return (
        h === '127.0.0.1' ||
        h === '::1' ||
        h === 'localhost' ||
        h === '0:0:0:0:0:0:0:1' ||
        h === '::ffff:127.0.0.1' ||
        h.startsWith('127.')
    );
}

net.Socket.prototype.connect = function patchedConnect(...args) {
    let targetHost = null;
    let targetPort = null;
    let isUnixPipe = false;
    const first = args[0];
    if (Array.isArray(first) && first[0] && typeof first[0] === 'object') {
        targetHost = first[0].host ?? first[0].hostname ?? null;
        targetPort = first[0].port ?? null;
        isUnixPipe = Boolean(first[0].path);
    } else if (first && typeof first === 'object') {
        targetHost = first.host ?? first.hostname ?? null;
        targetPort = first.port ?? null;
        isUnixPipe = Boolean(first.path);
    } else if (typeof first === 'string' && Number.isNaN(Number(first))) {
        isUnixPipe = true;
    } else if (typeof first === 'number' || typeof first === 'string') {
        targetPort = Number(first);
        if (typeof args[1] === 'string') targetHost = args[1];
    }

    if (!isUnixPipe && !isAllowedLoopbackHost(targetHost)) {
        const msg = `Hermetic chaos tripwire blocked external socket connect to ${String(targetHost)}:${String(targetPort)}`;
        blockedExternalConnections.push({ host: targetHost, port: targetPort });
        const err = Object.assign(new Error(msg), { code: 'ENETUNREACH' });
        queueMicrotask(() => this.destroy(err));
        return this;
    }
    return ORIGINAL_SOCKET_CONNECT.apply(this, args);
};

// ---------------------------------------------------------------------------
// 1. Production Module Imports (after env isolation)
// ---------------------------------------------------------------------------
const { getStateDirectory, getDefaultProfilesDirectory } = await import('../fingerprint/src/utils/state-paths.js');
const {
    DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS,
    applyDeterministicCanvasNoisePrefs,
    resolveDefaultCanvasNoise,
    buildCoherentLaunchSpec
} = await import('../fingerprint/src/camoufox/launch-profile-builder.js');
const {
    USABLE_DEVICE_PRESET_CATALOG,
    resolveDeterministicDeviceProfile
} = await import('../fingerprint/src/camoufox/device-presets.js');
const {
    CAMOUFOX_COHERENCE_CONSTANTS,
    collectBrowserFingerprint,
    evaluatePlatformCoherence
} = await import('../fingerprint/src/camoufox/coherence-auditor.js');
const clientMod = await import('../fingerprint/src/camoufox/client.js');
const client = clientMod.default;

const {
    isChallengeHtml,
    parsePing0DetailHtml,
    probePing0,
    probeWhoer,
    probeSkkConnectivity,
    evaluateIpAdoption,
    checkIpReputation,
    clearIpReputationCache
} = await import('../fingerprint/desktop/ip-reputation.mjs');
const {
    __ping0GateTestHooks,
    solvePing0Gate,
    ping0Session,
    ping0GateStats,
    resetPing0Gate
} = await import('../fingerprint/desktop/ping0-gate.mjs');
const {
    classifyPrivateOrLoopbackHost,
    evaluateRelayTargetPolicy,
    startLocalProxyRelay
} = await import('../fingerprint/desktop/proxy-relay.mjs');
const {
    sanitizeTelemetryUrl,
    sanitizeTelemetryText,
    createProfileTelemetryObserver
} = await import('../fingerprint/desktop/browser-telemetry.mjs');
const {
    deriveCameraIds,
    getFacecamDir,
    prepareFacecamDiskConfig,
    resolveCameraModelForPreset
} = await import('../fingerprint/desktop/camera-fingerprint.mjs');
const {
    DEFAULTS: CAMERA_DEFAULTS,
    buildInitSource,
    installCameraInjection,
    resolveCameraOptions
} = await import('../camera/inject/camoufox-camera.mjs');
const {
    PROFILE_SYNC_FORMAT,
    SYNC_ARCHIVE_CODEC_ZSTD,
    SYNC_ARCHIVE_CODEC_GZIP,
    ProfileSyncError,
    exportProfileSyncBundle,
    importProfileSyncBundle
} = await import('../fingerprint/desktop/profile-sync.mjs');
const {
    createLocalCloudSyncManager
} = await import('../fingerprint/desktop/local-cloud-sync.mjs');
const {
    extractCloudSessionCookieFromHeaders,
    requestCloudGatewayBinary
} = await import('../fingerprint/desktop/cloud-bridge.mjs');
const {
    SYNC_FRAME_CONTENT_TYPE,
    encodeSyncBinaryFrame,
    decodeSyncBinaryFrame
} = await import('../fingerprint/shared/zstd-duplex-dict.mjs');
const {
    parsePositiveCliNum,
    atomicWriteJsonReportSync,
    evaluateCardFreshness
} = await import('../ops/scripts/card-freshness.mjs');
const {
    syncSleep,
    resolveNormalizedVisionTap,
    tapDevice
} = await import('../ops/scripts/vphone-gate.mjs');
const { __serverTestHooks: serverHooks } = await import('../fingerprint/desktop/server.mjs');

// Verify isolated directories took effect
{
    const relState = path.relative(SUITE_TMP_ROOT, fs.realpathSync(getStateDirectory()));
    assert.ok(relState && !relState.startsWith('..') && !path.isAbsolute(relState));
    const relProf = path.relative(SUITE_TMP_ROOT, fs.realpathSync(getDefaultProfilesDirectory()));
    assert.ok(relProf && !relProf.startsWith('..') && !path.isAbsolute(relProf));
}

test.after(async () => {
    net.Socket.prototype.connect = ORIGINAL_SOCKET_CONNECT;
    try { await client.stopAllActiveProfiles('residual-chaos-cleanup'); } catch {}
    try { await client.closeSharedBrowser(); } catch {}
    try { client.setCamoufoxModule(null); } catch {}
    try { clearIpReputationCache(); } catch {}
    try { await resetPing0Gate({ clearCooldown: true }); } catch {}
    try { serverHooks.flushPendingStateSync(); } catch {}
    restoreProcessEnv();
    try { fs.rmSync(SUITE_TMP_ROOT, { recursive: true, force: true }); } catch {}
});

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG & Shared Chaos Fixtures
// ---------------------------------------------------------------------------
const RAW_SEED = Number.parseInt(String(process.env.CHAOS_SEED || '20261214'), 10);
const CHAOS_SEED = Number.isFinite(RAW_SEED) ? (RAW_SEED >>> 0) || 1 : 20261214;

function createRng(seed = CHAOS_SEED) {
    let a = (Number(seed) >>> 0) || 0x9e3779b9;
    const next = () => {
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    return {
        next,
        int(min, max) {
            return min + Math.floor(next() * (max - min + 1));
        },
        pick(arr) {
            return arr[Math.floor(next() * arr.length)];
        },
        shuffle(arr) {
            const out = [...arr];
            for (let i = out.length - 1; i > 0; i -= 1) {
                const j = Math.floor(next() * (i + 1));
                [out[i], out[j]] = [out[j], out[i]];
            }
            return out;
        }
    };
}

const FAKE_JPEG_B64 = Buffer.from([
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
    0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9
]).toString('base64');

const FAKE_PNG_B64 = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00,
    0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
]).toString('base64');

// Exact production stalePrefRegex from fingerprint/desktop/server.mjs launchLocalBrowserWindowImpl
const SERVER_STALE_PREF_REGEX = /general\.(?:useragent\.override|cpu_identity|autoScroll)|devtools\.policy\.disabled|media\.libvpx\.realtime_only|media\.navigator\.streams\.fake|media\.navigator\.permission\.disabled|media\.getdisplaymedia\.screencapturekit\.|intl\.locale\.requested|intl\.accept_languages|geo\.(?:enabled|provider\.)|permissions\.default\.(?:geo|camera|microphone)|dom\.(?:enable_performance|reporting\.enabled|webgpu\.enabled|webserial\.enabled|gamepad\.enabled|battery\.enabled|vibrator\.enabled|webmidi\.enabled|vr\.enabled|webxr\.enabled|push\.|private-attribution\.)|device\.sensors\.enabled|layout\.css\.(?:devPixelsPerPx|prefers-color-scheme\.content-override)|layout\.word_select\.eat_space_to_next_word|layout\.scrollbars\.click_and_hold_track\.continue_to_end|gfx\.(?:blacklist\.webgpu|font_rendering\.fallback\.async)|webgl\.(?:force-enabled|forbid-software|enable-webgl2|disabled)|font\.system\.whitelist|javascript\.options\.use_ucrt_math|widget\.non-native-theme\.|layout\.scrollbar\.|ui\.(?:scrollToClick|systemUsesDarkTheme|useOverlayScrollbars)|mousewheel\.system_scroll_override\.enabled|middlemouse\.(?:paste|scrollbarPosition)|full-screen-api\.transition-duration\.(?:enter|leave)|slider\.snapMultiplier|dom\.quotaManager\.temporaryStorage\.fixedLimit|privacy\.(?:resistFingerprinting|reduceTimerPrecision|baselineFingerprintingProtection\.overrides|fingerprintingProtection(?:\.overrides)?|clearOnShutdown|sanitize\.sanitizeOnShutdown|partition\.network_state|bounceTrackingProtection\.)|places\.history\.enabled|browser\.(?:places\.|urlbar\.|formfill\.enable|startup\.page|startup\.homepage|sessionstore\.|send_pings|discovery\.enabled|ping-centre\.telemetry|safebrowsing\.downloads\.remote\.enabled|tabs\.crashReporting\.sendReport|newtabpage\.activity-stream\..*telemetry)|app\.(?:normandy\.enabled|shield\.optoutstudies\.enabled)|toolkit\.telemetry\.|breakpad\.reportURL|network\.(?:sslkeylog_warning|protocol-handler\.|dns\.disableIPv6|dns\.disablePrefetch|trr\.mode|http\.http3\.|http\.connection-retry-timeout|http\.speculative-parallel-limit|http\.referer\.|prefetch-next|predictor\.|cookie\.cookieBehavior|proxy\.)|media\.peerconnection\.ice\.|extensions\.(?:autoDisableScopes|enabledScopes|startupScanScopes|install\.requireSecureURI|installDistroAddons|experiments\.enabled|webextensions\.restrictedDomains|installedDistroAddon\.)|xpinstall\.signatures\.required/;

function hexToFloat64(hexStr) {
    const clean = String(hexStr).replace(/^0x/i, '').padStart(16, '0');
    const buf = new ArrayBuffer(8);
    const view = new DataView(buf);
    view.setUint32(0, Number.parseInt(clean.slice(0, 8), 16) >>> 0, false);
    view.setUint32(4, Number.parseInt(clean.slice(8, 16), 16) >>> 0, false);
    return view.getFloat64(0, false);
}

function buildCleanTelemetryFixture(targetOs = 'win') {
    const osName = targetOs === 'mac' ? 'macos' : targetOs === 'win' ? 'windows' : 'linux';
    const preset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === osName);
    const resolved = resolveDeterministicDeviceProfile(`residual-seed-${targetOs}`, {
        os: osName,
        presetId: preset?.presetId,
        language: 'en-US',
        timeZone: 'America/New_York'
    });
    const telemetry = structuredClone(resolved.telemetry);
    telemetry.navigator.appVersion =
        targetOs === 'mac' ? '5.0 (Macintosh)' : targetOs === 'win' ? '5.0 (Windows)' : '5.0 (X11)';
    telemetry.iframeParity.appVersion = telemetry.navigator.appVersion;

    const sigs = CAMOUFOX_COHERENCE_CONSTANTS.mathPrecisionSignatures;
    const mathObj = { hex: {} };
    const workerMath = {};
    for (const [key, perOs] of Object.entries(sigs)) {
        const hex = perOs[targetOs][0];
        const numVal = hexToFloat64(hex);
        mathObj[key] = numVal;
        mathObj.hex[key] = hex;
        workerMath[key] = numVal;
    }
    telemetry.mathPrecision = mathObj;
    telemetry.worker.math = workerMath;
    telemetry.canvas2d.deterministicReadback = true;
    telemetry.webgl.readPixelsDeterministic = true;
    telemetry.webgl.readPixelsMatchesClearColor = true;
    telemetry.screen.scrollbarWidth = targetOs === 'win' ? 17 : 0;
    telemetry.stackAndMediaHygiene = {
        isSecureContext: true,
        hasAtSignFormat: true,
        leakedStackMarkers: [],
        enumerateDevicesNative: true,
        unpermittedLabelsLeaked: false,
        mediaDevices: {
            isSecureContext: true,
            available: true,
            enumerateDevicesNative: true,
            unpermittedLabelsLeaked: false
        }
    };
    telemetry.geckoApiSurface = {
        hasDeviceMemory: false,
        hasGetBattery: false,
        hasBluetooth: false,
        hasUsb: false,
        hasSerial: false,
        hasHid: false,
        hasOpenDatabase: false,
        hasMozInnerScreenX: true,
        performanceNowMonotonic: true
    };
    return telemetry;
}

// ---------------------------------------------------------------------------
// CLUSTER 1: launch-profile-builder + client + coherence-auditor + server prefs.js
// ---------------------------------------------------------------------------

test(`Chaos 1A (seed=${CHAOS_SEED}) [53dc08c + 154eb74]: stripStaleFirefoxPrefsSource x applyDeterministicCanvasNoisePrefs idempotently purges escaped/duplicated/out-of-order FPP & BFP prefs while preserving decoys & custom overrides`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x11011801);

    const staleStatements = [
        `user_pref("privacy.fingerprintingProtection", false);`,
        `user_pref("privacy.fingerprintingProtection", true); // duplicate out-of-order`,
        `user_pref('privacy.fingerprintingProtection.overrides', '+AllTargets,+CanvasImageExtractionPrompt');`,
        `pref("privacy.baselineFingerprintingProtection.overrides", "+CanvasRandomization,-FontVisibility");`,
        `sticky_pref("\\x70rivacy.\\x66ingerprintingProtection", false);`,
        `lockPref("\\u0070rivacy.\\u{66}ingerprintingProtection.overrides", "-AllTargets");`,
        `user_pref("privacy.baselineFingerprinting\\\r\nProtection.overrides", "+CanvasImageExtractionPrompt");`,
        `user_pref(/* inline-comment */ "privacy.fingerprintingProtection.pbmode" /* c2 */, true);`,
        `user_pref("general.useragent.override", "Mozilla/5.0 (Fake; Spoof)");`,
        `user_pref("network.proxy.socks_port", 1080);`
    ];

    const preservedStatements = [
        `# Mozilla User Preferences`,
        `/* block comment decoy: user_pref("privacy.fingerprintingProtection", false); */`,
        `// single-line comment decoy: user_pref("privacy.baselineFingerprintingProtection.overrides", "bad");`,
        `user_pref("extensions.camoufox.custom_note", "keep literal user_pref(\\"privacy.fingerprintingProtection\\", false)");`,
        `const tplDecoy = \`outer \${\`nested user_pref("privacy.fingerprintingProtection", false)\`} \${1 / 2}\`;`,
        `function rxDecoy() { return /user_pref\\("privacy\\.fingerprintingProtection",\\s*false\\)/gi; }`,
        `user_pref("browser.tabs.drawInTitlebar", true);`,
        `user_pref("privacy.custom_non_stale_bucket.enabled", true);`
    ];

    for (let round = 0; round < 25; round += 1) {
        const lines = rng.shuffle([...staleStatements, ...preservedStatements]);
        const eol = round % 2 === 0 ? '\r\n' : '\n';
        const bom = round % 3 === 0 ? '\uFEFF' : '';
        const rawPrefs = bom + lines.join(eol) + eol;

        const pass1 = serverHooks.stripStaleFirefoxPrefsSource(rawPrefs, SERVER_STALE_PREF_REGEX);
        const pass2 = serverHooks.stripStaleFirefoxPrefsSource(pass1, SERVER_STALE_PREF_REGEX);
        const pass3 = serverHooks.stripStaleFirefoxPrefsSource(pass2, SERVER_STALE_PREF_REGEX);

        assert.equal(pass2, pass1, `round ${round}: prefs.js stripping must be strictly idempotent on pass 2`);
        assert.equal(pass3, pass1, `round ${round}: prefs.js stripping must be strictly idempotent on pass 3`);
        assert.ok(!pass1.startsWith('\uFEFF'), `round ${round}: leading UTF-8 BOM must be stripped`);

        for (const kept of preservedStatements) {
            assert.ok(pass1.includes(kept), `round ${round}: legitimate statement/decoy must survive intact: ${kept}`);
        }

        // Verify none of the stale active calls remain outside comments/strings/templates/regexes
        assert.ok(!pass1.includes('+CanvasImageExtractionPrompt'), `round ${round}: BFP prompt override must be purged`);
        assert.ok(!pass1.includes('Fake; Spoof'), `round ${round}: stale UA override must be purged`);
        assert.ok(!pass1.includes('1080'), `round ${round}: stale socks_port pref must be purged`);
        assert.ok(!pass1.includes('sticky_pref('), `round ${round}: hex-escaped sticky_pref must be purged`);
        assert.ok(!pass1.includes('lockPref('), `round ${round}: unicode-escaped lockPref must be purged`);
    }

    // Coupling into applyDeterministicCanvasNoisePrefs & buildCoherentLaunchSpec:
    // 1) canvas_noise=false / 'off' / 'real' / '0' never injects FPP
    for (const offVal of [false, 'false', 'off', 'real', '0', null, undefined]) {
        const res = applyDeterministicCanvasNoisePrefs({ 'browser.tabs.warnOnClose': false }, offVal);
        assert.equal(Object.hasOwn(res, 'privacy.fingerprintingProtection'), false);
        assert.equal(Object.hasOwn(res, 'privacy.fingerprintingProtection.overrides'), false);
    }

    // 2) canvas_noise=true / 'noise' / 'on' / '1' injects exact deterministic CanvasRandomization prefs
    for (const onVal of [true, 'true', 'noise', 'on', '1', '  NOISE  ']) {
        const res = applyDeterministicCanvasNoisePrefs({}, onVal);
        assert.equal(res['privacy.fingerprintingProtection'], true);
        assert.equal(
            res['privacy.fingerprintingProtection.overrides'],
            DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS['privacy.fingerprintingProtection.overrides']
        );
    }

    // 3) Caller custom overrides (including explicit false or custom targets) & __proto__ hygiene
    const protoPoison = JSON.parse('{"__proto__":{"polluted":1},"privacy.fingerprintingProtection.overrides":"-AllTargets,+CanvasRandomization,+FontVisibilityBaseSystem"}');
    const customApplied = applyDeterministicCanvasNoisePrefs(protoPoison, true);
    assert.equal(({}).polluted, undefined, '__proto__ must never pollute Object.prototype');
    assert.equal(customApplied['privacy.fingerprintingProtection'], true);
    assert.equal(
        customApplied['privacy.fingerprintingProtection.overrides'],
        '-AllTargets,+CanvasRandomization,+FontVisibilityBaseSystem',
        'Caller custom FPP overrides must be preserved'
    );

    const explicitFalseFpp = applyDeterministicCanvasNoisePrefs(
        { 'privacy.fingerprintingProtection': false },
        true
    );
    assert.equal(
        explicitFalseFpp['privacy.fingerprintingProtection'],
        false,
        'Caller explicit privacy.fingerprintingProtection=false must not be overwritten'
    );

    const winPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows');
    const specNoNoise = buildCoherentLaunchSpec({
        preset: winPreset,
        targetOs: 'windows',
        canvas_noise: false
    });
    assert.equal(specNoNoise.canvas_noise, false);
    assert.equal(Object.hasOwn(specNoNoise.firefox_user_prefs, 'privacy.fingerprintingProtection'), false);

    const specCustomOverride = buildCoherentLaunchSpec({
        preset: winPreset,
        targetOs: 'windows',
        canvas_noise: true,
        firefox_user_prefs: {
            'privacy.fingerprintingProtection.overrides': '-AllTargets,+CanvasRandomization,+JSDateTimeUTC'
        }
    });
    assert.equal(specCustomOverride.canvas_noise, true);
    assert.equal(specCustomOverride.firefox_user_prefs['privacy.fingerprintingProtection'], true);
    assert.equal(
        specCustomOverride.firefox_user_prefs['privacy.fingerprintingProtection.overrides'],
        '-AllTargets,+CanvasRandomization,+JSDateTimeUTC'
    );
});

test(`Chaos 1B (seed=${CHAOS_SEED}) [53dc08c + 154eb74]: client.startProfile launchOptions.canvas_noise=false overrides saved profile canvas_noise=true without attaching FPP, preserves camelCase/snake_case overrides, and blocks Chromium UA smuggling`, async () => {
    const launches = [];
    const makePage = () => {
        let closed = false;
        return {
            isClosed: () => closed,
            close: async () => { closed = true; },
            goto: async () => null
        };
    };
    const makeContext = () => {
        const pages = [makePage()];
        const closeCbs = [];
        return {
            pages: () => pages,
            newPage: async () => { const p = makePage(); pages.push(p); return p; },
            route: async () => {},
            addInitScript: async () => {},
            storageState: async () => ({ cookies: [], origins: [] }),
            on: (ev, fn) => { if (ev === 'close') closeCbs.push(fn); },
            close: async () => { for (const fn of closeCbs) fn(); }
        };
    };
    client.setCamoufoxModule({
        AsyncCamoufox: async (opts = {}) => {
            launches.push(structuredClone(opts));
            let connected = true;
            const discCbs = [];
            return {
                isConnected: () => connected,
                newContext: async () => makeContext(),
                contexts: () => [],
                on: (ev, fn) => { if (ev === 'disconnected') discCbs.push(fn); },
                close: async () => {
                    connected = false;
                    for (const fn of discCbs) fn();
                }
            };
        },
        AsyncNewContext: async () => makeContext()
    });

    const profDirRoot = path.join(SUITE_TMP_ROOT, 'client-precedence-profiles');
    fs.mkdirSync(profDirRoot, { recursive: true, mode: 0o700 });

    try {
        // Step 1: Create & launch persistent profile with canvas_noise=true
        const profileId = 'chaos-precedence-prof-1';
        await client.startProfile(profileId, {
            profilesDir: profDirRoot,
            os: 'windows',
            headless: true,
            geoip: false,
            recordTraffic: false,
            canvas_noise: true
        });
        await client.stopProfile(profileId, { profilesDir: profDirRoot });
        assert.equal(launches.length, 1);
        assert.equal(launches[0].canvas_noise, true);
        assert.equal(launches[0].firefox_user_prefs?.['privacy.fingerprintingProtection'], true);

        // Stamp saved profile.json on disk with explicit canvas_noise: true (simulating persisted profile state)
        const metaPath = client.getProfileMetadataPath(profileId, profDirRoot);
        const diskMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        diskMeta.canvas_noise = true;
        fs.writeFileSync(metaPath, JSON.stringify(diskMeta, null, 2) + '\n', { mode: 0o600 });

        // Step 2: Re-open with launchOptions.canvas_noise = false -> MUST override saved canvas_noise=true and NOT attach FPP!
        await client.startProfile(profileId, {
            profilesDir: profDirRoot,
            os: 'windows',
            headless: true,
            geoip: false,
            recordTraffic: false,
            launchOptions: {
                canvas_noise: false,
                firefoxUserPrefs: {
                    'extensions.residual.test_flag': 'kept'
                }
            }
        });
        await client.stopProfile(profileId, { profilesDir: profDirRoot });

        assert.equal(launches.length, 2);
        const launch2 = launches[1];
        assert.equal(
            launch2.canvas_noise,
            false,
            'launchOptions.canvas_noise=false must explicitly override saved profile canvas_noise=true'
        );
        assert.equal(
            Object.hasOwn(launch2.firefox_user_prefs || {}, 'privacy.fingerprintingProtection'),
            false,
            'FPP must NEVER be attached when launchOptions.canvas_noise=false'
        );
        assert.equal(
            Object.hasOwn(launch2.firefox_user_prefs || {}, 'privacy.fingerprintingProtection.overrides'),
            false
        );
        assert.equal(launch2.firefox_user_prefs?.['extensions.residual.test_flag'], 'kept');

        // Step 3: Re-open with launchOptions.canvas_noise = true AND caller custom FPP overrides in camelCase firefoxUserPrefs
        const customFpp = '-AllTargets,+CanvasRandomization,+FontVisibilityRestrictGenerics';
        await client.startProfile(profileId, {
            profilesDir: profDirRoot,
            os: 'windows',
            headless: true,
            geoip: false,
            recordTraffic: false,
            launchOptions: {
                canvas_noise: true,
                firefoxUserPrefs: {
                    'privacy.fingerprintingProtection.overrides': customFpp
                }
            }
        });
        await client.stopProfile(profileId, { profilesDir: profDirRoot });

        assert.equal(launches.length, 3);
        assert.equal(launches[2].canvas_noise, true);
        assert.equal(launches[2].firefox_user_prefs?.['privacy.fingerprintingProtection'], true);
        assert.equal(launches[2].firefox_user_prefs?.['privacy.fingerprintingProtection.overrides'], customFpp);

        // Step 4: Chromium/Edge UA smuggled via camelCase firefoxUserPrefs or launchOptions.firefoxUserPrefs MUST fail-closed!
        await assert.rejects(
            () => client.startProfile('chaos-ua-smuggle-1', {
                profilesDir: profDirRoot,
                os: 'windows',
                recordTraffic: false,
                firefoxUserPrefs: {
                    'general.useragent.override': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36'
                }
            }),
            /Chrome|Chromium|Firefox/i
        );
        await assert.rejects(
            () => client.startProfile('chaos-ua-smuggle-2', {
                profilesDir: profDirRoot,
                os: 'windows',
                recordTraffic: false,
                launchOptions: {
                    firefoxUserPrefs: {
                        'general.useragent.override': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Edg/131.0.0.0'
                    }
                }
            }),
            /Chrome|Chromium|Edg|Firefox/i
        );

        // Step 5: Shared browser pool key normalization (shuffled env + undefined keys reuse 1 browser; NaN vs Infinity humanize isolate)
        launches.length = 0;
        await client.startProfile('shared-key-a', {
            profilesDir: profDirRoot,
            useSharedBrowser: true,
            os: 'linux',
            headless: true,
            geoip: false,
            recordTraffic: false,
            humanize: Number.NaN,
            env: { Z_VAR: '1', A_VAR: '2', UNDEF_VAR: undefined }
        });
        await client.startProfile('shared-key-b', {
            profilesDir: profDirRoot,
            useSharedBrowser: true,
            os: 'linux',
            headless: true,
            geoip: false,
            recordTraffic: false,
            humanize: Number.NaN,
            env: { A_VAR: '2', Z_VAR: '1' }
        });
        assert.equal(launches.length, 1, 'Shuffled env keys with ignored undefined props must reuse shared browser');

        await client.startProfile('shared-key-c', {
            profilesDir: profDirRoot,
            useSharedBrowser: true,
            os: 'linux',
            headless: true,
            geoip: false,
            recordTraffic: false,
            humanize: Number.POSITIVE_INFINITY,
            env: { A_VAR: '2', Z_VAR: '1' }
        });
        assert.equal(launches.length, 2, 'Distinct non-finite humanize values (NaN vs Infinity) must not collide on JSON null');

        await client.stopProfile('shared-key-a', { profilesDir: profDirRoot });
        await client.stopProfile('shared-key-b', { profilesDir: profDirRoot });
        await client.stopProfile('shared-key-c', { profilesDir: profDirRoot });
        await client.closeSharedBrowser();
    } finally {
        await client.stopAllActiveProfiles('chaos-1b-done').catch(() => {});
        await client.closeSharedBrowser().catch(() => {});
        client.setCamoufoxModule(null);
    }
});

test(`Chaos 1C (seed=${CHAOS_SEED}) [53dc08c + 154eb74]: coherence-auditor strictly distinguishes insecure-context null from genuine false/leaked failures and survives poisoned TypedArray/Getter/SpeechSynthesis telemetry`, async () => {
    // 1) Live collectBrowserFingerprint inside isolated VM browser realms (secure vs insecure HTTP context)
    function buildVmPage({ isSecureContext, hasMediaDevices, deviceLabels = ['', ''] }) {
        return {
            async evaluate(pageFn) {
                const fnSrc = `(${pageFn.toString()})()`;
                const ctx = vm.createContext({
                    Date,
                    Math,
                    Number,
                    String,
                    Boolean,
                    Array,
                    Object,
                    RegExp,
                    Error: class FakeFirefoxError extends Error {
                        constructor(msg) {
                            super(msg);
                            this.stack = 'probe@http://insecure.example.test/audit:1:5\n';
                        }
                    },
                    Promise,
                    Uint8Array,
                    Uint8ClampedArray,
                    Int32Array,
                    Float32Array,
                    Float64Array,
                    ArrayBuffer,
                    DataView,
                    Intl,
                    setTimeout,
                    clearTimeout,
                    performance: { now: () => 42.5 },
                    screen: {
                        width: 1920,
                        height: 1080,
                        availWidth: 1920,
                        availHeight: 1040,
                        colorDepth: 24,
                        pixelDepth: 24
                    },
                    devicePixelRatio: 1,
                    innerWidth: 1280,
                    innerHeight: 720,
                    outerWidth: 1280,
                    outerHeight: 800,
                    mozInnerScreenX: 0,
                    mozInnerScreenY: 80,
                    matchMedia: () => ({ matches: false })
                });
                ctx.window = ctx;
                ctx.self = ctx;
                ctx.globalThis = ctx;
                ctx.isSecureContext = isSecureContext;

                const enumerateDevices = hasMediaDevices
                    ? Object.assign(
                        async () => deviceLabels.map((lbl, idx) => ({
                            kind: idx === 0 ? 'audioinput' : 'videoinput',
                            label: lbl,
                            deviceId: '',
                            groupId: ''
                        })),
                        { toString: () => 'function enumerateDevices() {\n    [native code]\n}' }
                    )
                    : undefined;

                ctx.navigator = {
                    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0',
                    appVersion: '5.0 (Windows)',
                    platform: 'Win32',
                    oscpu: 'Windows NT 10.0; Win64; x64',
                    language: 'en-US',
                    languages: ['en-US', 'en'],
                    hardwareConcurrency: 8,
                    maxTouchPoints: 0,
                    webdriver: false,
                    pdfViewerEnabled: true,
                    cookieEnabled: true,
                    doNotTrack: 'unspecified',
                    permissions: {
                        query: async () => ({ state: 'prompt' })
                    },
                    ...(hasMediaDevices ? { mediaDevices: { enumerateDevices } } : {})
                };
                ctx.document = {
                    createElement: () => ({
                        style: {},
                        getContext: () => null,
                        remove: () => {}
                    }),
                    body: { appendChild: () => {}, removeChild: () => {} },
                    documentElement: { clientWidth: 1280, clientHeight: 720 }
                };
                return await vm.runInContext(fnSrc, ctx, { timeout: 3000 });
            }
        };
    }

    // Case A: Non-secure HTTP context without navigator.mediaDevices -> unpermittedLabelsLeaked is null -> 'not-tested' (never failed!)
    const insecureMissingRaw = await collectBrowserFingerprint(
        buildVmPage({ isSecureContext: false, hasMediaDevices: false })
    );
    assert.equal(insecureMissingRaw.stackAndMediaHygiene.isSecureContext, false);
    assert.equal(insecureMissingRaw.stackAndMediaHygiene.unpermittedLabelsLeaked, null);

    const baseWin = buildCleanTelemetryFixture('win');
    const insecureEval = evaluatePlatformCoherence(
        {
            ...baseWin,
            stackAndMediaHygiene: insecureMissingRaw.stackAndMediaHygiene
        },
        'win'
    );
    const hygieneNotTested = insecureEval.checks.find((c) => c.name === 'stack-trace-and-mediadevices-hygiene');
    assert.equal(hygieneNotTested?.status, 'not-tested');
    assert.equal(insecureEval.status, 'incomplete', 'not-tested evidence in non-secure context must mark report incomplete, never failed');
    assert.equal(
        insecureEval.checks.filter((c) => c.status === 'failed').length,
        0,
        'Zero checks may fail when only non-secure media label evidence is null'
    );
    assert.match(hygieneNotTested?.details || '', /isSecureContext=false/);

    // Case B: Non-secure HTTP context where mediaDevices shim STILL leaks a real label (unpermittedLabelsLeaked === true)
    // MUST FAIL ('failed'), NEVER whitewashed to 'not-tested'!
    const insecureLeakedRaw = await collectBrowserFingerprint(
        buildVmPage({ isSecureContext: false, hasMediaDevices: true, deviceLabels: ['', 'OBS Virtual Camera'] })
    );
    assert.equal(insecureLeakedRaw.stackAndMediaHygiene.unpermittedLabelsLeaked, true);
    const insecureLeakedEval = evaluatePlatformCoherence(
        {
            ...baseWin,
            stackAndMediaHygiene: insecureLeakedRaw.stackAndMediaHygiene
        },
        'win'
    );
    const hygieneFailed = insecureLeakedEval.checks.find((c) => c.name === 'stack-trace-and-mediadevices-hygiene');
    assert.equal(hygieneFailed?.passed, false, 'Genuine label leak in non-secure context must NEVER be whitewashed');
    assert.notEqual(hygieneFailed?.status, 'not-tested');
    assert.equal(insecureLeakedEval.passed, false);

    // Case C: Graphics deterministic readback matrix under enforceDeterministicGraphics: true
    // C1: null readback evidence -> 'not-tested' (not treated as false failure, nor treated as verified pass)
    const nullGraphicsEval = evaluatePlatformCoherence(
        {
            ...structuredClone(baseWin),
            canvas2d: { ...baseWin.canvas2d, deterministicReadback: null },
            webgl: { ...baseWin.webgl, readPixelsDeterministic: null, readPixelsMatchesClearColor: null }
        },
        'win',
        { enforceDeterministicGraphics: true }
    );
    const gfxNullCheck = nullGraphicsEval.checks.find((c) => c.name === 'graphics-audio-math-integrity');
    assert.equal(gfxNullCheck?.status, 'not-tested');

    // C2: Mixed null + false (e.g. canvas2d is null, but webgl.readPixelsDeterministic is false!) -> MUST FAIL, never washed into not-tested!
    const mixedFalseGraphicsEval = evaluatePlatformCoherence(
        {
            ...structuredClone(baseWin),
            canvas2d: { ...baseWin.canvas2d, deterministicReadback: null },
            webgl: { ...baseWin.webgl, readPixelsDeterministic: false, readPixelsMatchesClearColor: null }
        },
        'win',
        { enforceDeterministicGraphics: true }
    );
    const gfxMixedCheck = mixedFalseGraphicsEval.checks.find((c) => c.name === 'graphics-audio-math-integrity');
    assert.equal(gfxMixedCheck?.passed, false, 'Real false readPixelsDeterministic must fail even when sibling readback is null');
    assert.notEqual(gfxMixedCheck?.status, 'not-tested');
    assert.equal(mixedFalseGraphicsEval.passed, false);

    // C3: Non-boolean corrupted readback value ('true') -> MUST FAIL as invalid evidence
    const invalidTypeGraphicsEval = evaluatePlatformCoherence(
        {
            ...structuredClone(baseWin),
            canvas2d: { ...baseWin.canvas2d, deterministicReadback: 'true' }
        },
        'win',
        { enforceDeterministicGraphics: true }
    );
    const gfxInvalidCheck = invalidTypeGraphicsEval.checks.find((c) => c.name === 'graphics-audio-math-integrity');
    assert.equal(gfxInvalidCheck?.passed, false);
    assert.match(gfxInvalidCheck?.details || '', /invalid/i);

    // Case D: Poisoned cyclic telemetry with throwing getters, hostile TypedArray Symbol.toPrimitive, & malformed SpeechSynthesis voices
    const hostileTelemetry = structuredClone(baseWin);
    const poisonedView = new Uint8Array([1, 2, 3, 4]);
    Object.defineProperty(poisonedView, Symbol.toPrimitive, {
        value: () => { throw new Error('TypedArray Symbol.toPrimitive bomb'); }
    });
    Object.defineProperty(poisonedView, 'toString', {
        value: () => { throw new Error('TypedArray toString bomb'); }
    });
    const nullProtoBag = Object.create(null);
    nullProtoBag.self = nullProtoBag; // cyclic reference
    nullProtoBag.sym = Symbol('chaos-sym');
    nullProtoBag.badView = poisonedView;
    Object.defineProperty(nullProtoBag, 'explodingProp', {
        enumerable: true,
        get() { throw new Error('exploding getter'); }
    });
    hostileTelemetry.extraChaos = nullProtoBag;
    hostileTelemetry.speechVoices = [
        null,
        ['array-voice-entry'],
        { name: '   ', voiceURI: '', default: true, lang: '' },
        { name: 'Microsoft David Desktop', voiceURI: 'ms-david', default: true, lang: '12345-INVALID-BCP47!' }
    ];

    const hostileEval = evaluatePlatformCoherence(hostileTelemetry, 'win');
    const speechCheck = hostileEval.checks.find((c) => c.name === 'speech-voices-coherence');
    assert.equal(speechCheck?.passed, false);
    assert.match(speechCheck?.details || '', /Malformed SpeechSynthesis|invalid BCP-47 lang/i);
});

// ---------------------------------------------------------------------------
// CLUSTER 2: ip-reputation + ping0-gate + proxy-relay + browser-telemetry
// ---------------------------------------------------------------------------

test(`Chaos 2A (seed=${CHAOS_SEED}) [08d1df6 + 2101dd7 + 154eb74]: PING0_GATE=off enforces zero external leakage under 48-way concurrent reputation checks while blocking cross-IP stitching, partitioning timezone cache, and recovering from negative poisoning`, async () => {
    assert.equal(process.env.PING0_GATE, 'off');
    clearIpReputationCache();
    await resetPing0Gate({ clearCooldown: true });

    // Direct gate calls under PING0_GATE=off must short-circuit immediately with 0 browser launches
    const directGate = await solvePing0Gate({ ip: '203.0.113.10' });
    assert.equal(directGate.ok, false);
    assert.equal(directGate.reason, 'disabled');
    const directSess = await ping0Session({ ip: '203.0.113.10' });
    assert.equal(directSess.ok, false);
    assert.equal(directSess.reason, 'disabled');

    // 1) 48-way concurrent probePing0 + checkIpReputation storm with guide/challenge HTML & mismatched egress IPs
    let fetchCalls = 0;
    const mismatchFetchFn = async (url) => {
        fetchCalls += 1;
        if (url.includes('ippure')) {
            // Live egress IP (198.51.100.77) differs from requested target IP (203.0.113.55)!
            return {
                ok: true,
                status: 200,
                headers: 'content-type: application/json',
                body: JSON.stringify({
                    ip: '198.51.100.77',
                    fraudScore: 0,
                    isResidential: true,
                    isBroadcast: false,
                    countryCode: 'US',
                    asOrganization: 'Clean Fiber ISP'
                })
            };
        }
        if (url.includes('ping0.cc/ip/')) {
            // Guide / challenge page (!detail.parsed) -> used to hang spawning Camoufox before 08d1df6!
            return {
                ok: true,
                status: 200,
                headers: 'cf-mitigated: challenge',
                body: '<html><head><title>Just a moment...</title></head><body><div class="cf-turnstile"></div></body></html>'
            };
        }
        if (url.includes('ping0.cc/geo')) {
            // Self-exit IP differs from target IP!
            return {
                ok: true,
                status: 200,
                headers: '',
                body: '198.51.100.77\nUnited States\nAS7922 Comcast Cable'
            };
        }
        if (url.includes('scamalytics.com')) {
            return {
                ok: true,
                status: 200,
                headers: '',
                body: '<div class="score">Fraud Score: 12</div><table><tr><th>VPN</th><td>No</td></tr></table>'
            };
        }
        if (url.includes('whoer') || url.includes('ipify') || url.includes('skk.moe') || url.includes('cloudflare')) {
            return {
                ok: true,
                status: 200,
                headers: '',
                body: url.includes('trace') ? 'ip=203.0.113.55\nloc=US\nwarp=off\n' : '203.0.113.55'
            };
        }
        return { ok: false, status: 503, headers: '', body: '' };
    };

    const stormResults = await Promise.all(
        Array.from({ length: 48 }, (_, idx) =>
            checkIpReputation({
                ip: '203.0.113.55',
                proxy: { kind: 'socks5', host: '127.0.0.1', port: 19000 + (idx % 4), username: 'u1', password: 'p1' },
                exitTimezone: 'America/New_York',
                expectedTimezone: idx % 2 === 0 ? 'America/New_York' : 'Asia/Tokyo',
                dohEnabled: true,
                fetchFn: mismatchFetchFn,
                resolve4Fn: async () => { throw Object.assign(new Error('NXDOMAIN'), { code: 'ENOTFOUND' }); }
            })
        )
    );

    assert.equal(blockedExternalConnections.length, 0, 'Zero non-loopback connections allowed');
    assert.equal(ping0GateStats().solves, 0, 'PING0_GATE=off must launch zero gate solves during 48-way storm');
    assert.ok(fetchCalls > 0);

    for (let idx = 0; idx < stormResults.length; idx += 1) {
        const rep = stormResults[idx];
        // Cross-IP stitching guard verification (154eb74):
        assert.equal(rep.providers.ippure.status, 'partial');
        assert.equal(rep.providers.ippure.score, null, 'Mismatched IPPure egress IP must NOT stitch score onto target IP');
        assert.equal(rep.providers.ippure.details.ipMismatch, true);
        assert.equal(rep.providers.ping0.score, null, 'Mismatched Ping0 /geo self-exit must NOT stitch ASN/score onto target IP');
        assert.equal(rep.providers.ping0.details.geoIsSelf, true);
        assert.equal(rep.providers.ping0.details.asn, null);

        if (idx % 2 === 1) {
            // Asia/Tokyo expectedTimezone vs America/New_York exitTimezone -> timezone mismatch penalty!
            assert.equal(rep.providers.whoer.details.tzMismatch, true);
            assert.notEqual(rep.recommendation, 'adopt');
        } else {
            assert.equal(rep.providers.whoer.details.tzMismatch, false);
        }
    }

    // 2) Negative cache poisoning recovery + serverHooks.ensureProxyIpReputationBeforeLaunch expectedTimezone cache isolation
    clearIpReputationCache();
    let upstreamHealthy = false;
    const toggleFetchFn = async (url) => {
        if (!upstreamHealthy) {
            return { ok: false, status: 502, headers: '', body: 'Bad Gateway' };
        }
        if (url.includes('ippure')) {
            return {
                ok: true,
                status: 200,
                headers: '',
                body: JSON.stringify({
                    ip: '198.51.100.88',
                    fraudScore: 3,
                    isResidential: true,
                    isBroadcast: false,
                    countryCode: 'JP'
                })
            };
        }
        if (url.includes('ping0.cc/ip/')) {
            return {
                ok: true,
                status: 200,
                headers: '',
                body: `
                    <head><title>risk 99% decoy in head</title></head>
                    <div class="riskbar">
                      <div class="riskitem" title="风险值 95% IDC 机房 广播 IP">Legend</div>
                      <div class="riskitem riskcurrent"><span class="value">6%</span><span class="lab">极度纯净</span></div>
                    </div>
                    <span class="label">家庭宽带 IP</span>
                    <span class="label">原生 IP</span>
                    <a href="https://ping0.cc/as/AS2516">AS2516</a>
                `
            };
        }
        if (url.includes('scamalytics')) {
            return { ok: true, status: 200, headers: '', body: '<div class="score">Fraud Score: 0</div>' };
        }
        return {
            ok: true,
            status: 200,
            headers: '',
            body: url.includes('trace') ? 'ip=198.51.100.88\nloc=JP\n' : '198.51.100.88'
        };
    };

    const poisonedRep = await checkIpReputation({
        ip: '198.51.100.88',
        exitTimezone: 'Asia/Tokyo',
        expectedTimezone: 'Asia/Tokyo',
        dohEnabled: true,
        cacheTtlMs: 25,
        fetchFn: toggleFetchFn,
        resolve4Fn: async () => { throw Object.assign(new Error('DNS timeout'), { code: 'ETIMEOUT' }); }
    });
    assert.ok(poisonedRep.overallScore === null || poisonedRep.overallScore < 45);
    assert.notEqual(poisonedRep.recommendation, 'adopt');

    // Wait for short TTL expiry and flip upstream healthy -> must fully recover to 'adopt'
    upstreamHealthy = true;
    await new Promise((r) => setTimeout(r, 40));
    const recoveredRep = await checkIpReputation({
        ip: '198.51.100.88',
        exitTimezone: 'Asia/Tokyo',
        expectedTimezone: 'Asia/Tokyo',
        dohEnabled: true,
        cacheTtlMs: 25,
        fetchFn: toggleFetchFn,
        resolve4Fn: async () => { throw Object.assign(new Error('NXDOMAIN'), { code: 'ENOTFOUND' }); }
    });
    assert.equal(recoveredRep.recommendation, 'adopt');
    assert.equal(recoveredRep.providers.ping0.riskScore, 6, 'Head/tooltip decoy 95%/99% must be stripped');
    assert.equal(recoveredRep.providers.ping0.details.ipType, 'residential');
    assert.equal(recoveredRep.providers.ping0.details.isNative, true);

    // ensureProxyIpReputationBeforeLaunch must invalidate proxy.last_reputation when expectedTimezone changes!
    const proxyRecord = {
        id: 'px-tz-switch',
        kind: 'socks5',
        host: '127.0.0.1',
        port: 1080,
        last_ip: '198.51.100.88',
        last_timezone: 'Asia/Tokyo',
        last_reputation: {
            ...recoveredRep,
            schemaVersion: 2,
            ip: '198.51.100.88',
            expectedTimezone: 'Asia/Tokyo',
            checkedAt: new Date().toISOString()
        }
    };
    let repFnInvocations = 0;
    const hitSameTz = await serverHooks.ensureProxyIpReputationBeforeLaunch(proxyRecord, null, {
        expectedTimezone: 'Asia/Tokyo',
        reputationFn: async () => {
            repFnInvocations += 1;
            return null;
        }
    });
    assert.equal(repFnInvocations, 0, 'Matching expectedTimezone must hit proxy.last_reputation cache');
    assert.equal(hitSameTz.expectedTimezone, 'Asia/Tokyo');

    const missNewTz = await serverHooks.ensureProxyIpReputationBeforeLaunch(proxyRecord, null, {
        expectedTimezone: 'Europe/London',
        reputationFn: async (args) => {
            repFnInvocations += 1;
            return {
                ...recoveredRep,
                schemaVersion: 2,
                ip: args.ip,
                checkedAt: new Date().toISOString(),
                recommendation: 'caution'
            };
        }
    });
    assert.equal(repFnInvocations, 1, 'Changed expectedTimezone must bypass stale timezone cache');
    assert.equal(missNewTz.expectedTimezone, 'Europe/London');

    // 3) IPv6 canonical normalization in probeWhoer & probeSkkConnectivity + private/NAT64/CGNAT exit penalty
    const skkIpv6 = await probeSkkConnectivity({
        ip: '2001:db8::1',
        fetchFn: async () => ({ ok: true, status: 200, headers: '', body: '2001:0db8:0000:0000:0000:0000:0000:0001' })
    });
    assert.equal(skkIpv6.details.splitRoutingMismatch, false, 'Compressed vs expanded IPv6 must not trigger false split-routing');

    const whoerNat64Private = await probeWhoer({
        ip: '64:ff9b::10.0.0.8',
        exitTimezone: 'UTC',
        expectedTimezone: 'UTC',
        dohEnabled: true,
        fetchFn: async () => ({ ok: true, status: 200, headers: '', body: JSON.stringify({ client_ip: '64:ff9b::0a00:0008' }) })
    });
    assert.ok(whoerNat64Private.score <= 40, `NAT64-embedded RFC1918 exit IP must receive -60 private exit penalty, got ${whoerNat64Private.score}`);

    // 4) evaluateIpAdoption 3rd-order guards: missing primary fraud score & elevated Ping0 risk
    const secondaryOnlyVerdict = evaluateIpAdoption({
        ip: '203.0.113.200',
        providers: {
            ippure: { status: 'error', score: null, riskScore: null },
            ping0: { status: 'partial', score: null, riskScore: null },
            scamalytics: { status: 'challenge', score: null, riskScore: null },
            spamhaus: { status: 'ok', score: 100, details: { listed: false } },
            whoer: { status: 'ok', score: 100, details: { tzMatch: true, dohEnabled: true } },
            skk: { status: 'ok', score: 100, details: { googleReachable: true, splitRoutingMismatch: false } }
        }
    });
    assert.equal(secondaryOnlyVerdict.recommendation, 'caution', 'Must never adopt when all 3 primary fraud sources failed');

    const highPing0Verdict = evaluateIpAdoption({
        ip: '203.0.113.201',
        providers: {
            ippure: { status: 'ok', score: 92, riskScore: 8, details: { isResidential: true, isNative: true } },
            ping0: { status: 'ok', score: 10, riskScore: 90, details: { riskPercent: 90, ipType: 'residential', isNative: true } },
            scamalytics: { status: 'ok', score: 95, riskScore: 5, details: {} }
        }
    });
    assert.equal(highPing0Verdict.recommendation, 'reject', 'Ping0 risk >= 85% must force reject');
});

test(`Chaos 2B (seed=${CHAOS_SEED}) [2101dd7 + 154eb74]: ping0-gate in-memory mock-launcher state machine enforces cooldown clock-jump clamping, proxy-credential browser rotation, and hung page.close() timeout recovery`, async () => {
    const origLaunch = __ping0GateTestHooks.launch;
    const origNow = __ping0GateTestHooks.now;
    const origCooldownMs = __ping0GateTestHooks.cooldownMs;
    const origCloseTimeoutMs = __ping0GateTestHooks.closeTimeoutMs;
    const prevGateEnv = process.env.PING0_GATE;

    let fakeClock = 1_700_000_000_000;
    const launchedProxies = [];
    const hangKeepaliveTimers = new Set();
    let closedBrowserCount = 0;
    let nextLaunchBehavior = 'fail';

    try {
        await resetPing0Gate({ clearCooldown: true });
        __ping0GateTestHooks.now = () => fakeClock;
        __ping0GateTestHooks.cooldownMs = 60_000;
        __ping0GateTestHooks.closeTimeoutMs = 35;
        __ping0GateTestHooks.launch = async ({ proxy }) => {
            launchedProxies.push(proxy);
            if (nextLaunchBehavior === 'fail') {
                throw new Error('Synthetic mock launcher failure');
            }
            const hangClose = nextLaunchBehavior === 'hang-page-close';
            let connected = true;
            return {
                isConnected: () => connected,
                async close() {
                    connected = false;
                    closedBrowserCount += 1;
                    for (const t of hangKeepaliveTimers) clearTimeout(t);
                    hangKeepaliveTimers.clear();
                },
                async newContext() {
                    return {
                        async cookies() {
                            return [{ name: 'token', value: 'mock-visitor-tok', domain: 'ping0.cc' }];
                        },
                        async close() {},
                        async newPage() {
                            return {
                                async goto() {},
                                async content() {
                                    return '<div class="riskitem riskcurrent"><span class="value">9%</span></div>';
                                },
                                async evaluate() {
                                    return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0';
                                },
                                url: () => 'https://ping0.cc/ip/203.0.113.9',
                                close() {
                                    if (hangClose) {
                                        // Keep a ref'd timer active until browser.close() so Node's event loop stays alive across unref'd withCloseTimeout!
                                        return new Promise((resolve) => {
                                            const t = setTimeout(resolve, 5000);
                                            hangKeepaliveTimers.add(t);
                                        });
                                    }
                                    return Promise.resolve();
                                }
                            };
                        }
                    };
                }
            };
        };

        process.env.PING0_GATE = 'on';

        // 1) 3 consecutive failures trigger cooldown; extreme backward wall-clock jump clamps cooldownRemainingMs <= cooldownMs
        for (let i = 0; i < 3; i += 1) {
            const res = await solvePing0Gate({ ip: '203.0.113.9', timeoutMs: 200 });
            assert.equal(res.ok, false);
            assert.equal(res.reason, 'launch_failed');
        }
        assert.equal(ping0GateStats().cooldownRemainingMs, 60_000);

        // Simulate clock jumping backward by 5 hours -> remaining cooldown must clamp to 60_000, never 5h+60s!
        fakeClock -= 5 * 3600 * 1000;
        const clampedStats = ping0GateStats();
        assert.ok(clampedStats.cooldownRemainingMs <= 60_000, `Cooldown must clamp on backward clock jump, got ${clampedStats.cooldownRemainingMs}`);
        const duringCooldown = await solvePing0Gate({ ip: '203.0.113.9' });
        assert.equal(duringCooldown.ok, false);
        assert.equal(duringCooldown.reason, 'cooldown');

        // Advance past cooldown -> recovers
        fakeClock += 61_000;
        assert.equal(ping0GateStats().cooldownRemainingMs, 0);

        // 2) Proxy credential / port switch forces old browser close & relaunch
        launchedProxies.length = 0;
        closedBrowserCount = 0;
        nextLaunchBehavior = 'ok';

        const ok1 = await solvePing0Gate({
            ip: '203.0.113.9',
            proxy: { kind: 'socks5', host: '127.0.0.1', port: 1080, username: 'alice', password: 'p1' }
        });
        assert.equal(ok1.ok, true);
        assert.equal(launchedProxies.length, 1);

        // Same proxy credentials -> reuses browser
        const ok2 = await solvePing0Gate({
            ip: '203.0.113.9',
            proxy: { kind: 'socks5', host: '127.0.0.1', port: 1080, username: 'alice', password: 'p1' }
        });
        assert.equal(ok2.ok, true);
        assert.equal(launchedProxies.length, 1);
        assert.equal(closedBrowserCount, 0);

        // Changed password -> must tear down previous browser and launch fresh browser!
        const ok3 = await solvePing0Gate({
            ip: '203.0.113.9',
            proxy: { kind: 'socks5', host: '127.0.0.1', port: 1080, username: 'alice', password: 'p2-rotated' }
        });
        assert.equal(ok3.ok, true);
        assert.equal(closedBrowserCount, 1, 'Proxy credential rotation must close previous browser instance');
        assert.equal(launchedProxies.length, 2);

        // 3) Hung page.close() must time out cleanly via withCloseTimeout and force-close poisoned browser handle
        await resetPing0Gate({ clearCooldown: true });
        closedBrowserCount = 0;
        nextLaunchBehavior = 'hang-page-close';
        const t0 = performance.now();
        const hungCloseRes = await solvePing0Gate({ ip: '203.0.113.9' });
        const elapsed = performance.now() - t0;
        assert.equal(hungCloseRes.ok, true);
        assert.ok(elapsed < 1500, `Hung page.close() must break within closeTimeoutMs budget, took ${elapsed}ms`);
        await new Promise((r) => setTimeout(r, 20));
        assert.ok(closedBrowserCount >= 1, 'Hung page.close() must trigger poisoned browser teardown');
    } finally {
        for (const t of hangKeepaliveTimers) clearTimeout(t);
        hangKeepaliveTimers.clear();
        process.env.PING0_GATE = prevGateEnv || 'off';
        __ping0GateTestHooks.launch = origLaunch;
        __ping0GateTestHooks.now = origNow;
        __ping0GateTestHooks.cooldownMs = origCooldownMs;
        __ping0GateTestHooks.closeTimeoutMs = origCloseTimeoutMs;
        await resetPing0Gate({ clearCooldown: true });
    }
});

test(`Chaos 2C (seed=${CHAOS_SEED}) [2101dd7 + 154eb74]: proxy-relay + browser-telemetry survives 40-way concurrent upstream RST/garbage/chunked-truncation, blocks HTTP pipelined smuggling & Teredo/ISATAP SSRF, and redacts multi-encoded credentials`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x22021803);
    const secretUser = 'corp_user@1';
    const secretPass = 'S3cr3t!Pass@Word#99';
    const emittedEvents = [];

    const telemetry = createProfileTelemetryObserver({
        profileId: 'prof-relay-chaos',
        profileName: 'Relay Chaos Profile',
        proxySummary: { kind: 'http', host: '127.0.0.1', port: 0 },
        emitEvent: (ev) => emittedEvents.push(ev),
        maxRecent: 50,
        burstWindowMs: 100,
        maxEmitsPerWindow: 25
    });

    // Local fault-injecting HTTP upstream proxy on 127.0.0.1:0
    let upstreamReqCount = 0;
    const receivedUpstreamPaths = [];
    const upstreamSockets = new Set();

    const faultUpstream = net.createServer((sock) => {
        upstreamSockets.add(sock);
        sock.on('close', () => upstreamSockets.delete(sock));
        sock.on('error', () => {});

        let buf = Buffer.alloc(0);
        sock.on('data', (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            const mode = upstreamReqCount++ % 5;
            if (mode === 0) {
                // Instant TCP RST / destroy
                sock.destroy();
                return;
            }
            if (mode === 1) {
                // Garbage bytes + half-close with echoed encoded secret in error banner
                sock.end(`HTTP/1.1 407 Proxy Auth Required\r\nX-Diag: failed for ${encodeURIComponent(secretUser)}:${encodeURIComponent(encodeURIComponent(secretPass))}\r\n\r\n\xff\xfe\x00GARBAGE`);
                return;
            }
            const str = buf.toString('latin1');
            if (!str.includes('\r\n\r\n')) return;

            const reqLine = str.split('\r\n')[0];
            receivedUpstreamPaths.push(reqLine);

            if (str.includes('X-Chaos-Truncate-Resp: 1')) {
                // Truncated chunked response mid-stream
                sock.write('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10\r\nHALF_BODY');
                sock.destroy();
                return;
            }
            const body = 'OK_SINGLE';
            sock.end(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
        });
    });

    await new Promise((resolve) => faultUpstream.listen(0, '127.0.0.1', resolve));
    const upstreamPort = faultUpstream.address().port;

    // Also spin up a local SOCKS5 fault upstream that injects malformed SOCKS5 replies / RSTs
    let socksModeCounter = 0;
    const socksUpstream = net.createServer((sock) => {
        upstreamSockets.add(sock);
        sock.on('close', () => upstreamSockets.delete(sock));
        sock.on('error', () => {});
        sock.once('data', () => {
            const m = socksModeCounter++ % 3;
            if (m === 0) {
                sock.destroy();
            } else if (m === 1) {
                sock.end(Buffer.from([0x99, 0xff])); // invalid SOCKS version
            } else {
                sock.write(Buffer.from([0x05, 0x00]));
                sock.once('data', () => {
                    sock.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); // REP=0x05 connection refused
                });
            }
        });
    });
    await new Promise((resolve) => socksUpstream.listen(0, '127.0.0.1', resolve));
    const socksUpstreamPort = socksUpstream.address().port;

    const httpRelay = await startLocalProxyRelay(
        {
            kind: 'http',
            host: '127.0.0.1',
            port: upstreamPort,
            username: secretUser,
            password: secretPass
        },
        {
            blockPrivateTargets: true,
            protectedPorts: [22, 9222],
            onAnomaly: (ev) => telemetry.recordNetAnomaly(ev)
        }
    );

    const socksRelay = await startLocalProxyRelay(
        {
            kind: 'socks5',
            host: '127.0.0.1',
            port: socksUpstreamPort,
            username: secretUser,
            password: secretPass
        },
        {
            blockPrivateTargets: true,
            onAnomaly: (ev) => telemetry.recordNetAnomaly(ev)
        }
    );

    function sendRawTcp(port, payloads, { delayMs = 2 } = {}) {
        return new Promise((resolve) => {
            const clientSock = net.createConnection({ host: '127.0.0.1', port });
            const chunks = [];
            const timer = setTimeout(() => clientSock.destroy(), 1500);
            timer.unref?.();
            clientSock.on('data', (d) => chunks.push(d));
            clientSock.on('error', () => {});
            clientSock.on('close', () => {
                clearTimeout(timer);
                resolve(Buffer.concat(chunks).toString('latin1'));
            });
            clientSock.on('connect', async () => {
                for (const p of payloads) {
                    if (clientSock.destroyed) break;
                    clientSock.write(p);
                    if (delayMs > 0) await new Promise((r) => setTimeout(r, delayMs));
                }
                if (!clientSock.destroyed) clientSock.end();
            });
        });
    }

    try {
        // 1) SSRF & Teredo / ISATAP / Multicast / Reserved / Protected-Loopback policy checks
        const blockedTargets = [
            ['224.0.0.1', 80, 'multicast'],
            ['240.0.0.250', 80, 'reserved'],
            ['[ff02::1]', 80, 'multicast'],
            ['[2001:db8::5efe:10.0.0.1]', 80, 'rfc1918'],       // ISATAP RFC1918
            ['[2001:0000:4136:e378:8000:63bf:f5ff:fffd]', 80, 'rfc1918'], // Teredo XORed 10.0.0.2 (~0x0a00=0xf5ff, ~0x0002=0xfffd)
            ['[64:ff9b::192.168.1.1]', 80, 'rfc1918'],          // NAT64 RFC1918
            ['127.0.0.1', httpRelay.port, 'protected-loopback-port']
        ];
        for (const [host, port, expectedReason] of blockedTargets) {
            const pol = evaluateRelayTargetPolicy(host, port, {
                blockPrivateTargets: true,
                protectedPorts: new Set([httpRelay.port])
            });
            assert.equal(pol.blocked, true, `Target ${host}:${port} must be blocked`);
            assert.equal(pol.reason, expectedReason);
        }
        assert.equal(classifyPrivateOrLoopbackHost(''), 'invalid');
        assert.equal(classifyPrivateOrLoopbackHost('999.999.999.999'), 'invalid');

        // 2) HTTP Smuggling / Malformed Framing / Pipelining Isolation over live HTTP relay
        const badHttpRequests = [
            // Duplicate conflicting Host headers -> 400
            `GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nHost: evil.example.org\r\n\r\n`,
            // Content-Length + Transfer-Encoding conflict -> 400
            `POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n`,
            // Scheme-relative smuggling -> 400
            `GET //169.254.169.254/latest/meta-data HTTP/1.1\r\nHost: example.com\r\n\r\n`,
            // Leading whitespace on request line -> 400
            ` GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n`,
            // Obs-fold header -> 400
            `GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n X-Folded: smuggled\r\n\r\n`
        ];
        for (const rawReq of badHttpRequests) {
            const resp = await sendRawTcp(httpRelay.port, [rawReq], { delayMs: 0 });
            assert.match(resp, /^HTTP\/1\.1 400 Bad Request/, `Smuggled request must fail-closed with 400: ${rawReq.split('\r\n')[0]}`);
        }

        // SSRF over live HTTP relay -> 403 Forbidden
        const ssrfResp = await sendRawTcp(
            httpRelay.port,
            [`CONNECT [2001:db8::5efe:192.168.1.50]:443 HTTP/1.1\r\nHost: [2001:db8::5efe:192.168.1.50]:443\r\n\r\n`],
            { delayMs: 0 }
        );
        assert.match(ssrfResp, /^HTTP\/1\.1 403 Forbidden/);

        // 3) 40-way concurrent mixed chaos storm (pipelined 2nd smuggled request, truncated chunked body, bad chunk size, SOCKS5 faults, & live setUpstream rotation)
        const tasks = [];
        for (let i = 0; i < 40; i += 1) {
            if (i === 15) {
                // Hot-rotate upstream credentials mid-storm
                httpRelay.setUpstream({
                    kind: 'http',
                    host: '127.0.0.1',
                    port: upstreamPort,
                    username: secretUser,
                    password: `${secretPass}_rotated`
                });
            }
            const variant = rng.int(0, 4);
            if (variant === 0) {
                // Pipelined request: 1st request + smuggled 2nd request after Content-Length body
                tasks.push(sendRawTcp(httpRelay.port, [
                    `POST http://93.184.216.34/first-${i} HTTP/1.1\r\nHost: 93.184.216.34\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nHELLO` +
                    `GET http://93.184.216.34/SMUGGLED_SECOND_REQ HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n`
                ]));
            } else if (variant === 1) {
                // Chunked request truncated mid-chunk + smuggled trailer test
                tasks.push(sendRawTcp(httpRelay.port, [
                    `POST http://93.184.216.34/chunk-trunc-${i} HTTP/1.1\r\nHost: 93.184.216.34\r\nTransfer-Encoding: chunked\r\n\r\n`,
                    `8\r\n1234` // truncated before 8 bytes!
                ]));
            } else if (variant === 2) {
                // Valid chunked request followed by smuggled pipelined 2nd request after 0\r\n\r\n
                tasks.push(sendRawTcp(httpRelay.port, [
                    `POST http://93.184.216.34/chunk-ok-${i} HTTP/1.1\r\nHost: 93.184.216.34\r\nTransfer-Encoding: chunked\r\n\r\n`,
                    `4\r\nDATA\r\n0\r\n\r\nGET http://93.184.216.34/SMUGGLED_AFTER_CHUNK HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n`
                ]));
            } else if (variant === 3) {
                // Upstream truncated chunked response
                tasks.push(sendRawTcp(httpRelay.port, [
                    `GET http://93.184.216.34/trunc-resp-${i} HTTP/1.1\r\nHost: 93.184.216.34\r\nX-Chaos-Truncate-Resp: 1\r\n\r\n`
                ]));
            } else {
                // SOCKS5 client handshake into faulty SOCKS5 upstream
                tasks.push(sendRawTcp(socksRelay.port, [
                    Buffer.from([0x05, 0x01, 0x00]),
                    Buffer.from([0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x00, 0x50])
                ]));
            }
        }

        await Promise.all(tasks);

        // Verify ZERO smuggled 2nd requests were ever forwarded to upstream!
        for (const reqLine of receivedUpstreamPaths) {
            assert.ok(
                !reqLine.includes('SMUGGLED_SECOND_REQ') && !reqLine.includes('SMUGGLED_AFTER_CHUNK'),
                `Pipelined smuggled request leaked to upstream: ${reqLine}`
            );
        }

        // Verify telemetry recorded anomalies without leaking raw, URL-encoded, or double-encoded credentials
        const serializedTelemetry = JSON.stringify({
            buffers: telemetry.getRecentBuffers(),
            emitted: emittedEvents
        });
        for (const forbidden of [
            secretUser,
            secretPass,
            encodeURIComponent(secretUser),
            encodeURIComponent(secretPass),
            encodeURIComponent(encodeURIComponent(secretPass))
        ]) {
            assert.ok(
                !serializedTelemetry.includes(forbidden),
                `Telemetry leaked proxy credential variant: ${forbidden}`
            );
        }
    } finally {
        telemetry.detach();
        await Promise.resolve(httpRelay?.close?.()).catch(() => {});
        await Promise.resolve(socksRelay?.close?.()).catch(() => {});
        for (const s of upstreamSockets) {
            try { s.destroy(); } catch {}
        }
        await new Promise((r) => faultUpstream.close(() => r()));
        await new Promise((r) => socksUpstream.close(() => r()));
    }
});

test(`Chaos 2D (seed=${CHAOS_SEED}) [2101dd7 + 154eb74]: browser-telemetry + sanitizeProxyForTelemetry enforces payload byte caps, survives cyclic/throwing objects, and redacts pre-window truncated URLs, double-encoded emails, and U+2028/U+2029 headers`, async () => {
    const rawJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZW1haWwiOiJsZWFrQGV4YW1wbGUuY29tIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

    // 1) Pre-window boundary URL credential truncation + unclosed IPv6 bracket + double-encoded email + U+2028/U+2029 headers
    const padPrefix = 'A'.repeat(131_055); // right near MAX_SANITIZE_PRE_WINDOW_CAP (131_072)
    const boundaryUrlBomb = `${padPrefix} https://leaked_boundary_user:leaked_boundary_pass@example.com/path`;
    const cleanedBoundary = sanitizeTelemetryText(boundaryUrlBomb, 140_000);
    assert.ok(!cleanedBoundary.includes('leaked_boundary_user'), 'Truncated pre-window URL userinfo must be redacted');
    assert.ok(!cleanedBoundary.includes('leaked_boundary_pass'), 'Truncated pre-window URL password must be redacted');

    const multiVectorText = [
        'Authorization: Bearer TopSecretBearerToken_123456\u2028NextLineKeep',
        'Set-Cookie: cfx_session=SuperSecretCookieVal999; HttpOnly\u2029AfterParagraph',
        '{"totp_secret":"JBSWY3DPEHPK3PXP","otpauth_uri":"otpauth://totp/Google:alice@gmail.com?secret=JBSWY3DP","recovery_key":"rk_live_99887766","magic_token":"mt_secret_5544"}',
        'socks5h://u:p@ss@[fe80::1%eth0:1080/test',
        'unclosed bracket https://admin:rawpass@[2001:db8::1/login?email=victim%2540gmail.com&other=bob%40yahoo.com',
        `jwt=${rawJwt}`
    ].join(' | ');

    const cleanedMulti = sanitizeTelemetryText(multiVectorText, 2000);
    for (const secretFragment of [
        'TopSecretBearerToken_123456',
        'SuperSecretCookieVal999',
        'JBSWY3DPEHPK3PXP',
        'otpauth://totp',
        'rk_live_99887766',
        'mt_secret_5544',
        'p@ss',
        'rawpass',
        'victim%2540gmail.com',
        'bob%40yahoo.com',
        'alice@gmail.com',
        'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
    ]) {
        assert.ok(!cleanedMulti.includes(secretFragment), `Secret fragment survived sanitizeTelemetryText: ${secretFragment}`);
    }

    // Overlong host/origin capping in sanitizeTelemetryUrl
    const hugeHostUrl = sanitizeTelemetryUrl(`https://${'sub.'.repeat(90)}example.com/users/alice%2540gmail.com/profile?token=secret`);
    assert.ok(hugeHostUrl.host.length <= 256);
    assert.ok(hugeHostUrl.origin.length <= 260);
    assert.ok(!hugeHostUrl.sanitized.includes('alice'));
    assert.ok(!hugeHostUrl.sanitized.includes('secret'));

    // 2) serverHooks.sanitizeProxyForTelemetry extended sensitive key redaction & __proto__ safety
    const rawProxyObj = JSON.parse('{"__proto__":{"pollutedProxy":true}}');
    Object.assign(rawProxyObj, {
        id: 'px-1',
        kind: 'socks5',
        host: '198.51.100.10',
        admin_password: 'adm_secret_123',
        totp_secret: 'TOTP_999',
        otpauth_uri: 'otpauth://totp/sec',
        recovery_key: 'rec_key_123',
        security_token: 'sec_tok_456',
        url: 'socks5://inline_u:inline_p@198.51.100.10:1080',
        notes: 'contact ops_admin%2540corp.test with Bearer SecretNoteToken12345'
    });
    const cleanProxy = serverHooks.sanitizeProxyForTelemetry(rawProxyObj);
    assert.equal(({}).pollutedProxy, undefined);
    assert.equal(cleanProxy.admin_password, '[redacted]');
    assert.equal(cleanProxy.totp_secret, '[redacted]');
    assert.equal(cleanProxy.otpauth_uri, '[redacted]');
    assert.equal(cleanProxy.recovery_key, '[redacted]');
    assert.equal(cleanProxy.security_token, '[redacted]');
    assert.ok(!String(cleanProxy.url).includes('inline_p'));
    assert.ok(!String(cleanProxy.notes).includes('ops_admin'));
    assert.ok(!String(cleanProxy.notes).includes('SecretNoteToken12345'));

    // 3) Observer burst bucket eviction (>256 domains), cyclic/throwing extraContext, & MAX_DIAGNOSTIC_PAYLOAD_BYTES cap
    let simClock = 1_700_000_000_000;
    const observer = createProfileTelemetryObserver({
        profileId: 'p-mem-cap',
        profileName: 'Memory Cap Profile '.repeat(20),
        proxySummary: rawProxyObj,
        maxRecent: 25,
        burstWindowMs: 1000,
        maxEmitsPerWindow: 10,
        nowFn: () => simClock
    });

    try {
        for (let i = 0; i < 340; i += 1) {
            simClock += 3;
            observer.recordNetAnomaly({
                targetHost: `shard-${i}.login.google.com`,
                targetPort: 443,
                reason: `ECONNRESET https://u${i}:secret_${i}@proxy.test/path`,
                stage: 'connect',
                elapsedMs: i
            });
        }
        const buffers = observer.getRecentBuffers();
        assert.equal(buffers.recentNetAnomalies.length, 25, 'Ring buffer must never exceed maxRecent=25');
        assert.ok(observer.getAnomalyCounts().rateLimited > 0, 'Per-profile emission budget must rate-limit burst');

        // Build oversized DOM + cyclic/throwing extraContext for captureActivePageDiagnostic
        const cyclicExtra = { label: 'root' };
        cyclicExtra.self = cyclicExtra;
        cyclicExtra.totp_secret = 'MUST_DROP_SENSITIVE_KEY';
        cyclicExtra.hugeArray = Array.from({ length: 120 }, (_, i) => `chunk_${i}_${'X'.repeat(800)}`);
        Object.defineProperty(cyclicExtra, 'throwingField', {
            enumerable: true,
            get() { throw new Error('extra getter explosion'); }
        });

        const fakeOversizedPage = {
            isClosed: () => false,
            url: () => 'https://accounts.google.com/v3/signin/identifier?email=leak%2540gmail.com',
            evaluate: async () => ({
                url: 'https://accounts.google.com/v3/signin/identifier?token=secret',
                title: 'Sign in - Google Accounts '.repeat(40),
                readyState: 'complete',
                visibilityState: 'visible',
                hasFocus: true,
                viewport: { innerWidth: 1440, innerHeight: 900, devicePixelRatio: 2 },
                activeElement: { tag: 'INPUT', id: 'identifierId', type: 'email' },
                iframes: Array.from({ length: 60 }, (_, idx) => ({
                    src: `https://frame-${idx}.example.com/embed?jwt=${rawJwt}`,
                    id: `f-${idx}`,
                    title: 'Frame '.repeat(30),
                    width: 300,
                    height: 200,
                    visible: true
                })),
                challengeSignals: Array.from({ length: 40 }, (_, idx) => ({
                    kind: 'banner',
                    selector: `#sig-${idx}`,
                    text: 'Diagnostic text '.repeat(40)
                })),
                interactiveButtons: Array.from({ length: 50 }, (_, idx) => ({
                    tag: 'BUTTON',
                    text: `Action Button ${idx} `.repeat(20),
                    disabled: false
                })),
                fixedOverlays: Array.from({ length: 30 }, (_, idx) => ({
                    selector: `.overlay-${idx}`,
                    zIndex: 9999,
                    coverageRatio: 0.95
                }))
            })
        };
        const fakePwContext = {
            pages: () => [fakeOversizedPage],
            on: () => {}
        };

        const diag = await observer.captureActivePageDiagnostic(fakePwContext, {
            source: 'chaos-2d',
            recentNetdLines: Array.from({ length: 80 }, (_, idx) => `netd[${idx}] socks5://u:pass_${idx}@127.0.0.1:1080 ${'Z'.repeat(300)}`),
            vpnEffective: { exitIp: '203.0.113.7', secret_key: 'MUST_REDACT' },
            cyclicExtra
        });

        assert.equal(diag.ok, true);
        const rawJson = JSON.stringify(diag.snapshot);
        const actualBytes = Buffer.byteLength(rawJson, 'utf8');
        assert.ok(actualBytes <= 60 * 1024, `Diagnostic snapshot must respect 60 KiB cap, got ${actualBytes} bytes`);
        assert.ok(diag.snapshot.payloadBytes <= 60 * 1024);
        assert.ok(!rawJson.includes('MUST_DROP_SENSITIVE_KEY'));
        assert.ok(!rawJson.includes('MUST_REDACT'));
        assert.ok(!rawJson.includes('pass_0'));
        assert.ok(!rawJson.includes('leak%2540gmail.com'));
    } finally {
        observer.detach();
    }
});

// ---------------------------------------------------------------------------
// CLUSTER 3: camoufox-camera.mjs + child.sys.mjs + camera-fingerprint.mjs
// ---------------------------------------------------------------------------

test(`Chaos 3A (seed=${CHAOS_SEED}) [0ea616e + 154eb74]: camera-fingerprint + camoufox-camera clamps poisoned disk configs, survives Symbol/null-proto descriptors, deduplicates context re-injection, and syncs Xray canvas on empty/gesture frames`, async () => {
    const facecamRoot = path.join(SUITE_TMP_ROOT, 'facecam-chaos-3a');
    fs.mkdirSync(facecamRoot, { recursive: true, mode: 0o700 });

    const throwingObj = {
        toString() { throw new Error('hostile toString'); },
        valueOf() { throw new Error('hostile valueOf'); }
    };
    const nullProtoPreset = Object.assign(Object.create(null), {
        id: Symbol('bad-id'),
        deviceModel: throwingObj,
        os: '  MacOS  ',
        label: ''
    });

    // 1) Symbol / throwing descriptors never crash getFacecamDir, deriveCameraIds, or resolveCameraModelForPreset
    const safeDir = getFacecamDir(Symbol('sym-prof'), facecamRoot);
    assert.equal(path.basename(safeDir), 'default');
    const symIds = deriveCameraIds(Symbol('sym-prof'));
    assert.equal(symIds.deviceId.length, 44);
    assert.notEqual(symIds.deviceId, symIds.groupId);
    assert.match(symIds.deviceId, /^[A-Za-z0-9]{43}=$/);
    assert.match(symIds.groupId, /^[A-Za-z0-9]{43}=$/);
    const modelRes = resolveCameraModelForPreset(nullProtoPreset, { profileKey: 'p1' });
    assert.equal(modelRes.os, 'macos');
    assert.ok(modelRes.label.length > 0);

    // 2) Poisoned existing config.json on disk (maxWidth: 999999, maxHeight: 999999, maxFps: 9999) MUST clamp to 1280x720@30
    const profCamDir = getFacecamDir('poisoned-cam-prof', facecamRoot);
    fs.mkdirSync(profCamDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
        path.join(profCamDir, 'config.json'),
        JSON.stringify({
            mode: 'pack',
            width: 7680,
            height: 4320,
            fps: 240,
            maxWidth: 999999,
            maxHeight: 999999,
            maxFps: 9999,
            videoInputCount: 1
        }),
        'utf8'
    );
    // 2a) Background pack refresh (no preset passed) reading poisoned existing config.json (maxWidth: 999999, maxHeight: 999999, maxFps: 9999) MUST clamp to 1280x720@30
    const clampedDisk = prepareFacecamDiskConfig(
        'poisoned-cam-prof',
        { mode: '  PACK  ', width: Symbol('w'), height: -50, fps: Number.NaN },
        { facecamRoot }
    );
    assert.ok(clampedDisk.maxWidth <= 1280, `Expected maxWidth <= 1280, got ${clampedDisk.maxWidth}`);
    assert.ok(clampedDisk.maxHeight <= 720, `Expected maxHeight <= 720, got ${clampedDisk.maxHeight}`);
    assert.ok(clampedDisk.maxFps <= 30, `Expected maxFps <= 30, got ${clampedDisk.maxFps}`);
    const persistedDiskCfg = JSON.parse(fs.readFileSync(path.join(clampedDisk.dir, 'config.json'), 'utf8'));
    assert.equal(persistedDiskCfg.maxWidth, clampedDisk.maxWidth);
    assert.equal(persistedDiskCfg.maxHeight, clampedDisk.maxHeight);
    assert.equal(persistedDiskCfg.maxFps, clampedDisk.maxFps);

    // 2b) Explicit 1080p hardware preset resolves hardware 1920x1080@30 while width/height/fps options still clamp to <=1280x720@30
    const presetDisk = prepareFacecamDiskConfig(
        'poisoned-cam-prof',
        { mode: '  PACK  ', width: 99999, height: 99999, fps: 999 },
        { facecamRoot, preset: { os: 'windows', presetId: 'win-desktop' } }
    );
    assert.equal(presetDisk.width, 1280);
    assert.equal(presetDisk.height, 720);
    assert.equal(presetDisk.fps, 30);

    // 3) resolveCameraOptions & installCameraInjection mode normalization, malformed payload rejection, & context destroy/re-inject
    const normOpts = resolveCameraOptions({
        CAMERA_INJECT_MODE: '  FrAmEs  ',
        CAMERA_INJECT_URL: 'http://127.0.0.1:0/frame.jpg'
    });
    assert.equal(normOpts?.mode, 'frames');

    const makeMockContext = () => {
        const scripts = [];
        const exposed = [];
        const routes = [];
        return {
            scripts,
            exposed,
            routes,
            async addInitScript(src) { scripts.push(src); },
            async exposeFunction(name, fn) { exposed.push({ name, fn }); },
            async route(url, fn) { routes.push({ url, fn }); }
        };
    };

    const ctx1 = makeMockContext();
    // Invalid / empty descriptors MUST fail-closed (return false, 0 scripts added)
    for (const badOpt of [
        { mode: '  OFF  ', image: FAKE_PNG_B64 },
        { mode: 'unknown_mode', image: FAKE_PNG_B64 },
        { mode: 'image', image: '' },
        { mode: 'image', image: null },
        { mode: 'frames', url: '' },
        { mode: 'pack', pack: { idle: [] } },
        { mode: 'pack', pack: null }
    ]) {
        const installed = await installCameraInjection(ctx1, badOpt);
        assert.equal(installed, false, `Malformed camera option ${JSON.stringify(badOpt)} must return false`);
    }
    assert.equal(ctx1.scripts.length, 0);
    assert.equal(ctx1.exposed.length, 0);
    assert.equal(ctx1.routes.length, 0);

    // Valid frames injection deduplicates network route bridge on same context without leaking exposeFunction globals
    assert.equal(await installCameraInjection(ctx1, { mode: '  FRAMES ', url: 'http://127.0.0.1:1/f.jpg', fps: 999 }), true);
    assert.equal(await installCameraInjection(ctx1, { mode: 'frames', url: 'http://127.0.0.1:1/f.jpg', fps: 999 }), true);
    assert.equal(ctx1.exposed.length, 0, 'exposeFunction must never leak __camoufoxPullCameraFrame__ onto page window');
    assert.equal(ctx1.routes.length, 1, 'frame route bridge must only register once per live Playwright context');
    assert.equal(ctx1.scripts.length, 2);

    const ctx2 = makeMockContext(); // simulates new context after previous context destruction
    assert.equal(await installCameraInjection(ctx2, { mode: '  ImAgE ', image: `data:image/png;base64,${FAKE_PNG_B64}` }), true);
    assert.equal(ctx2.scripts.length, 1);

    // 4) Execute buildInitSource inside simulated Xray/page dual-realm VM with 0x0 empty image -> active image + gesture warp
    const initScript = buildInitSource({
        mode: '  IMAGE  ',
        image: `data:image/png;base64,${FAKE_PNG_B64}`,
        width: 99999,   // clamps to 1280
        height: -100,   // falls back to CAMERA_DEFAULTS.height (720)
        fps: Symbol(),  // falls back to CAMERA_DEFAULTS.fps
        face: { cx: -5, cy: 99, w: Number.NaN, h: 0.001 }
    });

    const rafQueue = [];
    const intervalCallbacks = [];
    const createdCanvases = [];
    let currentImgDims = { width: 0, height: 0 }; // starts as 0x0 empty/unloaded frame!
    let simNow = 1000;

    function makeDualRealmCanvas() {
        const unwrapped = {
            width: 0,
            height: 0,
            drawCalls: 0,
            getContext() {
                return {
                    filter: 'none',
                    fillStyle: '#000',
                    globalAlpha: 1,
                    globalCompositeOperation: 'source-over',
                    save() {},
                    restore() {},
                    setTransform() {},
                    clearRect() {},
                    fillRect() {},
                    translate() {},
                    rotate() {},
                    scale() {},
                    beginPath() {},
                    closePath() {},
                    arc() {},
                    rect() {},
                    ellipse() {},
                    fill() {},
                    clip() {},
                    drawImage(...args) {
                        for (const a of args.slice(1)) {
                            assert.ok(Number.isFinite(a), `drawImage received non-finite coord: ${a}`);
                        }
                        unwrapped.drawCalls += 1;
                    },
                    getImageData(_x, _y, w, h) {
                        return { data: new Uint8ClampedArray(Math.max(1, w) * Math.max(1, h) * 4) };
                    },
                    putImageData() {}
                };
            },
            captureStream() {
                return {
                    getVideoTracks: () => [{
                        readyState: 'live',
                        enabled: true,
                        stop() {},
                        getSettings: () => ({ width: unwrapped.width, height: unwrapped.height }),
                        addEventListener() {}
                    }],
                    getAudioTracks: () => [],
                    getTracks: () => []
                };
            }
        };
        const xrayWrapper = {
            width: 300,
            height: 150,
            isConnected: true,
            style: {},
            setAttribute() {},
            wrappedJSObject: unwrapped,
            getContext() {
                // Separate dummy Xray context: if paintImage() mistakenly drew to ctx instead of uCtx, unwrapped.drawCalls would stay 0!
                return {
                    filter: 'none',
                    fillStyle: '#000',
                    globalAlpha: 1,
                    globalCompositeOperation: 'source-over',
                    save() {},
                    restore() {},
                    setTransform() {},
                    clearRect() {},
                    fillRect() {},
                    translate() {},
                    rotate() {},
                    scale() {},
                    beginPath() {},
                    closePath() {},
                    arc() {},
                    rect() {},
                    ellipse() {},
                    fill() {},
                    clip() {},
                    drawImage() {},
                    getImageData(_x, _y, w, h) {
                        return { data: new Uint8ClampedArray(Math.max(1, w) * Math.max(1, h) * 4) };
                    },
                    putImageData() {}
                };
            }
        };
        createdCanvases.push({ xrayWrapper, unwrapped });
        return xrayWrapper;
    }

    const pageMainWorld = {
        Object,
        Array,
        Promise,
        Function,
        Error,
        DOMException: Error,
        navigator: {
            mediaDevices: {
                getUserMedia: async () => { throw new Error('native fallback forbidden'); },
                enumerateDevices: async () => []
            }
        }
    };

    const xraySandbox = vm.createContext({
        Object,
        Array,
        Promise,
        Math,
        Number,
        String,
        JSON,
        Uint8ClampedArray,
        console: { warn() {}, error() {}, log() {} },
        performance: { now: () => simNow },
        requestAnimationFrame(cb) { rafQueue.push(cb); return rafQueue.length; },
        cancelAnimationFrame() {},
        setTimeout(cb) { rafQueue.push(cb); return rafQueue.length; },
        clearTimeout() {},
        setInterval(cb) { intervalCallbacks.push(cb); return intervalCallbacks.length; },
        clearInterval() {},
        Image: class MockImg {
            constructor() {
                this.onload = null;
                this.onerror = null;
            }
            get width() { return currentImgDims.width; }
            get height() { return currentImgDims.height; }
            set src(_v) {
                if (this.onload) this.onload();
            }
        },
        document: {
            hidden: false,
            createElement(tag) {
                if (tag === 'canvas') return makeDualRealmCanvas();
                return {};
            },
            addEventListener() {}
        }
    });
    xraySandbox.window = xraySandbox;
    xraySandbox.window.wrappedJSObject = pageMainWorld;
    xraySandbox.navigator = pageMainWorld.navigator;

    vm.runInContext(initScript, xraySandbox, { timeout: 3000 });

    // Primary stream canvas unwrapped dimensions must be synced to 1280 x 720 (CAMERA_DEFAULTS.height)
    assert.ok(createdCanvases.length >= 1);
    assert.equal(createdCanvases[0].unwrapped.width, 1280);
    assert.equal(createdCanvases[0].unwrapped.height, CAMERA_DEFAULTS.height);
    assert.equal(pageMainWorld.__CAMERA_GESTURE__, undefined, '__CAMERA_GESTURE__ must NOT be exposed to page world');
    assert.equal(pageMainWorld.__CAMERA_INJECTED__, undefined, '__CAMERA_INJECTED__ must NOT be exposed to page world');
    assert.equal(pageMainWorld.__CAMERA_READY__, undefined, '__CAMERA_READY__ must NOT be exposed to page world');
    assert.equal(pageMainWorld.__CAMERA_DIAG__, undefined, '__CAMERA_DIAG__ must NOT be exposed to page world');

    // Step 1: Run rAF + interval tick while IMG is 0x0 empty frame -> must safely no-op (0 drawImage calls, no NaN/div-by-zero)
    for (const fn of [...rafQueue.splice(0, rafQueue.length), ...intervalCallbacks]) fn();
    assert.equal(createdCanvases[0].unwrapped.drawCalls, 0, '0x0 empty frame must not invoke drawImage');

    // Step 2: Populate valid frame dimensions -> must render onto unwrapped uCtx cleanly with zero globals leaked
    currentImgDims = { width: 640, height: 480 };
    simNow += 250;
    for (const fn of [...rafQueue.splice(0, rafQueue.length), ...intervalCallbacks]) fn();
    assert.ok(createdCanvases[0].unwrapped.drawCalls > 0, 'Valid frame must paint onto unwrapped canvas');
});

test(`Chaos 3B (seed=${CHAOS_SEED}) [0ea616e + 154eb74]: camera/kernel/child.sys.mjs rejects boolean/throwing constraints without TypeError, survives empty/truncated frame batches, and leaves zero leaked bitmaps/timers across mid-decode didDestroy & re-injection`, async () => {
    const prevGlobals = {
        JSWindowActorChild: globalThis.JSWindowActorChild,
        JSWindowActorParent: globalThis.JSWindowActorParent,
        Services: globalThis.Services,
        Cu: globalThis.Cu,
        Cc: globalThis.Cc,
        Ci: globalThis.Ci
    };

    const facecamDir = path.join(SUITE_TMP_ROOT, 'kernel-chaos-3b');
    fs.mkdirSync(facecamDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(facecamDir, 'idle.json'), JSON.stringify([FAKE_JPEG_B64]), 'utf8');
    fs.writeFileSync(path.join(facecamDir, 'actions.json'), JSON.stringify({ nod: [FAKE_PNG_B64] }), 'utf8');
    fs.writeFileSync(
        path.join(facecamDir, 'config.json'),
        JSON.stringify({ mode: 'pack', width: 640, height: 480, fps: 24, videoInputCount: 1 }),
        'utf8'
    );

    const prefStore = new Map([['camoufox.camera.dir', facecamDir]]);
    const nsTimers = new Set();
    const observers = new Map();

    class MockNsIFile {
        initWithPath(p) { this.path = p; this.leafName = path.basename(p); }
        exists() { return fs.existsSync(this.path); }
        isDirectory() { return fs.existsSync(this.path) && fs.statSync(this.path).isDirectory(); }
        get lastModifiedTime() { return fs.existsSync(this.path) ? Math.floor(fs.statSync(this.path).mtimeMs) : 0; }
        get fileSize() { return fs.existsSync(this.path) ? fs.statSync(this.path).size : 0; }
    }
    class MockFis {
        init(f) { this._c = fs.readFileSync(f.path, 'utf8'); this._o = 0; }
        close() {}
    }
    class MockCis {
        init(fis) { this._fis = fis; }
        readString(n, out) {
            if (this._fis._o >= this._fis._c.length) { out.value = ''; return 0; }
            const s = this._fis._c.slice(this._fis._o, this._fis._o + n);
            this._fis._o += s.length;
            out.value = s;
            return s.length;
        }
        close() {}
    }
    class MockTimer {
        initWithCallback(cb, delay, type) {
            this.cb = cb; this.delay = delay; this.type = type;
            nsTimers.add(this);
        }
        cancel() { nsTimers.delete(this); }
    }

    globalThis.JSWindowActorParent = class {
        sendAsyncMessage(name, data) {
            if (this._partner && !this._partner._destroyed) this._partner.receiveMessage({ name, data });
        }
    };
    globalThis.JSWindowActorChild = class {
        sendAsyncMessage(name, data) { if (this._parent) this._parent.receiveMessage({ name, data }); }
        async sendQuery(name, data) { return this._parent ? await this._parent.receiveMessage({ name, data }) : null; }
    };
    globalThis.Cu = {
        cloneInto: (v) => (v instanceof Uint8ClampedArray ? new Uint8ClampedArray(v) : v),
        exportFunction: (f) => f,
        waiveXrays: (v) => v,
        unwaiveXrays: (v) => v
    };
    globalThis.Ci = {
        nsIFile: 'nsIFile',
        nsIFileInputStream: 'nsIFileInputStream',
        nsIConverterInputStream: { DEFAULT_REPLACEMENT_CHARACTER: 0xfffd },
        nsITimer: { TYPE_ONE_SHOT: 0, TYPE_REPEATING_SLACK: 1 },
        nsIMemoryReporterManager: 'nsIMemoryReporterManager'
    };
    globalThis.Cc = {
        '@mozilla.org/file/local;1': { createInstance: () => new MockNsIFile() },
        '@mozilla.org/network/file-input-stream;1': { createInstance: () => new MockFis() },
        '@mozilla.org/intl/converter-input-stream;1': { createInstance: () => new MockCis() },
        '@mozilla.org/timer;1': { createInstance: () => new MockTimer() },
        '@mozilla.org/memory-reporter-manager;1': { getService: () => ({ residentFast: 0, resident: 0 }) }
    };
    globalThis.Services = {
        prefs: {
            PREF_INVALID: 0, PREF_STRING: 32, PREF_INT: 64, PREF_BOOL: 128,
            getPrefType: (k) => (prefStore.has(k) ? 32 : 0),
            getBoolPref: (k, d = false) => (prefStore.has(k) ? Boolean(prefStore.get(k)) : d),
            getIntPref: (k, d = 0) => (prefStore.has(k) ? Number(prefStore.get(k)) : d),
            getStringPref: (k, d = '') => (prefStore.has(k) ? String(prefStore.get(k)) : d)
        },
        env: { exists: () => false, get: () => '' },
        obs: {
            addObserver(obs, topic) {
                if (!observers.has(topic)) observers.set(topic, []);
                observers.get(topic).push(obs);
            }
        },
        dirsvc: { get: () => null },
        console: { logStringMessage() {} }
    };

    let openBitmaps = 0;
    let delayedDecodeGates = [];

    function makeRealm({ delayBitmapDecode = false } = {}) {
        const winTimers = new Map();
        const rafs = new Map();
        const listeners = new Map();
        let nextId = 1;

        class MockDOMException extends Error {
            constructor(msg, name = 'DOMException') { super(msg); this.name = name; }
        }
        class MockOverconstrainedError extends Error {
            constructor(constraint, msg) {
                super(msg || `Overconstrained: ${constraint}`);
                this.name = 'OverconstrainedError';
                this.constraint = String(constraint || '');
            }
        }
        class MockMediaStream {
            constructor(tracks = []) { this._t = [...tracks]; }
            addTrack(t) { this._t.push(t); }
            getVideoTracks() { return this._t.filter((x) => x.kind === 'video'); }
            getAudioTracks() { return this._t.filter((x) => x.kind === 'audio'); }
            getTracks() { return [...this._t]; }
        }
        const mkTrack = () => ({
            kind: 'video',
            id: 'vid-1',
            label: '',
            enabled: true,
            muted: false,
            readyState: 'live',
            addEventListener() {},
            removeEventListener() {},
            dispatchEvent() { return true; },
            getSettings: () => ({ width: 640, height: 480, frameRate: 24 }),
            getCapabilities: () => ({ width: { min: 160, max: 1280 }, height: { min: 120, max: 720 }, frameRate: { min: 1, max: 30 } }),
            stop() { this.readyState = 'ended'; }
        });
        class MockMediaDevices {}
        MockMediaDevices.prototype.getUserMedia = async () => { throw new MockDOMException('No hw', 'NotFoundError'); };
        MockMediaDevices.prototype.enumerateDevices = async () => [
            { kind: 'audioinput', deviceId: 'mic-1', groupId: 'grp-mic', label: 'Mic' }
        ];
        const pageMd = new MockMediaDevices();

        const RealmObject = Object.assign(function RealmObject(...a) { return Object(...a); }, {
            defineProperty: Object.defineProperty,
            defineProperties: Object.defineProperties,
            getOwnPropertyDescriptor: Object.getOwnPropertyDescriptor,
            keys: Object.keys,
            entries: Object.entries,
            values: Object.values,
            assign: Object.assign,
            create: Object.create,
            freeze: Object.freeze
        });
        const pageWin = {
            Object: RealmObject, Array, Promise, Error, TypeError,
            DOMException: MockDOMException,
            OverconstrainedError: MockOverconstrainedError,
            MediaStream: MockMediaStream,
            MediaDevices: MockMediaDevices,
            Navigator: function Navigator() {},
            navigator: { mediaDevices: pageMd, getUserMedia() {}, mozGetUserMedia() {}, webkitGetUserMedia() {} },
            Uint8ClampedArray,
            Uint8Array,
            ImageData: class { constructor(d, w, h) { this.data = d; this.width = w; this.height = h; } }
        };
        pageWin.Navigator.prototype.getUserMedia = () => {};

        const doc = {
            hidden: false,
            documentElement: { appendChild() {} },
            body: { appendChild() {} },
            createElement(tag) {
                if (tag === 'canvas') {
                    return {
                        width: 640, height: 480, style: {}, setAttribute() {},
                        getContext: () => ({
                            save() {}, restore() {}, fillRect() {}, drawImage() {}, putImageData() {},
                            getImageData: (_x, _y, w, h) => ({ data: new Uint8ClampedArray(Math.max(1, w) * Math.max(1, h) * 4).fill(90) })
                        }),
                        captureStream: () => new MockMediaStream([mkTrack()])
                    };
                }
                return { play: async () => {}, pause() {} };
            },
            addEventListener(t, fn) { if (!listeners.has(t)) listeners.set(t, new Set()); listeners.get(t).add(fn); },
            removeEventListener(t, fn) { listeners.get(t)?.delete(fn); }
        };

        const xrayWin = {
            wrappedJSObject: pageWin,
            location: { href: 'https://meet.example.test/room' },
            document: doc,
            performance: { now: () => 2000 },
            crypto: { getRandomValues: (a) => a.fill(7) },
            Blob,
            ImageData: pageWin.ImageData,
            MediaDevices: MockMediaDevices,
            navigator: { mediaDevices: new MockMediaDevices() },
            Image: class {
                async decode() {
                    const b64 = String((this.src || '').split(',')[1] || '');
                    if (!b64 || b64.length < 12 || /[^A-Za-z0-9+/=]/.test(b64)) {
                        throw new Error('truncated image frame');
                    }
                }
            },
            async createImageBitmap(blob) {
                if (!blob || blob.size < 10) {
                    throw new Error('truncated/empty frame bytes');
                }
                if (delayBitmapDecode) {
                    await new Promise((resolve) => delayedDecodeGates.push(resolve));
                }
                openBitmaps += 1;
                return {
                    width: 640,
                    height: 480,
                    _closed: false,
                    close() {
                        if (!this._closed) {
                            this._closed = true;
                            openBitmaps -= 1;
                        }
                    }
                };
            },
            setTimeout(fn, ms = 0) { const id = nextId++; winTimers.set(id, { fn, ms }); return id; },
            clearTimeout(id) { winTimers.delete(id); },
            requestAnimationFrame(fn) { const id = nextId++; rafs.set(id, fn); return id; },
            cancelAnimationFrame(id) { rafs.delete(id); },
            addEventListener(t, fn) { if (!listeners.has(t)) listeners.set(t, new Set()); listeners.get(t).add(fn); },
            removeEventListener(t, fn) { listeners.get(t)?.delete(fn); }
        };

        return {
            pageWin,
            xrayWin,
            winTimers,
            rafs,
            countListeners() {
                let n = 0;
                for (const s of listeners.values()) n += s.size;
                return n;
            }
        };
    }

    const qTag = `res3b-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
    try {
        const bootMod = await import(`../camera/kernel/bootstrap.sys.mjs?${qTag}`);
        const childMod = await import(`../camera/kernel/child.sys.mjs?${qTag}`);

        const parent = new bootMod.CamInjParent();
        parent.actorCreated();
        const baselineParentTimers = nsTimers.size;
        const initPayload = parent.receiveMessage({ name: 'CamInj:GetInit' });

        // 1) Actor 1: Constraint fuzzing (booleans, throwing getters, Symbol exact arrays, advanced groupId/ideal) + empty/truncated frames
        const realm1 = makeRealm();
        const child1 = new childMod.CamInjChild();
        parent._partner = child1;
        child1._parent = parent;
        Object.defineProperty(child1, 'contentWindow', { value: realm1.xrayWin, configurable: true });
        Object.defineProperty(child1, 'manager', { value: { innerWindowId: 1001 }, configurable: true });

        child1._maybeInstall(true);
        await child1._applyPackPayload({
            ...initPayload,
            // Mix truncated/empty corrupt base64 frames with 1 valid frame!
            idle: ['', 'TRUNCATED_BAD', 'AAAA', FAKE_JPEG_B64]
        });
        child1._cfg.realProbe = false;
        assert.equal(child1._idleBitmaps.length, 1, 'Valid frame must decode cleanly even when sibling frames are empty/truncated');

        // Boolean exact/min/max constraints MUST reject with OverconstrainedError (never coerce true -> 1!)
        const throwingFacingExact = {};
        Object.defineProperty(throwingFacingExact, 'exact', {
            get() { throw new Error('hostile exact getter'); }
        });
        const throwingGroupExact = {};
        Object.defineProperty(throwingGroupExact, 'exact', {
            get() { throw new Error('hostile groupId.exact getter'); }
        });

        const mustRejectConstraints = [
            { video: { width: { exact: true } } },
            { video: { height: { exact: false } } },
            { video: { width: { min: true } } },
            { video: { frameRate: { max: false } } },
            { video: { facingMode: throwingFacingExact } },
            { video: { groupId: throwingGroupExact } },
            { video: { deviceId: { exact: [Symbol('bad'), Object.create(null)] } } },
            { video: { groupId: { exact: 'non-existent-group-id' } } }
        ];
        for (const badC of mustRejectConstraints) {
            await assert.rejects(
                () => realm1.pageWin.navigator.mediaDevices.getUserMedia(badC),
                (err) => err && err.name === 'OverconstrainedError',
                `Expected OverconstrainedError for ${JSON.stringify(Object.keys(badC.video))}`
            );
        }

        // `advanced` array: mismatched groupId entry is skipped without failing, and `advanced[].ideal` is NOT treated as `exact`!
        const advStream = await realm1.pageWin.navigator.mediaDevices.getUserMedia({
            video: {
                width: { ideal: 640 },
                advanced: [
                    { groupId: 'wrong-group-should-be-skipped', width: 320 },
                    { width: { ideal: 99999 } },
                    { groupId: child1._cfg.groupId, width: { min: 320, max: 1280 } }
                ]
            }
        });
        assert.equal(advStream.getVideoTracks().length, 1);

        // Post-grant enumerateDevices exposes deterministic deviceId, groupId, and label
        const postDevs = await realm1.pageWin.navigator.mediaDevices.enumerateDevices();
        const postVideo = postDevs.filter((d) => d.kind === 'videoinput');
        assert.equal(postVideo.length, 1);
        assert.equal(postVideo[0].deviceId, child1._cfg.deviceId);
        assert.equal(postVideo[0].groupId, child1._cfg.groupId);
        assert.ok(postVideo[0].label.length > 0);

        // Empty frame update (`idle: []`) must not throw and must safely release previous bitmaps or keep state valid
        await child1._applyPackPayload({ config: initPayload.config, idle: [] });
        child1.didDestroy();
        assert.equal(openBitmaps, 0, 'All decoded ImageBitmaps must be closed after child1.didDestroy()');
        assert.equal(child1._drawTimer, null, 'Draw timer must be cleared on didDestroy()');
        assert.equal(child1._watchdogTimer, null, 'Watchdog timer must be cleared on didDestroy()');
        assert.equal(nsTimers.size, baselineParentTimers, 'Zero child XPCOM nsITimers may leak after didDestroy()');
        assert.equal(realm1.rafs.size, 0);

        // 2) Concurrent mid-decode didDestroy() race + immediate re-injection onto fresh context (innerWindowId 1002)
        const realm2 = makeRealm({ delayBitmapDecode: true });
        const child2 = new childMod.CamInjChild();
        child2._parent = parent;
        Object.defineProperty(child2, 'contentWindow', { value: realm2.xrayWin, configurable: true });
        Object.defineProperty(child2, 'manager', { value: { innerWindowId: 1002 }, configurable: true });

        child2._maybeInstall(true);
        const pendingApply = child2._applyPackPayload({
            config: initPayload.config,
            idle: [FAKE_JPEG_B64, FAKE_PNG_B64]
        });
        await new Promise((r) => setTimeout(r, 10));
        assert.ok(delayedDecodeGates.length > 0, 'Bitmap decode should be paused mid-flight');

        // Destroy context WHILE createImageBitmap promises are still in-flight!
        child2.didDestroy();
        while (delayedDecodeGates.length > 0) {
            const releaseAll = delayedDecodeGates.splice(0, delayedDecodeGates.length);
            for (const fn of releaseAll) fn();
            await new Promise((r) => setTimeout(r, 5));
        }
        await pendingApply;
        assert.equal(openBitmaps, 0, 'Late-resolving ImageBitmaps after didDestroy() must be immediately closed (0 leak)');

        // Re-inject onto fresh context (innerWindowId 1002 was released by didDestroy, so reusing ID 1002 or 1003 works!)
        const realm3 = makeRealm();
        const child3 = new childMod.CamInjChild();
        child3._parent = parent;
        Object.defineProperty(child3, 'contentWindow', { value: realm3.xrayWin, configurable: true });
        Object.defineProperty(child3, 'manager', { value: { innerWindowId: 1002 }, configurable: true });
        child3._maybeInstall(true);
        await child3._applyPackPayload(initPayload);
        child3._cfg.realProbe = false;

        const reinjectedStream = await realm3.pageWin.navigator.mediaDevices.getUserMedia({ video: true });
        assert.equal(reinjectedStream.getVideoTracks().length, 1);
        child3.didDestroy();
        assert.equal(openBitmaps, 0);
        assert.equal(child3._drawTimer, null);
        assert.equal(child3._watchdogTimer, null);
        assert.equal(nsTimers.size, baselineParentTimers);
        assert.equal(realm3.rafs.size, 0);
    } finally {
        for (const obs of observers.get('xpcom-shutdown') || []) {
            try { obs.observe(null, 'xpcom-shutdown', null); } catch {}
        }
        for (const t of Array.from(nsTimers)) {
            try { t.cancel(); } catch {}
        }
        globalThis.JSWindowActorChild = prevGlobals.JSWindowActorChild;
        globalThis.JSWindowActorParent = prevGlobals.JSWindowActorParent;
        globalThis.Services = prevGlobals.Services;
        globalThis.Cu = prevGlobals.Cu;
        globalThis.Cc = prevGlobals.Cc;
        globalThis.Ci = prevGlobals.Ci;
    }
});

// ---------------------------------------------------------------------------
// CLUSTER 4: profile-sync + local-cloud-sync + cloud-bridge + card-freshness + vphone-gate
// ---------------------------------------------------------------------------

test(`Chaos 4A (seed=${CHAOS_SEED}) [0ea616e + 154eb74]: profile-sync rejects truncated/corrupted archives & symlink targets, and performs surgical delta-only rollback under 10-way concurrent commit lock failures without wiping sibling commits`, async () => {
    const syncRoot = path.join(SUITE_TMP_ROOT, 'profile-sync-chaos-4a');
    const srcProfilesDir = path.join(syncRoot, 'src-profiles');
    const dstProfilesDir = path.join(syncRoot, 'dst-profiles');
    fs.mkdirSync(srcProfilesDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(dstProfilesDir, { recursive: true, mode: 0o700 });

    // Prepare source profile with nested browser-data files
    const srcId = 'prof-sync-origin';
    const srcDir = path.join(srcProfilesDir, srcId);
    fs.mkdirSync(path.join(srcDir, 'browser-data'), { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(srcDir, 'browser-data', 'cookies.sqlite'), 'SQLITE_COOKIE_PAYLOAD_V1', 'utf8');
    fs.writeFileSync(path.join(srcDir, 'profile.json'), JSON.stringify({ id: srcId, version: 1 }), 'utf8');

    const srcState = {
        projects: [{ id: 'proj-alpha', name: 'Alpha Team' }],
        proxies: [{ id: 'px-alpha', name: 'Alpha Proxy', kind: 'socks5', host: '198.51.100.12', port: 1080 }],
        profiles: [{
            id: srcId,
            name: 'Origin Profile',
            serial_number: 7,
            project_id: 'proj-alpha',
            proxy_id: 'px-alpha',
            os: 'windows',
            fp_seed: 123456
        }]
    };

    const zstBundle = await exportProfileSyncBundle({
        state: srcState,
        profileId: srcId,
        resolveProfileDir: (p) => path.join(srcProfilesDir, p.id),
        archiveCodec: SYNC_ARCHIVE_CODEC_ZSTD,
        includeBase64: false,
        returnBinaryBuffer: true
    });
    const gzBundle = await exportProfileSyncBundle({
        state: srcState,
        profileId: srcId,
        resolveProfileDir: (p) => path.join(srcProfilesDir, p.id),
        archiveCodec: SYNC_ARCHIVE_CODEC_GZIP,
        includeBase64: true
    });

    // 1) Corrupted / truncated / codec-spoofed archives & symlink targetDir MUST fail-closed cleanly
    const cleanDstState = { projects: [], proxies: [], profiles: [] };

    // 1a: Truncated zstd stream (update SHA-256 to match truncated bytes so tar/zstd extractor itself catches truncation!)
    const truncatedZst = zstBundle.archiveBuffer.subarray(0, Math.max(8, Math.floor(zstBundle.archiveBuffer.length / 2)));
    const truncSha = crypto.createHash('sha256').update(truncatedZst).digest('hex');
    await assert.rejects(
        () => importProfileSyncBundle({
            state: cleanDstState,
            bundle: { ...zstBundle, dataArchiveSha256: truncSha, dataArchiveBytes: truncatedZst.length },
            archiveBuffer: truncatedZst,
            resolveProfileDir: (p) => path.join(dstProfilesDir, p.id)
        }),
        (err) => err instanceof ProfileSyncError
    );

    // 1b: Bit-flipped SHA-256 mismatch
    const bitFlipped = Buffer.from(zstBundle.archiveBuffer);
    bitFlipped[bitFlipped.length - 1] ^= 0xff;
    await assert.rejects(
        () => importProfileSyncBundle({
            state: cleanDstState,
            bundle: zstBundle,
            archiveBuffer: bitFlipped,
            resolveProfileDir: (p) => path.join(dstProfilesDir, p.id)
        }),
        (err) => err instanceof ProfileSyncError && /sha256|校验|corrupt|integrity/i.test(`${err.code} ${err.message}`)
    );

    // 1c: Codec spoofing (gzip bytes declared as tar.zst)
    const gzBytes = Buffer.from(gzBundle.dataArchiveBase64, 'base64');
    await assert.rejects(
        () => importProfileSyncBundle({
            state: cleanDstState,
            bundle: { ...gzBundle, dataArchiveCodec: SYNC_ARCHIVE_CODEC_ZSTD },
            archiveBuffer: gzBytes,
            resolveProfileDir: (p) => path.join(dstProfilesDir, p.id),
            includeBase64: false
        }),
        (err) => err instanceof ProfileSyncError && err.code === 'archive_corrupt'
    );

    // 1d: Symlink target directory attack -> rejected inside commit lock without following symlink!
    const victimDir = path.join(syncRoot, 'victim-outside-dir');
    fs.mkdirSync(victimDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(victimDir, 'precious.txt'), 'DO_NOT_TOUCH', 'utf8');
    const symlinkTargetDir = path.join(dstProfilesDir, srcId);
    fs.symlinkSync(victimDir, symlinkTargetDir);

    await assert.rejects(
        () => importProfileSyncBundle({
            state: cleanDstState,
            bundle: zstBundle,
            archiveBuffer: zstBundle.archiveBuffer,
            resolveProfileDir: (p) => path.join(dstProfilesDir, p.id)
        }),
        (err) => err instanceof ProfileSyncError && err.code === 'invalid_profile_dir'
    );
    assert.equal(fs.readFileSync(path.join(victimDir, 'precious.txt'), 'utf8'), 'DO_NOT_TOUCH');
    fs.unlinkSync(symlinkTargetDir);
    assert.equal(cleanDstState.profiles.length, 0);

    // 2) 10-way concurrent import race on SHARED state: 6 succeed (clones + creates + upsert), 4 fail mid-commit!
    // Pre-populate an existing profile to test failed upsert rollback restoring original disk files & metadata!
    const existingFailId = 'prof-existing-rollback';
    const existingFailDir = path.join(dstProfilesDir, existingFailId);
    fs.mkdirSync(path.join(existingFailDir, 'browser-data'), { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(existingFailDir, 'browser-data', 'cookies.sqlite'), 'ORIGINAL_PRECIOUS_COOKIES', 'utf8');

    const sharedState = {
        projects: [{ id: 'proj-seed', name: 'Seed Project' }],
        proxies: [],
        profiles: [{
            id: existingFailId,
            name: 'Original Existing Name',
            serial_number: 1,
            project_id: 'proj-seed',
            proxy_id: null,
            fp_seed: 999888,
            shared_with: 3
        }]
    };

    const failingProfileIds = new Set([existingFailId, 'prof-fail-create-1', 'prof-fail-create-2']);
    const runningFlipId = 'prof-fail-running-flip';
    let runningFlipArmed = false;

    const concurrentOps = [];
    for (let i = 0; i < 10; i += 1) {
        let opId;
        let mode = 'upsert';
        if (i === 0) {
            opId = existingFailId;
            mode = 'upsert';
        } else if (i === 1) {
            opId = 'prof-fail-create-1';
            mode = 'create';
        } else if (i === 2) {
            opId = 'prof-fail-create-2';
            mode = 'create';
        } else if (i === 3) {
            opId = runningFlipId;
            mode = 'create';
        } else if (i < 7) {
            opId = srcId;
            mode = 'clone';
        } else {
            opId = `prof-ok-create-${i}`;
            mode = 'create';
        }

        const customBundle = {
            ...structuredClone({
                format: PROFILE_SYNC_FORMAT,
                exportedAt: zstBundle.exportedAt,
                profile: { ...zstBundle.profile, id: opId, name: `Imported ${opId}` },
                project: { id: `proj-for-${opId}-${i}`, name: `Proj ${opId} ${i}` },
                proxy: {
                    id: `px-for-${opId}-${i}`,
                    name: `Proxy ${opId} ${i}`,
                    kind: 'socks5',
                    host: `198.51.100.${20 + i}`,
                    port: 2000 + i
                },
                dataContentDigest: zstBundle.dataContentDigest,
                archiveUnchanged: false,
                dataArchiveCodec: zstBundle.dataArchiveCodec,
                dataArchiveRawBytes: zstBundle.dataArchiveRawBytes,
                dataArchiveBase64: null,
                dataArchiveSha256: zstBundle.dataArchiveSha256,
                dataArchiveBytes: zstBundle.dataArchiveBytes
            })
        };

        let checkCount = 0;
        concurrentOps.push(
            importProfileSyncBundle({
                state: sharedState,
                bundle: customBundle,
                archiveBuffer: zstBundle.archiveBuffer,
                mode,
                resolveProfileDir: (p) => path.join(dstProfilesDir, p.id),
                isProfileRunning: async (id) => {
                    checkCount += 1;
                    // Flip to running=true ONLY on the 2nd check (inside withStateCommitLock after tar extraction!)
                    if (id === runningFlipId && checkCount >= 2) {
                        runningFlipArmed = true;
                        return true;
                    }
                    return false;
                },
                saveState: async () => {
                    await new Promise((r) => setTimeout(r, 5));
                    if (failingProfileIds.has(opId)) {
                        throw Object.assign(new Error(`Simulated ENOSPC for ${opId}`), { code: 'ENOSPC' });
                    }
                }
            })
        );
    }

    const settled = await Promise.allSettled(concurrentOps);
    assert.equal(runningFlipArmed, true, 'TOCTOU running-flip inside commit lock must be exercised');

    const fulfilled = settled.filter((s) => s.status === 'fulfilled');
    const rejected = settled.filter((s) => s.status === 'rejected');
    assert.equal(fulfilled.length, 6, 'All 6 healthy concurrent imports must succeed');
    assert.equal(rejected.length, 4, 'All 4 fault-injected concurrent imports must reject');

    // Surgical delta-only rollback verification:
    // 1) Existing profile rolled back its disk directory AND in-memory object properties without losing shared_with/fp_seed!
    const preservedExisting = sharedState.profiles.find((p) => p.id === existingFailId);
    assert.equal(preservedExisting?.name, 'Original Existing Name');
    assert.equal(preservedExisting?.fp_seed, 999888);
    assert.equal(preservedExisting?.shared_with, 3);
    assert.equal(
        fs.readFileSync(path.join(existingFailDir, 'browser-data', 'cookies.sqlite'), 'utf8'),
        'ORIGINAL_PRECIOUS_COOKIES',
        'Failed upsert must atomically restore backup directory on disk'
    );

    // 2) Failed creates left ZERO orphan profiles, projects, proxies, or target directories!
    for (const failedId of ['prof-fail-create-1', 'prof-fail-create-2', runningFlipId]) {
        assert.equal(sharedState.profiles.some((p) => p.id === failedId), false, `Orphan profile leaked: ${failedId}`);
        assert.equal(sharedState.projects.some((p) => p.name.includes(failedId)), false, `Orphan project leaked: ${failedId}`);
        assert.equal(sharedState.proxies.some((p) => p.name.includes(failedId)), false, `Orphan proxy leaked: ${failedId}`);
        assert.equal(fs.existsSync(path.join(dstProfilesDir, failedId)), false, `Orphan disk dir leaked: ${failedId}`);
    }

    // 3) All 6 sibling commits + original profile = 7 profiles in sharedState, with 7 strictly unique serial_numbers!
    assert.equal(sharedState.profiles.length, 7);
    const serials = sharedState.profiles.map((p) => p.serial_number);
    assert.equal(new Set(serials).size, 7, `Concurrent clone/create serial numbers collided: ${JSON.stringify(serials)}`);

    // 4) Zero leftover .sync-staging-* or .sync-backup-* directories
    const leftoverTmp = fs.readdirSync(dstProfilesDir).filter((n) => n.startsWith('.sync-'));
    assert.deepEqual(leftoverTmp, [], 'Zero staging/backup directories may leak after concurrent rollback');
});

test(`Chaos 4B (seed=${CHAOS_SEED}) [0ea616e + 154eb74]: cloud-bridge + local-cloud-sync handles negative/expired cookie revocation, truncated CFXS binary streams, background upload reopen preemption, and diverged cloud conflict lease release`, async () => {
    // 1) extractCloudSessionCookieFromHeaders negative Max-Age, past Expires, case-insensitive Set-Cookie, & multi-header revocation
    assert.equal(
        extractCloudSessionCookieFromHeaders({ 'SET-COOKIE': 'cfx_cloud_token=tok_live_1; Path=/; HttpOnly' }),
        'cfx_cloud_token=tok_live_1'
    );
    assert.equal(
        extractCloudSessionCookieFromHeaders({ 'Set-Cookie': 'cfx_cloud_token=tok_dead; Max-Age=-1; Path=/' }),
        ''
    );
    assert.equal(
        extractCloudSessionCookieFromHeaders({ 'Set-Cookie': 'cfx_cloud_token=tok_dead; Expires=Thu, 01-Jan-1970 00:00:00 GMT' }),
        ''
    );
    assert.equal(
        extractCloudSessionCookieFromHeaders({ 'Set-Cookie': 'cfx_cloud_token=tok_past; Expires=Wed, 01 Jan 2020 00:00:00 GMT' }),
        ''
    );
    assert.equal(
        extractCloudSessionCookieFromHeaders({
            'set-cookie': [
                'cfx_cloud_token=tok_initial; Max-Age=3600; Path=/',
                'other_cookie=123; Path=/',
                'cfx_cloud_token=tok_initial; Max-Age=-3600; Path=/'
            ]
        }),
        '',
        'Later negative Max-Age Set-Cookie in array must revoke earlier token'
    );

    // 2) Local 127.0.0.1:0 cloud gateway stub for local-cloud-sync stream interruption, preemption, & conflict chaos
    const lcsDir = path.join(SUITE_TMP_ROOT, 'local-cloud-sync-4b');
    const lcsStateDir = path.join(lcsDir, 'state');
    const lcsProfilesDir = path.join(lcsDir, 'profiles');
    fs.mkdirSync(lcsStateDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(lcsProfilesDir, { recursive: true, mode: 0o700 });

    const profId = 'cloud-prof-preempt-1';
    const profDiskDir = path.join(lcsProfilesDir, profId);
    fs.mkdirSync(path.join(profDiskDir, 'browser-data'), { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(profDiskDir, 'browser-data', 'places.sqlite'), 'LOCAL_DIRTY_PLACES_V2', 'utf8');

    const studioState = {
        projects: [],
        proxies: [],
        profiles: [{ id: profId, name: 'Cloud Preempt Profile', serial_number: 1, os: 'macos' }]
    };

    const baseBundle = await exportProfileSyncBundle({
        state: studioState,
        profileId: profId,
        resolveProfileDir: (p) => path.join(lcsProfilesDir, p.id),
        archiveCodec: SYNC_ARCHIVE_CODEC_ZSTD,
        includeBase64: false,
        returnBinaryBuffer: true
    });
    const baseSha = baseBundle.dataArchiveSha256;

    // Seed crash recovery journal before instantiating manager!
    fs.writeFileSync(
        path.join(lcsStateDir, 'local-cloud-sync-state.json'),
        JSON.stringify({
            autoSyncOnClose: true,
            profileHashes: {},
            activeSessionJournal: {
                [profId]: {
                    profileId: profId,
                    profileName: 'Cloud Preempt Profile',
                    serverUrl: '', // filled below once server port is bound
                    accountUser: 'alice',
                    leaseToken: 'lease-recovered-1',
                    baseArchiveSha256: baseSha,
                    autoSync: true,
                    launchedAt: new Date().toISOString()
                }
            },
            pendingQueue: [],
            recentSyncs: []
        }),
        { mode: 0o600 }
    );

    let gatewayMode = 'truncate-pull';
    let slowPushEnteredResolve = null;
    const slowPushEntered = new Promise((r) => { slowPushEnteredResolve = r; });
    const releasedLeases = [];
    const gatewaySockets = new Set();

    const gatewayServer = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (d) => chunks.push(d));
        req.on('end', () => {
            if (req.url === '/api/sync/load') {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, busy: false, level: 'low', watermarkPct: 10 }));
                return;
            }
            if (req.url?.startsWith('/api/sync/lease/') && req.url.endsWith('/release')) {
                const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
                releasedLeases.push(body.leaseToken);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true }));
                return;
            }
            if (req.url === '/api/sync/push-profile') {
                if (gatewayMode === 'slow-push') {
                    slowPushEnteredResolve?.();
                    // Hold upload open until client aborts on local reopen!
                    const hold = setTimeout(() => {
                        if (!res.destroyed) {
                            res.writeHead(504, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ error: 'timeout' }));
                        }
                    }, 10_000);
                    hold.unref?.();
                    res.on('close', () => clearTimeout(hold));
                    return;
                }
                res.writeHead(503, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, code: 'server_busy', error: 'Server busy', retryAfterMs: 250 }));
                return;
            }
            if (req.url === '/api/sync/pull-profile') {
                const reqJson = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
                if (gatewayMode === 'truncate-pull') {
                    const encoded = encodeSyncBinaryFrame({
                        meta: { ok: true, bundle: { ...baseBundle, dataArchiveBase64: null }, lease: { leaseToken: 'l-1' } },
                        archiveBuffer: baseBundle.archiveBuffer
                    });
                    res.writeHead(200, {
                        'Content-Type': SYNC_FRAME_CONTENT_TYPE,
                        'Content-Length': String(encoded.frame.length)
                    });
                    // Write only half the binary frame and destroy TCP socket!
                    res.write(encoded.frame.subarray(0, Math.floor(encoded.frame.length / 2)));
                    res.destroy();
                    return;
                }
                if (gatewayMode === 'match-pending-base') {
                    assert.equal(reqJson.metadataOnly, true, 'Dirty local pending reopen must send metadataOnly=true');
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        ok: true,
                        archiveUnchanged: true,
                        lease: { leaseToken: 'lease-reused-2', baseArchiveSha256: baseSha, username: 'alice' },
                        bundle: {
                            ...baseBundle,
                            profile: { ...baseBundle.profile, name: 'Cloud Updated Name Only' },
                            dataArchiveSha256: baseSha,
                            dataArchiveBase64: null,
                            archiveUnchanged: true
                        }
                    }));
                    return;
                }
                if (gatewayMode === 'diverged-cloud-conflict') {
                    const divergedSha = 'f'.repeat(64);
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        ok: true,
                        archiveUnchanged: true,
                        lease: { leaseToken: 'lease-conflict-must-release', baseArchiveSha256: divergedSha, username: 'alice' },
                        bundle: {
                            ...baseBundle,
                            dataContentDigest: divergedSha,
                            dataArchiveSha256: divergedSha,
                            dataArchiveBase64: null,
                            archiveUnchanged: true
                        }
                    }));
                    return;
                }
            }
            res.writeHead(404);
            res.end();
        });
    });
    gatewayServer.on('connection', (s) => {
        gatewaySockets.add(s);
        s.on('close', () => gatewaySockets.delete(s));
    });

    await new Promise((resolve) => gatewayServer.listen(0, '127.0.0.1', resolve));
    const serverUrl = `http://127.0.0.1:${gatewayServer.address().port}`;

    // Stamp bound serverUrl into crash journal file before creating manager
    const journalPath = path.join(lcsStateDir, 'local-cloud-sync-state.json');
    const journalRaw = JSON.parse(fs.readFileSync(journalPath, 'utf8'));
    journalRaw.activeSessionJournal[profId].serverUrl = serverUrl;
    fs.writeFileSync(journalPath, JSON.stringify(journalRaw), { mode: 0o600 });

    let sessionCookie = 'cfx_cloud_token=valid_tok_1';
    const syncMgr = createLocalCloudSyncManager({
        stateDir: lcsStateDir,
        getCloudConfig: () => ({ enabled: true, serverUrl }),
        getSessionCookie: () => sessionCookie,
        setSessionCookie: (_u, c) => { sessionCookie = c; },
        getAccountUser: () => 'alice',
        loadStudioState: () => studioState,
        saveStudioState: () => {},
        resolveProfileDir: (p) => path.join(lcsProfilesDir, p.id),
        isProfileRunning: () => false,
        requestGatewayBinary: requestCloudGatewayBinary,
        sqliteSettleDelayMs: 0,
        lockWaitMaxMs: 200
    });

    try {
        // A) Verify crash journal promoted activeSessionJournal -> pendingQueue on startup
        const initStatus = syncMgr.getStatus();
        assert.equal(initStatus.pendingQueue.length, 1);
        assert.equal(initStatus.pendingQueue[0].profileId, profId);
        assert.equal(initStatus.pendingQueue[0].leaseToken, 'lease-recovered-1');

        // B) Mid-stream TCP reset on non-pending profile pull -> rejects cleanly without corrupting local state
        gatewayMode = 'truncate-pull';
        await assert.rejects(
            () => syncMgr.pullAndPrepareProfile({ profileId: 'other-stream-drop-prof' })
        );

        // C) Start slow background upload for profId, then immediately reopen profId locally!
        //    pullAndPrepareProfile MUST abort the slow push, reuse dirty local browser-data (0 archive overwrite), and refresh metadata!
        gatewayMode = 'slow-push';
        const bgPushPromise = syncMgr.pushProfileToCloud(profId, {
            auto: true,
            priority: 'background',
            leaseToken: 'lease-recovered-1',
            baseArchiveSha256: baseSha
        });
        await slowPushEntered;
        gatewayMode = 'match-pending-base';

        const reopened = await syncMgr.pullAndPrepareProfile({ profileId: profId });
        await bgPushPromise.catch(() => {}); // background upload was preempted

        assert.equal(reopened.codec, 'local-pending-reused');
        assert.equal(
            fs.readFileSync(path.join(profDiskDir, 'browser-data', 'places.sqlite'), 'utf8'),
            'LOCAL_DIRTY_PLACES_V2',
            'Dirty local browser-data must remain untouched on same-base pending reopen'
        );
        assert.equal(studioState.profiles[0].name, 'Cloud Updated Name Only');

        // D) Diverged cloud revision while local pending changes still exist -> MUST throw 409 sync_version_conflict & release newly acquired lease!
        gatewayMode = 'diverged-cloud-conflict';
        await assert.rejects(
            () => syncMgr.pullAndPrepareProfile({ profileId: profId }),
            (err) => err && err.status === 409 && err.code === 'sync_version_conflict'
        );
        assert.ok(
            releasedLeases.includes('lease-conflict-must-release'),
            'Diverged cloud conflict must release newly acquired leaseToken so cloud profile is not stranded locked'
        );
    } finally {
        syncMgr.dispose();
        for (const s of gatewaySockets) {
            try { s.destroy(); } catch {}
        }
        await new Promise((r) => gatewayServer.close(() => r()));
    }
});

test(`Chaos 4C (seed=${CHAOS_SEED}) [0ea616e + 154eb74]: card-freshness & vphone-gate uphold fail-closed safety invariants under boundary timestamps (NaN, future clock skew, 0, negative, MAX_SAFE_INTEGER, Symbol) and out-of-range vision tap coordinates`, async () => {
    // 1) vphone-gate boundary coordinates, syncSleep, & tapDevice clamping/rejection
    for (const nonWait of [Number.NaN, -100, 0, null, undefined, 'invalid']) {
        syncSleep(nonWait); // must return immediately without throwing or hanging
    }
    syncSleep(2);

    assert.equal(resolveNormalizedVisionTap(null), null);
    assert.equal(resolveNormalizedVisionTap({ found: false, x: 9999, y: -9999 }), null);
    assert.deepEqual(resolveNormalizedVisionTap({ found: true, x: 0, y: 1 }), { devX: 0, devY: 852 });
    assert.deepEqual(resolveNormalizedVisionTap({ found: true, x: 1, y: 0 }), { devX: 393, devY: 0 });
    assert.deepEqual(resolveNormalizedVisionTap({ found: true, x: 0.5, y: 0.5 }), {
        devX: Math.round(0.5 * 393),
        devY: Math.round(0.5 * 852)
    });

    for (const badHit of [
        { found: true, x: Number.NaN, y: 0.5 },
        { found: true, x: 0.5, y: Number.POSITIVE_INFINITY },
        { found: true, x: Number.NEGATIVE_INFINITY, y: 0.5 },
        { found: true, x: -0.0001, y: 0.5 },
        { found: true, x: 0.5, y: 1.0001 },
        { found: true, x: 196, y: 420 },      // raw pixel coords instead of [0, 1]
        { found: true, x: '0.5', y: 0.5 },    // string coercion forbidden
        { found: true, x: null, y: 0.5 }
    ]) {
        assert.throws(
            () => resolveNormalizedVisionTap(badHit),
            RangeError,
            `Out-of-range/non-numeric vision hit ${JSON.stringify(badHit)} must throw RangeError`
        );
    }

    // tapDevice rejects non-finite coordinates without making any HTTP call
    const tapLogs = [];
    for (const [bx, by] of [[Number.NaN, 100], [100, Number.POSITIVE_INFINITY], ['100', 200], [null, 50]]) {
        const ok = await tapDevice(bx, by, { log: (m) => tapLogs.push(m) });
        assert.equal(ok, false);
    }
    assert.equal(tapLogs.length, 4);

    // 2) card-freshness CLI parser & atomic writer rollback safety
    assert.equal(parsePositiveCliNum(['--window'], '--window', 30), 30);
    assert.equal(parsePositiveCliNum(['--window', ''], '--window', 30), 30);
    assert.equal(parsePositiveCliNum(['--window', '--fast', '90'], '--window', 30), 30);
    assert.equal(parsePositiveCliNum(['--window', '0'], '--window', 30), 30);
    assert.equal(parsePositiveCliNum(['--window', '-15'], '--window', 30), 30);
    assert.equal(parsePositiveCliNum(['--window', 'NaN'], '--window', 30), 30);
    assert.equal(parsePositiveCliNum(['--window', 'Infinity'], '--window', 30), 30);
    assert.equal(parsePositiveCliNum(['--window', Symbol('bad-cli')], '--window', 30), 30);
    assert.equal(parsePositiveCliNum(['--window', { valueOf() { throw new Error('boom'); } }], '--window', 30), 30);
    assert.equal(parsePositiveCliNum(['--window', '45'], '--window', 30), 45);

    const reportDir = path.join(SUITE_TMP_ROOT, 'card-freshness-4c');
    const reportPath = path.join(reportDir, 'report.json');
    atomicWriteJsonReportSync(reportPath, { ok: true, tierA: ['DEV_1'] }, 0o600);
    assert.deepEqual(JSON.parse(fs.readFileSync(reportPath, 'utf8')), { ok: true, tierA: ['DEV_1'] });

    // Failed serialization (BigInt) must clean up temp file and leave existing report intact!
    assert.throws(() => atomicWriteJsonReportSync(reportPath, { bad: 123n }, 0o600), TypeError);
    assert.deepEqual(JSON.parse(fs.readFileSync(reportPath, 'utf8')), { ok: true, tierA: ['DEV_1'] });
    const leftoverReportTmps = fs.readdirSync(reportDir).filter((f) => f.includes('.tmp-'));
    assert.deepEqual(leftoverReportTmps, []);

    // 3) card-freshness boundary timestamps matrix (NaN, 0, negative, null, MAX_SAFE_INTEGER, Symbol, & future clock skew)
    const refNowMs = Date.parse('2026-12-14T12:00:00.000Z');
    const historical2020Task = {
        sys_device_uid: 'CARD_STALE_2020',
        status: 'delivered',
        created_at: '2020-01-01T00:00:00.000Z',
        executed_at: '2020-01-01T00:00:08.000Z'
    };

    // Boundary option values for nowMs / windowMin / fastS:
    // Passing invalid/non-positive/out-of-Date-range/Symbol nowMs (NaN, 0, -86400000, null, MAX_SAFE_INTEGER, Symbol)
    // MUST NEVER crash (RangeError/TypeError) and MUST NEVER promote a 2020 historical task into the 30-min Tier A window!
    for (const badNow of [
        Number.NaN,
        0,
        -86_400_000,
        null,
        '',
        Number.MAX_SAFE_INTEGER,
        Number.POSITIVE_INFINITY,
        Symbol('bad-now'),
        true,
        false,
        { valueOf() { throw new Error('nowMs valueOf bomb'); } }
    ]) {
        const res = evaluateCardFreshness([historical2020Task], {
            nowMs: badNow,
            windowMin: Symbol('bad-win'),
            fastS: 0
        });
        assert.ok(Number.isFinite(Date.parse(res.generatedAt)), `Invalid generatedAt for nowMs=${String(badNow)}`);
        assert.deepEqual(
            res.tierA,
            [],
            `Boundary nowMs=${String(badNow)} must fall back safely and NEVER promote 2020 stale card into Tier A`
        );
    }
    assert.deepEqual(evaluateCardFreshness([historical2020Task], null).tierA, []);

    // Task-level boundary timestamps under clean refNowMs:
    // - NaN / garbage dates
    // - 0 / pre-1970 negative epoch dates ('1969-12-31T23:59:00.000Z')
    // - negative latency from clock skew (executed_at BEFORE created_at, including sub-second -400ms where Math.round(-0.4) === -0!)
    // - far-future clock skew (created_at 2 hours or 70 years in the future relative to nowMs)
    // - 1 genuinely fresh in-window card ('CARD_FRESH_VALID')
    const mixedTimestampTasks = [
        null,
        'primitive-garbage',
        { sys_device_uid: Symbol('sym-dev'), status: 'delivered', created_at: '2026-12-14T11:50:00.000Z', executed_at: '2026-12-14T11:50:05.000Z' },
        { sys_device_uid: 'CARD_NAN_TS', status: 'delivered', created_at: 'not-a-date', executed_at: 'NaN' },
        { sys_device_uid: 'CARD_PRE_EPOCH_NEG', status: 'delivered', created_at: '1969-12-31T23:59:00.000Z', executed_at: '1969-12-31T23:59:05.000Z' },
        { sys_device_uid: 'CARD_NEG_LAT_15S', status: 'delivered', created_at: '2026-12-14T11:55:15.000Z', executed_at: '2026-12-14T11:55:00.000Z' },
        { sys_device_uid: 'CARD_NEG_LAT_SUBSEC', status: 'delivered', created_at: '2026-12-14T11:55:00.400Z', executed_at: '2026-12-14T11:55:00.000Z' },
        { sys_device_uid: 'CARD_FUTURE_SKEW_2H', status: 'delivered', created_at: '2026-12-14T14:00:00.000Z', executed_at: '2026-12-14T14:00:05.000Z' },
        { sys_device_uid: 'CARD_FUTURE_SKEW_2099', status: 'delivered', created_at: '2099-01-01T00:00:00.000Z', executed_at: '2099-01-01T00:00:05.000Z' },
        { sys_device_uid: 'CARD_FRESH_VALID', status: 'delivered', created_at: '2026-12-14T11:50:00.000Z', executed_at: '2026-12-14T11:50:12.000Z' }
    ];

    const skewReport = evaluateCardFreshness(mixedTimestampTasks, {
        nowMs: refNowMs,
        windowMin: 30,
        fastS: 90
    });
    assert.deepEqual(
        skewReport.tierA,
        ['CARD_FRESH_VALID'],
        `Only genuinely in-window non-negative-latency cards may enter Tier A; got ${JSON.stringify(skewReport.tierA)}`
    );
});
