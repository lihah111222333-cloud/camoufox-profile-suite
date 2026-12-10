import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 0. Strict State/Profile Isolation BEFORE importing ../desktop/server.mjs
// ---------------------------------------------------------------------------
const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-fp-chaos-')));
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
        `${label} (${targetPath}) must remain strictly inside isolated tmpRoot (${tmpRoot})`
    );
};
assertInsideTmpRoot('resolvedStateDir', getStateDirectory());
assertInsideTmpRoot('resolvedStorageDir', getDefaultProfilesDirectory());
assertInsideTmpRoot(
    'resolvedProfilesDir',
    getDefaultProfilesDirectory({ ...process.env, CAMOUFOX_STORAGE_DIR: '' })
);

const serverMod = await import('../desktop/server.mjs');
const { __serverTestHooks: hooks } = serverMod;

const camouUtils = await import('camoufox/dist/utils.js');
const camouCoherence = await import('camoufox/dist/coherence.js');
const { handleLocales } = await import('camoufox/dist/locales.js');
const { parsePyJson } = await import('camoufox/dist/pycompat.js');
const { recordWarnings } = await import('camoufox/dist/warnings.js');

const {
    SDK_LAUNCHER_CONSTANTS,
    BROWSER_CHROME_HEIGHT,
    normalizeShortOs,
    resolveCanonicalWebglDonor,
    resolveEffectiveHardwareSpec,
    resolveDefaultCanvasNoise,
    buildCoherentBfpGeometry,
    buildCoherentLaunchSpec,
    selectHostAffinityPresetPool,
    validateFinalCamouConfig
} = await import('../src/camoufox/launch-profile-builder.js');

const {
    USABLE_DEVICE_PRESET_CATALOG,
    EXPERIMENTAL_UNSUPPORTED_PRESETS,
    OS_FONT_CATALOG,
    OS_SPEECH_VOICES_CATALOG,
    listUsableDevicePresets,
    createCoherentMediaDevices,
    resolveDeterministicDeviceProfile
} = await import('../src/camoufox/device-presets.js');

const { validateHardwareModelSpec } = await import('../src/camoufox/hardware-models.js');
const {
    CAMOUFOX_COHERENCE_CONSTANTS,
    collectBrowserFingerprint,
    evaluatePlatformCoherence
} = await import('../src/camoufox/coherence-auditor.js');

const {
    COUNTRY_MATRIX,
    SUPPORTED_COUNTRIES,
    buildEnvSlice,
    normalizeLocaleList
} = await import('../farm/core/env-matrix.js');

const {
    PROXY_HARDENING_PREFS,
    normalizeCamoufoxProxy,
    mergeProxyHardeningPrefs
} = await import('../farm/core/account-profile.mjs');

const {
    normalizeProxyOption,
    buildCamoufoxLaunchOptions: buildNetdCamoufoxLaunchOptions
} = await import('../farm/scripts/netd-batch-gmail.mjs');

test.after(() => {
    try {
        hooks.flushPendingStateSync();
    } catch {}
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {}
});

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG (override via CHAOS_SEED=<int> for repro)
// ---------------------------------------------------------------------------
const RAW_CHAOS_SEED = Number.parseInt(String(process.env.CHAOS_SEED || '20261210'), 10);
const CHAOS_SEED = Number.isFinite(RAW_CHAOS_SEED) ? (RAW_CHAOS_SEED >>> 0) || 1 : 20261210;

function createRng(seed) {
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
        bool(prob = 0.5) {
            return next() < prob;
        },
        pick(arr) {
            return arr[Math.floor(next() * arr.length)];
        },
        shuffle(arr) {
            const copy = [...arr];
            for (let i = copy.length - 1; i > 0; i--) {
                const j = Math.floor(next() * (i + 1));
                [copy[i], copy[j]] = [copy[j], copy[i]];
            }
            return copy;
        }
    };
}

function hexToFloat64(hexStr) {
    const clean = String(hexStr).replace(/^0x/i, '').padStart(16, '0');
    const buf = new ArrayBuffer(8);
    const view = new DataView(buf);
    view.setUint32(0, Number.parseInt(clean.slice(0, 8), 16) >>> 0, false);
    view.setUint32(4, Number.parseInt(clean.slice(8, 16), 16) >>> 0, false);
    return view.getFloat64(0, false);
}

function buildOsMathPrecision(targetOs) {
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
    return { mathObj, workerMath };
}

function makeCleanTelemetryFixture(targetOs, presetId, seedLabel, opts = {}) {
    const osName = targetOs === 'mac' ? 'macos' : targetOs === 'win' ? 'windows' : 'linux';
    const resolved = resolveDeterministicDeviceProfile(seedLabel, {
        os: osName,
        presetId,
        language: opts.language || 'en-US',
        timeZone: opts.timeZone || 'America/New_York'
    });
    const telemetry = structuredClone(resolved.telemetry);
    telemetry.navigator.appVersion =
        targetOs === 'mac'
            ? '5.0 (Macintosh)'
            : targetOs === 'win'
              ? '5.0 (Windows)'
              : '5.0 (X11)';
    telemetry.iframeParity.appVersion = telemetry.navigator.appVersion;

    const { mathObj, workerMath } = buildOsMathPrecision(targetOs);
    telemetry.mathPrecision = mathObj;
    telemetry.worker.math = workerMath;

    telemetry.canvas2d.deterministicReadback = true;
    telemetry.webgl.readPixelsDeterministic = true;
    telemetry.webgl.readPixelsMatchesClearColor = true;
    telemetry.screen.scrollbarWidth = targetOs === 'win' ? 17 : 0;
    telemetry.stackAndMediaHygiene = {
        hasAtSignFormat: true,
        leakedStackMarkers: [],
        enumerateDevicesNative: true,
        unpermittedLabelsLeaked: false,
        mediaDevices: {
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

function getLeakWarnings(warnings) {
    return (warnings || []).filter((w) => w.category === 'LeakWarning');
}

async function detectInstalledCamoufoxExecutable() {
    try {
        const candidates = hooks.discoverInstalledCamoufoxCandidates?.() || [];
        const hit = candidates.find((c) => c?.executable && fs.existsSync(c.executable));
        if (hit) return hit.executable;
    } catch {}
    try {
        const { launchPath } = await import('camoufox/dist/pkgman.js');
        const p = launchPath();
        if (p && fs.existsSync(p)) return p;
    } catch {}
    return null;
}

// ---------------------------------------------------------------------------
// Chaos Suite 1: Cross-OS × Cross-Device × Cross-Host × Headless/Cloud Fuzzing
// ---------------------------------------------------------------------------
test(`Chaos Suite 1A (seed=${CHAOS_SEED}): 240-trial Cross-OS × Cross-Device × Cross-Host × Headless/Cloud matrix fuzzing`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x11a5c301);

    const allPresets = [
        ...USABLE_DEVICE_PRESET_CATALOG,
        ...EXPERIMENTAL_UNSUPPORTED_PRESETS
    ];
    const macStudioUltra = USABLE_DEVICE_PRESET_CATALOG.find(
        (p) => p.presetId === 'mac-studio-m2-ultra-24c-128g'
    );
    const snapdragonPreset = EXPERIMENTAL_UNSUPPORTED_PRESETS.find(
        (p) => p.presetId === 'win-snapdragon-x-elite-12c-32g'
    );
    assert.ok(macStudioUltra, 'Expected mac-studio-m2-ultra-24c-128g in USABLE_DEVICE_PRESET_CATALOG');
    assert.ok(snapdragonPreset, 'Expected win-snapdragon-x-elite-12c-32g in EXPERIMENTAL_UNSUPPORTED_PRESETS');

    const hosts = [
        { hostPlatform: 'darwin', hostArch: 'arm64', hostCpuModel: 'Apple M1', hostGpu: null },
        { hostPlatform: 'darwin', hostArch: 'arm64', hostCpuModel: 'Apple M4 Max', hostGpu: null },
        { hostPlatform: 'darwin', hostArch: 'x64', hostCpuModel: 'Intel(R) Core(TM) i9-9880H', hostGpu: null },
        { hostPlatform: 'linux', hostArch: 'x64', hostCpuModel: 'AMD EPYC 9654 96-Core Processor', hostGpu: null },
        { hostPlatform: 'linux', hostArch: 'x64', hostCpuModel: 'Intel(R) Core(TM) i7-13700K', hostGpu: null },
        { hostPlatform: 'win32', hostArch: 'x64', hostCpuModel: 'Intel(R) Core(TM) i7-13700K', hostGpu: null },
        { hostPlatform: 'win32', hostArch: 'x64', hostCpuModel: 'AMD Ryzen 9 7950X', hostGpu: null }
    ];

    const screenMutations = [
        undefined,
        { width: 3840, height: 2160, devicePixelRatio: 2 },
        { width: 1366, height: 768, devicePixelRatio: 1 },
        { width: 320, height: 240, devicePixelRatio: 1 },
        { width: 7680, height: 4320, devicePixelRatio: 5 },
        { width: 1470, height: 956, devicePixelRatio: 2 }, // Apple Silicon notched panel
        { width: 640, height: 1136, devicePixelRatio: 2 }  // portrait -> flipped landscape
    ];
    const coreMutations = [undefined, 8, 12, 16, 9, 18, 10, 14, 22, 28, 0, -4, 192];
    const canvasMutations = [undefined, 'noise', 'real'];

    const appleSiliconCoresSet = new Set(SDK_LAUNCHER_CONSTANTS.appleSiliconCores);
    const intelOnlyCoresSet = new Set(SDK_LAUNCHER_CONSTANTS.intelOnlyCoreCounts);
    const appleSiliconPanelsSet = new Set(
        Object.values(SDK_LAUNCHER_CONSTANTS.appleSiliconPanels || {}).flatMap((list) =>
            list.map(([w, h]) => `${w}x${h}`)
        )
    );

    const TOTAL_TRIALS = 240;
    let passedTrials = 0;
    let failedClosedTrials = 0;
    const launchOptionsSample = [];

    for (let trial = 0; trial < TOTAL_TRIALS; trial++) {
        // Ensure explicit coverage of every preset (including Snapdragon & Mac Studio Ultra) in first N trials
        const preset = trial < allPresets.length ? allPresets[trial] : rng.pick(allPresets);
        const host = hosts[trial % hosts.length];
        const headless = rng.bool(0.5);
        const cloudMode = rng.bool(0.35);

        const overrides = { presetCatalog: USABLE_DEVICE_PRESET_CATALOG };

        // Randomly inject GPU overrides (same-OS valid, cross-OS, Snapdragon, Intel<->Apple Mac swap)
        const gpuRoll = rng.next();
        if (gpuRoll < 0.14) {
            const sameOsPool = USABLE_DEVICE_PRESET_CATALOG.filter(
                (p) => p.os === preset.os && p.architecture === preset.architecture
            );
            if (sameOsPool.length > 0) overrides.gpu = rng.pick(sameOsPool);
        } else if (gpuRoll < 0.22) {
            // Adversarial cross-OS or unsupported GPU override
            const crossPool = allPresets.filter((p) => p.os !== preset.os || p.supportedByCamoufox === false);
            overrides.gpu = rng.pick(crossPool);
        } else if (gpuRoll < 0.28 && preset.os === 'macos') {
            // Adversarial Intel Mac <-> Apple Silicon swap
            const oppositeArchPool = USABLE_DEVICE_PRESET_CATALOG.filter(
                (p) => p.os === 'macos' && p.architecture !== preset.architecture
            );
            if (oppositeArchPool.length > 0) overrides.gpu = rng.pick(oppositeArchPool);
        } else if (gpuRoll < 0.31) {
            overrides.gpu = rng.pick([
                'Qualcomm(R) Adreno(TM) X1-85 GPU',
                'llvmpipe (LLVM 17.0.6, 256 bits)',
                'ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11 vs_5_0 ps_5_0, D3D11)'
            ]);
        }

        if (rng.bool(0.45)) {
            overrides.cores = rng.pick(coreMutations);
        }
        if (rng.bool(0.4)) {
            overrides.screen = rng.pick(screenMutations);
        }
        if (rng.bool(0.4)) {
            overrides.canvas = rng.pick(canvasMutations);
        }

        const tag = `[seed=${CHAOS_SEED} trial=${trial} preset=${preset.presetId} host=${host.hostPlatform}/${host.hostArch} headless=${headless} cloud=${cloudMode}]`;

        // Determine provably-impossible hardware combos that MUST fail closed
        const baseUnsupported = preset.supportedByCamoufox === false;
        const gpuObj = overrides.gpu && typeof overrides.gpu === 'object' ? overrides.gpu : null;
        const gpuStr = typeof overrides.gpu === 'string' ? overrides.gpu : '';
        const gpuUnsupported = Boolean(gpuObj?.supportedByCamoufox === false);
        const gpuCrossOs = Boolean(gpuObj?.os && normalizeShortOs(gpuObj.os) !== normalizeShortOs(preset.os));
        const macArchSwap = Boolean(
            preset.os === 'macos' &&
            gpuObj &&
            gpuObj.os === 'macos' &&
            gpuObj.architecture !== preset.architecture
        );
        const qualcommStr = /qualcomm|adreno|snapdragon/i.test(gpuStr);
        const angleOnNonWin = preset.os !== 'windows' && /angle\s*\(/i.test(gpuStr);
        const llvmpipeOnMac = preset.os === 'macos' && /llvmpipe/i.test(gpuStr);
        const nonPositiveCores = overrides.cores !== undefined && Number(overrides.cores) < 1;
        const intelMacNotchedPanel = Boolean(
            preset.os === 'macos' &&
            preset.architecture === 'x86' &&
            !gpuObj &&
            !gpuStr &&
            overrides.screen &&
            appleSiliconPanelsSet.has(`${overrides.screen.width}x${overrides.screen.height}`)
        );
        const isAmdBaseWithoutIntelGpuSwap = Boolean(
            preset.os !== 'macos' &&
            /\b(?:amd|ryzen)\b/i.test(String(preset.cpuModel || '')) &&
            (!gpuObj || !/intel/i.test(String(gpuObj.webgl?.unmaskedRenderer || ''))) &&
            !gpuStr
        );
        const amdWithIntelOnlyCores = Boolean(
            isAmdBaseWithoutIntelGpuSwap &&
            overrides.cores !== undefined &&
            intelOnlyCoresSet.has(Math.round(Number(overrides.cores)))
        );

        const mustFailClosed =
            baseUnsupported ||
            gpuUnsupported ||
            gpuCrossOs ||
            macArchSwap ||
            qualcommStr ||
            angleOnNonWin ||
            llvmpipeOnMac ||
            nonPositiveCores ||
            intelMacNotchedPanel ||
            amdWithIntelOnlyCores;

        const { result: spec, error, warnings } = await recordWarnings(async () =>
            buildCoherentLaunchSpec({
                preset,
                overrides,
                hostPlatform: host.hostPlatform,
                hostCpuModel: host.hostCpuModel,
                hostGpu: host.hostGpu,
                headless,
                cloudMode,
                ...(cloudMode ? { maxDisplayWidth: 1440, maxDisplayHeight: 900 } : {}),
                locale: ['en-US', 'en'],
                timezone: 'America/New_York'
            })
        );

        const leakWarnings = getLeakWarnings(warnings);
        assert.equal(
            leakWarnings.length,
            0,
            `${tag} Unexpected LeakWarnings: ${JSON.stringify(leakWarnings)}`
        );

        if (error) {
            failedClosedTrials += 1;
            assert.ok(error instanceof Error && error.message.length > 0, `${tag} Must throw structured Error`);
            // Ensure a clean, unmutated usable preset never fails unexpectedly
            const isCleanTrial =
                !baseUnsupported &&
                overrides.gpu === undefined &&
                overrides.cores === undefined &&
                overrides.screen === undefined;
            assert.equal(
                isCleanTrial,
                false,
                `${tag} Clean usable preset unexpectedly threw: ${error.message}`
            );
            continue;
        }

        assert.equal(
            mustFailClosed,
            false,
            `${tag} Impossible hardware combo FAILED TO FAIL CLOSED! overrides=${JSON.stringify({
                gpu: gpuObj?.presetId || gpuStr || undefined,
                cores: overrides.cores,
                screen: overrides.screen
            })}`
        );

        passedTrials += 1;
        const cfg = spec.config;
        const prefs = spec.firefox_user_prefs;
        const snapshot = {
            ...cfg,
            'webGl:vendor': spec.webgl_config[0],
            'webGl:renderer': spec.webgl_config[1],
            'cpu:arch': spec.cpu.arch,
            'cpu:manufacturer': spec.cpu.manufacturer
        };

        // 1. Zero coherence violations
        const finalCheck = validateFinalCamouConfig(snapshot, spec.shortOs, {
            firefoxUserPrefs: prefs
        });
        assert.equal(
            finalCheck.ok,
            true,
            `${tag} validateFinalCamouConfig violations: ${JSON.stringify(finalCheck.violations)}`
        );
        const sdkViolations = camouCoherence.validate(snapshot, spec.shortOs);
        assert.equal(
            sdkViolations.length,
            0,
            `${tag} camouCoherence.validate violations: ${JSON.stringify(sdkViolations)}`
        );

        // 2. Strict geometry & DPR invariants
        assert.ok(
            cfg['window.outerWidth'] <= cfg['screen.availWidth'],
            `${tag} outerWidth (${cfg['window.outerWidth']}) > availWidth (${cfg['screen.availWidth']})`
        );
        assert.ok(
            cfg['window.outerHeight'] <= cfg['screen.availHeight'],
            `${tag} outerHeight (${cfg['window.outerHeight']}) > availHeight (${cfg['screen.availHeight']})`
        );
        assert.ok(
            cfg['window.innerWidth'] <= cfg['window.outerWidth'],
            `${tag} innerWidth (${cfg['window.innerWidth']}) > outerWidth (${cfg['window.outerWidth']})`
        );
        assert.ok(
            cfg['window.outerHeight'] - cfg['window.innerHeight'] >= BROWSER_CHROME_HEIGHT,
            `${tag} chrome height ${cfg['window.outerHeight'] - cfg['window.innerHeight']} < ${BROWSER_CHROME_HEIGHT}`
        );
        assert.equal(cfg['screen.availTop'], 0, `${tag} screen.availTop must be 0`);
        assert.equal(cfg['screen.availLeft'], 0, `${tag} screen.availLeft must be 0`);
        assert.ok(
            Math.abs(Number(cfg['window.devicePixelRatio']) - Number(prefs['layout.css.devPixelsPerPx'])) < 1e-6,
            `${tag} DPR ${cfg['window.devicePixelRatio']} !== devPixelsPerPx ${prefs['layout.css.devPixelsPerPx']}`
        );
        if (cloudMode) {
            assert.equal(cfg['window.devicePixelRatio'], 1, `${tag} cloudMode must lock DPR=1`);
            assert.equal(prefs['layout.css.devPixelsPerPx'], '1.0', `${tag} cloudMode must lock devPixelsPerPx='1.0'`);
        }

        // 3. Hardware core invariants
        if (spec.shortOs === 'mac' && spec.cpu.arch === 'arm') {
            assert.ok(
                appleSiliconCoresSet.has(cfg['navigator.hardwareConcurrency']),
                `${tag} Invalid Apple Silicon core count ${cfg['navigator.hardwareConcurrency']}`
            );
        }
        if (spec.cpu.arch === 'x86' && spec.cpu.manufacturer === 'amd') {
            assert.equal(
                intelOnlyCoresSet.has(cfg['navigator.hardwareConcurrency']),
                false,
                `${tag} AMD x86 must never receive Intel-only cores ${cfg['navigator.hardwareConcurrency']}`
            );
        }

        // 4. canvas_noise Option A & gfx.blacklist.webgpu invariants
        const hostShort = normalizeShortOs(host.hostPlatform);
        const crossOs = spec.shortOs !== hostShort;
        const linuxServerNoGpu = hostShort === 'lin' && !host.hostGpu;

        if (overrides.canvas === 'noise') {
            assert.equal(spec.canvas_noise, true, `${tag} explicit canvas='noise' must win`);
        } else if (overrides.canvas === 'real') {
            assert.equal(spec.canvas_noise, false, `${tag} explicit canvas='real' must win`);
        } else if (headless || cloudMode || crossOs || linuxServerNoGpu) {
            assert.equal(
                spec.canvas_noise,
                true,
                `${tag} canvas_noise must default true under headless/cloud/cross-OS/Linux-server`
            );
        }

        if (headless || cloudMode || crossOs || linuxServerNoGpu) {
            assert.equal(
                prefs['gfx.blacklist.webgpu'],
                4,
                `${tag} gfx.blacklist.webgpu must be 4 under headless/cloud/cross-OS/tp5-Linux`
            );
        }

        if (launchOptionsSample.length < 18 && trial % 11 === 0) {
            launchOptionsSample.push({ spec, tag });
        }
    }

    assert.ok(passedTrials >= 100, `Expected >=100 valid chaos trials, got ${passedTrials}`);
    assert.ok(failedClosedTrials >= 25, `Expected >=25 fail-closed adversarial trials, got ${failedClosedTrials}`);

    // End-to-end sample through real camoufox/dist/utils.js launchOptions()
    for (const { spec, tag } of launchOptionsSample) {
        const { result: built, error: loErr, warnings } = await recordWarnings(async () =>
            camouUtils.launchOptions({
                os: spec.os,
                webgl_config: spec.webgl_config,
                cpu: spec.cpu,
                locale: spec.locale,
                config: spec.config,
                firefox_user_prefs: spec.firefox_user_prefs,
                canvas_noise: spec.canvas_noise,
                headless: true,
                exclude_addons: ['UBO'],
                i_know_what_im_doing: true
            })
        );
        assert.equal(loErr, undefined, `${tag} launchOptions threw: ${loErr?.message}`);
        const leakWarnings = getLeakWarnings(warnings);
        assert.equal(
            leakWarnings.length,
            0,
            `${tag} launchOptions emitted LeakWarnings: ${JSON.stringify(leakWarnings)}`
        );

        const rawBlob = camouUtils.camouConfigBlob(built);
        assert.ok(rawBlob && typeof rawBlob === 'string', `${tag} Missing CAMOU_CONFIG blob`);
        const finalCfg = parsePyJson(rawBlob);
        const validation = validateFinalCamouConfig(finalCfg, spec.shortOs, {
            firefoxUserPrefs: built.firefoxUserPrefs || built.firefox_user_prefs || spec.firefox_user_prefs
        });
        assert.equal(
            validation.ok,
            true,
            `${tag} Post-launchOptions violations: ${JSON.stringify(validation.violations)}`
        );
    }
});

test(`Chaos Suite 1B (seed=${CHAOS_SEED}): Strict fail-closed rejection of impossible hardware & host-affinity pool invariants`, () => {
    const macIntelPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp13-intel-i5-iris655');
    const macApplePreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mba13-m1-8c-16g');
    const winAmdPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'win-desktop-r7-7800x3d-rtx4080-32g');
    const linAmdPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'lin-framework13-r7-7840u-32g');
    const snapdragonPreset = EXPERIMENTAL_UNSUPPORTED_PRESETS[0];

    // 1. Snapdragon Windows ARM64 must fail closed at donor & hardware-spec level
    assert.throws(() => resolveCanonicalWebglDonor(snapdragonPreset, 'win'), /unsupported|qualcomm|adreno/i);
    assert.throws(() => buildCoherentLaunchSpec({ preset: snapdragonPreset }), /unsupported/i);

    // 2. Strict mode rejects invalid Apple Silicon cores (9, 18) and absurd cores (0, -4, 192)
    for (const badCore of [0, -4, 9, 18, 192]) {
        assert.throws(
            () => resolveEffectiveHardwareSpec(macApplePreset, { cores: badCore, strict: true }, 'mac'),
            /invalid|core/i,
            `Apple Silicon strict mode must reject cores=${badCore}`
        );
    }

    // 3. AMD x86 rejects Intel-only hybrid core counts (10, 14, 18, 22, 28) even without strict
    for (const amdPreset of [winAmdPreset, linAmdPreset]) {
        for (const intelOnlyCore of [10, 14, 18, 22, 28]) {
            assert.throws(
                () => resolveEffectiveHardwareSpec(amdPreset, { cores: intelOnlyCore }, amdPreset.os),
                /intel-only|incompatible amd/i,
                `${amdPreset.presetId} must reject Intel-only cores=${intelOnlyCore}`
            );
        }
    }

    // 4. Intel Mac <-> Apple Silicon GPU swap and Intel Mac + notched Apple Silicon panel fail closed
    assert.throws(
        () => resolveEffectiveHardwareSpec(macIntelPreset, { gpuPreset: macApplePreset }, 'mac'),
        /incompatible macos hardware/i
    );
    assert.throws(
        () => resolveEffectiveHardwareSpec(macApplePreset, { gpuPreset: macIntelPreset }, 'mac'),
        /incompatible macos hardware/i
    );
    assert.throws(
        () =>
            buildCoherentLaunchSpec({
                preset: macIntelPreset,
                overrides: { screen: { width: 1512, height: 982, devicePixelRatio: 2 } }
            }),
        /incompatible macos|cannot drive/i
    );

    // 5. Local headed host-affinity vs headless/cloudMode full pool
    const fullPoolInput = [...USABLE_DEVICE_PRESET_CATALOG, ...EXPERIMENTAL_UNSUPPORTED_PRESETS];

    // macOS darwin/arm64 M1 headed -> M1/M2 Apple Silicon only (never M3-M5, never Intel, never Mac Studio Ultra)
    const m1Pool = selectHostAffinityPresetPool(fullPoolInput, {
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostArch: 'arm64',
        hostCpuModel: 'Apple M1',
        headless: false,
        cloudMode: false
    });
    assert.ok(m1Pool.length > 0);
    for (const p of m1Pool) {
        assert.equal(p.architecture, 'arm');
        assert.notEqual(p.presetId, 'mac-studio-m2-ultra-24c-128g');
        assert.match(p.cpuModel, /Apple M[12]\b/i, `M1 host should prefer M1/M2 tier, got ${p.cpuModel}`);
    }

    // macOS darwin/arm64 M4 Max headed -> M3/M4/M5 Apple Silicon only (never M1/M2, never Intel)
    const m4Pool = selectHostAffinityPresetPool(fullPoolInput, {
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostArch: 'arm64',
        hostCpuModel: 'Apple M4 Max',
        headless: false,
        cloudMode: false
    });
    assert.ok(m4Pool.length > 0);
    for (const p of m4Pool) {
        assert.equal(p.architecture, 'arm');
        assert.match(p.cpuModel, /Apple M[345]\b/i, `M4 Max host should prefer M3-M5 tier, got ${p.cpuModel}`);
    }

    // macOS darwin/x64 headed -> Intel Mac presets only
    const intelMacPool = selectHostAffinityPresetPool(fullPoolInput, {
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostArch: 'x64',
        hostCpuModel: 'Intel(R) Core(TM) i9-9880H',
        headless: false,
        cloudMode: false
    });
    assert.ok(intelMacPool.length > 0);
    for (const p of intelMacPool) {
        assert.equal(p.os, 'macos');
        assert.equal(p.architecture, 'x86');
    }

    // Linux x64 AMD vs Intel headed -> vendor affinity
    const linAmdPool = selectHostAffinityPresetPool(fullPoolInput, {
        targetOs: 'linux',
        hostPlatform: 'linux',
        hostArch: 'x64',
        hostCpuModel: 'AMD EPYC 9654 96-Core Processor',
        headless: false,
        cloudMode: false
    });
    assert.ok(linAmdPool.length > 0);
    for (const p of linAmdPool) {
        assert.match(p.cpuModel, /AMD|Ryzen/i);
    }

    const linIntelPool = selectHostAffinityPresetPool(fullPoolInput, {
        targetOs: 'linux',
        hostPlatform: 'linux',
        hostArch: 'x64',
        hostCpuModel: 'Intel(R) Core(TM) i7-13700K',
        headless: false,
        cloudMode: false
    });
    assert.ok(linIntelPool.length > 0);
    for (const p of linIntelPool) {
        assert.match(p.cpuModel, /Intel/i);
    }

    // Headless & cloudMode preserve full cross-OS / cross-device eligible pool (still excluding Ultra & Snapdragon)
    for (const mode of [{ headless: true, cloudMode: false }, { headless: false, cloudMode: true }]) {
        const crossOsPool = selectHostAffinityPresetPool(fullPoolInput, {
            targetOs: null,
            hostPlatform: 'linux',
            hostArch: 'x64',
            hostCpuModel: 'AMD EPYC 9654 96-Core Processor',
            ...mode
        });
        const osSet = new Set(crossOsPool.map((p) => p.os));
        assert.deepEqual([...osSet].sort(), ['linux', 'macos', 'windows']);
        assert.equal(crossOsPool.some((p) => p.presetId === 'mac-studio-m2-ultra-24c-128g'), false);
        assert.equal(crossOsPool.some((p) => p.presetId === 'win-snapdragon-x-elite-12c-32g'), false);
        assert.ok(crossOsPool.some((p) => p.os === 'macos' && p.architecture === 'arm'));
        assert.ok(crossOsPool.some((p) => p.os === 'macos' && p.architecture === 'x86'));
    }

    // Verify resolveDefaultCanvasNoise directly for Linux server with vs without hostGpu
    assert.equal(
        resolveDefaultCanvasNoise({
            targetOs: 'linux',
            hostPlatform: 'linux',
            hostGpu: null,
            webglDonor: ['Intel', 'Intel(R) HD Graphics 400, or similar'],
            headless: false,
            cloudMode: false
        }),
        true,
        'Linux server without verified hostGpu must default canvas_noise=true'
    );
    assert.equal(
        resolveDefaultCanvasNoise({
            targetOs: 'macos',
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M4 Max',
            webglDonor: ['Apple', 'Apple M1, or similar'],
            headless: false,
            cloudMode: false
        }),
        false,
        'Same-OS headed Apple Silicon Mac with compatible GPU defaults canvas_noise=false'
    );
});

// ---------------------------------------------------------------------------
// Chaos Suite 2: Adversarial Fault Injection (Proxy / Geo / WebRTC / Reseed / State)
// ---------------------------------------------------------------------------
test(`Chaos Suite 2A (seed=${CHAOS_SEED}): Proxy exit-geo probe failures strictly fail closed (PROXY_GEO_UNAVAILABLE)`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x22b4d902);
    const preset = hooks.findPreset('win-dell-xps16-9640-rtx4070-32g');

    const adversarialProbes = [
        { label: 'returns-null', probeFn: async () => null, mmdbFn: async () => null },
        { label: 'returns-empty-obj', probeFn: async () => ({}), mmdbFn: async () => null },
        { label: 'returns-empty-ip', probeFn: async () => ({ ip: '', country: null, timezone: null }), mmdbFn: async () => null },
        { label: 'returns-corrupt-ip', probeFn: async () => ({ ip: 'not-an-ip-!!!', country: '', timezone: '' }), mmdbFn: async () => null },
        { label: 'timeout-error', probeFn: async () => { throw new Error('ETIMEDOUT: exit geo probe timed out'); }, mmdbFn: async () => null },
        { label: 'econnrefused', probeFn: async () => { throw new Error('ECONNREFUSED 198.51.100.10:1080'); }, mmdbFn: async () => null },
        { label: 'ip-without-geo-and-null-mmdb', probeFn: async () => ({ ip: '203.0.113.99' }), mmdbFn: async () => null },
        { label: 'ip-without-geo-and-throwing-mmdb', probeFn: async () => ({ ip: '203.0.113.100' }), mmdbFn: async () => { throw new Error('corrupt mmdb'); } }
    ];

    for (const scenario of adversarialProbes) {
        let mmdbCalledWithIngressHost = false;
        const ingressHost = `198.51.100.${rng.int(10, 240)}`;
        const proxy = {
            id: `chaos-px-${scenario.label}`,
            name: `Chaos ${scenario.label}`,
            kind: 'socks5',
            host: ingressHost,
            port: 1080,
            last_ip: null,
            last_country: null,
            last_timezone: null
        };

        await assert.rejects(
            () =>
                hooks.ensureProxyExitGeoBeforeLaunch(proxy, null, {
                    probeFn: scenario.probeFn,
                    mmdbFn: async (ip) => {
                        if (ip === ingressHost) mmdbCalledWithIngressHost = true;
                        return scenario.mmdbFn(ip);
                    }
                }),
            (err) => err?.code === 'PROXY_GEO_UNAVAILABLE',
            `Scenario "${scenario.label}" MUST fail closed with PROXY_GEO_UNAVAILABLE`
        );
        assert.equal(mmdbCalledWithIngressHost, false, `Scenario "${scenario.label}" must NEVER run mmdb on ingress proxy.host`);
        assert.equal(proxy.last_country, null, `Scenario "${scenario.label}" must NOT fabricate last_country`);
        assert.equal(proxy.last_timezone, null, `Scenario "${scenario.label}" must NOT fabricate last_timezone`);
    }

    // Ingress IP equal to last_ip OR private/loopback cached last_ip MUST still fail closed
    for (const badCachedIp of ['198.51.100.50', '127.0.0.1', '10.0.0.5', '192.168.1.9']) {
        const proxy = {
            id: `chaos-cached-${badCachedIp}`,
            name: 'Unverified Cached IP',
            kind: 'socks5',
            host: '198.51.100.50',
            port: 1080,
            last_ip: badCachedIp,
            last_country: null,
            last_timezone: null
        };
        await assert.rejects(
            () =>
                hooks.ensureProxyExitGeoBeforeLaunch(proxy, null, {
                    probeFn: async () => null,
                    mmdbFn: async () => ({ country: 'US', timezone: 'America/New_York', latitude: 40.7, longitude: -74.0 })
                }),
            (err) => err?.code === 'PROXY_GEO_UNAVAILABLE',
            `Bad cached IP "${badCachedIp}" must fail closed instead of fabricating US/NYC`
        );
    }

    // resolveProfileGeoAndLocale with unverified bound proxy MUST fail closed (never silent en-US / America/New_York / NYC)
    const unverifiedProxy = {
        id: 'px-unverified-1',
        name: 'Unverified',
        kind: 'socks5',
        host: '198.51.100.88',
        port: 1080,
        last_country: null,
        last_timezone: null,
        last_ip: null
    };
    const bareProfile = { id: 'chaos-geo-profile', persona_id: preset.presetId, fp_seed: 777 };
    assert.throws(
        () => hooks.resolveProfileGeoAndLocale(bareProfile, preset, unverifiedProxy),
        (err) => err?.code === 'PROXY_GEO_UNAVAILABLE',
        'resolveProfileGeoAndLocale must fail closed on unverified proxy'
    );
    // Save-time metadata sync explicitly opting in with allowUnverifiedProxyGeo succeeds
    const saveTimeGeo = hooks.resolveProfileGeoAndLocale(bareProfile, preset, unverifiedProxy, {
        allowUnverifiedProxyGeo: true
    });
    assert.ok(saveTimeGeo && typeof saveTimeGeo.timezone === 'string');
});

test(`Chaos Suite 2B (seed=${CHAOS_SEED}): socks5h normalization, all 20 COUNTRY_MATRIX locales via handleLocales, and proxy hardening prefs`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x33c6e103);

    // Explicitly verify all 20 COUNTRY_MATRIX countries (including SG, VN, JP, PH, TH, DE)
    assert.equal(SUPPORTED_COUNTRIES.length, 20, 'Expected 20 COUNTRY_MATRIX entries');
    for (const mustHave of ['SG', 'VN', 'JP', 'PH', 'TH', 'DE']) {
        assert.ok(COUNTRY_MATRIX[mustHave], `Missing required country ${mustHave} in COUNTRY_MATRIX`);
    }

    const proxyVariants = [
        'socks5h://user_1:p%40ss!23@198.51.100.12:1080',
        'SOCKS5H://alice:secret99@203.0.113.44:10808',
        { server: 'socks5h://relay.example.net:9050', username: 'u-sg', password: 'p#1' },
        { kind: 'socks5h', host: '203.0.113.55', port: 1081, username: 'u-vn', password: 'p$2' }
    ];

    for (const country of SUPPORTED_COUNTRIES) {
        const envSlice = buildEnvSlice({ country, profileId: `chaos-loc-${country}` });
        const cfg = {};
        const { error, warnings } = await recordWarnings(async () => {
            await handleLocales(envSlice.languages, cfg);
        });
        assert.equal(
            error,
            undefined,
            `COUNTRY_MATRIX[${country}] (${JSON.stringify(envSlice.languages)}) threw in handleLocales: ${error?.message}`
        );
        assert.equal(
            getLeakWarnings(warnings).length,
            0,
            `COUNTRY_MATRIX[${country}] emitted LeakWarning: ${JSON.stringify(warnings)}`
        );
        assert.ok(cfg['locale:language'], `${country} missing locale:language`);
        assert.ok(cfg['locale:region'], `${country} missing locale:region`);
        assert.ok(cfg['locale:all'], `${country} missing locale:all`);

        // Fuzz netd-batch-gmail launch options with socks5h proxy & country locale
        const rawProxy = rng.pick(proxyVariants);
        const netdOpts = buildNetdCamoufoxLaunchOptions({
            os: rng.pick(['windows', 'macos', 'linux']),
            proxy: rawProxy,
            locale: 'country',
            country,
            timezone: envSlice.timezone,
            headless: true
        });
        assert.ok(netdOpts.proxy?.server, `${country}: netd proxy.server must be set`);
        assert.equal(
            /^socks5h:\/\//i.test(netdOpts.proxy.server),
            false,
            `${country}: netd proxy must normalize socks5h:// -> socks5://, got ${netdOpts.proxy.server}`
        );
        assert.equal(netdOpts.firefox_user_prefs['network.proxy.socks_remote_dns'], true);
        assert.equal(netdOpts.firefox_user_prefs['network.proxy.failover_direct'], false);
        assert.equal(netdOpts.firefox_user_prefs['network.trr.mode'], 5);

        const netdCfg = {};
        const netdLocRes = await recordWarnings(async () => {
            await handleLocales(netdOpts.locale, netdCfg);
        });
        assert.equal(
            netdLocRes.error,
            undefined,
            `netd locale for ${country} (${JSON.stringify(netdOpts.locale)}) failed handleLocales: ${netdLocRes.error?.message}`
        );
        assert.equal(getLeakWarnings(netdLocRes.warnings).length, 0);
    }

    // Fuzz normalizeCamoufoxProxy, normalizeProxyOption, mergeProxyHardeningPrefs & normalizeLocaleList
    for (let i = 0; i < 30; i++) {
        const user = `u${rng.int(100, 999)}`;
        const pass = `p${rng.int(1000, 9999)}`;
        const port = rng.int(1080, 65000);
        const host = `198.51.100.${rng.int(1, 250)}`;
        const rawUrl = `${rng.bool() ? 'socks5h' : 'SOCKS5H'}://${user}:${pass}@${host}:${port}`;

        const normStr = normalizeCamoufoxProxy(rawUrl);
        assert.equal(normStr, `socks5://${user}:${pass}@${host}:${port}`);

        const normObj = normalizeCamoufoxProxy({ server: rawUrl, username: user, password: pass });
        assert.equal(normObj.server, `socks5://${user}:${pass}@${host}:${port}`);

        const netdNorm = normalizeProxyOption(rawUrl);
        assert.equal(netdNorm.server, `socks5://${user}:${pass}@${host}:${port}`);

        const merged = mergeProxyHardeningPrefs(
            { firefox_user_prefs: { 'custom.pref': i, 'network.proxy.failover_direct': true } },
            true
        );
        assert.equal(merged.firefox_user_prefs['custom.pref'], i);
        for (const [k, v] of Object.entries(PROXY_HARDENING_PREFS)) {
            assert.equal(merged.firefox_user_prefs[k], v, `Hardening pref ${k} must be forced to ${v}`);
        }

        const forced = normalizeLocaleList(rng.pick(['en_US', 'de_DE', 'ja-JP', 'vi-VN', 'en', 'zh-SG']));
        const fCfg = {};
        const fRes = await recordWarnings(async () => {
            await handleLocales(forced, fCfg);
        });
        assert.equal(fRes.error, undefined);
        assert.equal(getLeakWarnings(fRes.warnings).length, 0);
    }
});

test(`Chaos Suite 2C (seed=${CHAOS_SEED}): Rotating & pinned relays omit static webrtc:ipv4, reseed mutates entropy, form-factor MediaDevices hygiene, and xulstore.json clamping`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x44d8f204);

    // 1. Rotating / pinned relay chaos -> static webrtc:ipv4 omitted
    const winPreset = hooks.findPreset('win-dell-xps16-9640-rtx4070-32g');
    const installedExe = await detectInstalledCamoufoxExecutable();
    if (installedExe) {
        const verifiedStaticProxy = {
            id: 'px-static-1',
            name: 'Static JP',
            kind: 'socks5',
            host: '198.51.100.20',
            port: 1080,
            last_ip: '203.0.113.77',
            last_country: 'JP',
            last_timezone: 'Asia/Tokyo',
            last_lat: 35.6762,
            last_lon: 139.6503
        };
        const dynamicCases = [
            { label: 'rotate_url', proxy: { ...verifiedStaticProxy, rotate_url: 'https://rotate.example/next' }, relay: null, isPinnedRelay: false, registerPinned: false },
            { label: 'rotating_flag', proxy: { ...verifiedStaticProxy, rotating: true }, relay: null, isPinnedRelay: false, registerPinned: false },
            { label: 'hot_swappable', proxy: { ...verifiedStaticProxy, hot_swappable: true }, relay: null, isPinnedRelay: false, registerPinned: false },
            { label: 'pinned_flag', proxy: verifiedStaticProxy, relay: { kind: 'socks5', host: '127.0.0.1', port: 19901, isPinnedRelay: true }, isPinnedRelay: true, registerPinned: false },
            { label: 'pinned_map_entry', proxy: verifiedStaticProxy, relay: { kind: 'socks5', host: '127.0.0.1', port: 19902 }, isPinnedRelay: false, registerPinned: true }
        ];

        for (const c of dynamicCases) {
            const profId = `chaos-webrtc-${c.label}`;
            const profile = { id: profId, name: profId, persona_id: winPreset.presetId, fp_seed: rng.int(1, 999999) };
            const geoLocale = hooks.resolveProfileGeoAndLocale(profile, winPreset, c.proxy);
            if (c.registerPinned) {
                hooks.pinnedRelays.set(profId, { close: async () => {} });
            }
            try {
                const bundle = await hooks.buildCamoufoxLaunchBundle({
                    profile,
                    preset: winPreset,
                    proxy: c.proxy,
                    relay: c.relay,
                    executablePath: installedExe,
                    browserMajor: null,
                    browserKind: 'camoufox',
                    geoLocale,
                    headless: true,
                    isPinnedRelay: c.isPinnedRelay
                });
                const rawBlob = camouUtils.camouConfigBlob(bundle);
                assert.ok(rawBlob, `Missing CAMOU_CONFIG blob for ${c.label}`);
                const parsed = parsePyJson(rawBlob);
                assert.equal(
                    Object.hasOwn(parsed, 'webrtc:ipv4'),
                    false,
                    `Dynamic/rotating/pinned proxy (${c.label}) MUST omit static webrtc:ipv4`
                );
            } finally {
                if (c.registerPinned) {
                    hooks.pinnedRelays.delete(profId);
                }
            }
        }

        // Control: non-rotating static proxy keeps verified webrtc:ipv4
        const staticProfile = { id: 'chaos-webrtc-static-ctrl', name: 'StaticCtrl', persona_id: winPreset.presetId, fp_seed: 4242 };
        const staticGeo = hooks.resolveProfileGeoAndLocale(staticProfile, winPreset, verifiedStaticProxy);
        const staticBundle = await hooks.buildCamoufoxLaunchBundle({
            profile: staticProfile,
            preset: winPreset,
            proxy: verifiedStaticProxy,
            relay: null,
            executablePath: installedExe,
            browserMajor: null,
            browserKind: 'camoufox',
            geoLocale: staticGeo,
            headless: true,
            isPinnedRelay: false
        });
        const staticParsed = parsePyJson(camouUtils.camouConfigBlob(staticBundle));
        assert.equal(staticParsed['webrtc:ipv4'], '203.0.113.77', 'Static verified proxy should keep webrtc:ipv4');
    }

    // 2. Repeated reseed chaos: fixed profile.id + changing fp_seed MUST mutate geo & MediaDevices entropy
    const fixedProfileId = 'chaos-fixed-profile-id';
    const verifiedProxy = {
        id: 'px-reseed-1',
        kind: 'socks5',
        host: '198.51.100.30',
        port: 1080,
        last_ip: '203.0.113.88',
        last_country: 'DE',
        last_timezone: 'Europe/Berlin',
        last_lat: 52.52,
        last_lon: 13.405
    };
    const seenGeoCoords = new Set();
    const seenMediaDeviceIds = new Set();
    for (let i = 0; i < 20; i++) {
        const fpSeed = 100000 + i * 7919 + rng.int(1, 500);
        const profile = { id: fixedProfileId, persona_id: winPreset.presetId, fp_seed: fpSeed };
        const geo1 = hooks.resolveProfileGeoAndLocale(profile, winPreset, verifiedProxy);
        const geo2 = hooks.resolveProfileGeoAndLocale(profile, winPreset, verifiedProxy);
        // Same fp_seed -> deterministic
        assert.deepEqual(geo1.geolocation, geo2.geolocation, 'Same fp_seed must be deterministic');
        seenGeoCoords.add(`${geo1.geolocation.latitude},${geo1.geolocation.longitude}`);

        const mediaDevs = hooks.buildCoherentStudioMediaDevices(`${fpSeed}:${fixedProfileId}`, winPreset.os, {
            deviceModel: winPreset.deviceModel,
            category: winPreset.category,
            includeLabels: true
        });
        seenMediaDeviceIds.add(mediaDevs.map((d) => d.deviceId).join('|'));
    }
    assert.ok(seenGeoCoords.size >= 15, `Reseed must mutate geo jitter across fp_seed values, got ${seenGeoCoords.size} unique`);
    assert.ok(seenMediaDeviceIds.size >= 15, `Reseed must mutate MediaDevices IDs across fp_seed values, got ${seenMediaDeviceIds.size} unique`);

    // 3. Desktop tower & Mac mini / Mac Studio MediaDevices form-factor chaos
    const desktopTowerPresets = USABLE_DEVICE_PRESET_CATALOG.filter(
        (p) =>
            (p.os === 'windows' && /desktop/i.test(p.category || p.deviceModel)) ||
            (p.os === 'linux' && /workstation/i.test(p.category || p.deviceModel))
    );
    const headlessMacDesktops = USABLE_DEVICE_PRESET_CATALOG.filter(
        (p) => p.os === 'macos' && /\bMac\s+(?:mini|Studio|Pro)\b/i.test(p.deviceModel)
    );
    assert.ok(desktopTowerPresets.length >= 4, 'Expected Windows/Linux desktop tower presets');
    assert.ok(headlessMacDesktops.length >= 2, 'Expected Mac mini / Mac Studio presets');

    for (const tower of desktopTowerPresets) {
        for (let i = 0; i < 12; i++) {
            const seedKey = `chaos-tower-${tower.presetId}-${rng.int(1, 1e8)}`;
            for (const devices of [
                hooks.buildCoherentStudioMediaDevices(seedKey, tower.os, {
                    deviceModel: tower.deviceModel,
                    category: tower.category,
                    includeLabels: true
                }),
                createCoherentMediaDevices(seedKey, tower.os, {
                    deviceModel: tower.deviceModel,
                    permissionGranted: true
                })
            ]) {
                for (const d of devices) {
                    const lbl = String(d.hardwareLabel || d.label || '');
                    if (d.kind === 'videoinput') {
                        assert.equal(
                            /Integrated|Laptop|HD User Facing|TrueVision|FaceTime/i.test(lbl),
                            false,
                            `Desktop tower "${tower.deviceModel}" leaked laptop webcam "${lbl}"`
                        );
                    }
                    if (tower.os === 'windows' && d.kind === 'audioinput') {
                        assert.equal(
                            /Microphone Array|Intel.*Smart Sound/i.test(lbl),
                            false,
                            `Windows desktop tower "${tower.deviceModel}" leaked laptop mic array "${lbl}"`
                        );
                    }
                }
            }
        }
    }

    for (const macDesktop of headlessMacDesktops) {
        for (let i = 0; i < 12; i++) {
            const seedKey = `chaos-mac-desktop-${macDesktop.presetId}-${rng.int(1, 1e8)}`;
            for (const devices of [
                hooks.buildCoherentStudioMediaDevices(seedKey, macDesktop.os, {
                    deviceModel: macDesktop.deviceModel,
                    category: macDesktop.category,
                    includeLabels: true
                }),
                createCoherentMediaDevices(seedKey, macDesktop.os, {
                    deviceModel: macDesktop.deviceModel,
                    permissionGranted: true
                })
            ]) {
                for (const d of devices) {
                    const lbl = String(d.hardwareLabel || d.label || '');
                    assert.equal(
                        /Studio Display|FaceTime|MacBook/i.test(lbl),
                        false,
                        `"${macDesktop.deviceModel}" leaked "${lbl}"`
                    );
                }
            }
        }
    }

    // 4. Corrupt & oversized xulstore.json window bounds chaos
    const xulBaseDir = path.join(tmpRoot, 'xulstore-chaos');
    fs.mkdirSync(xulBaseDir, { recursive: true, mode: 0o700 });

    const corruptPayloads = ['{corrupt json', '', 'null', '[]', '{}', '{"chrome://browser/content/browser.xhtml":{}}'];
    for (let i = 0; i < corruptPayloads.length; i++) {
        const dir = path.join(xulBaseDir, `corrupt-${i}`);
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'xulstore.json'), corruptPayloads[i], 'utf8');
        assert.equal(hooks.clampXulStoreWindowBounds(dir, 1366, 720), false, `Corrupt payload #${i} must return false cleanly`);
    }
    assert.equal(hooks.clampXulStoreWindowBounds(path.join(xulBaseDir, 'missing'), 1366, 720), false);

    for (let i = 0; i < 20; i++) {
        const dir = path.join(xulBaseDir, `oversized-${i}`);
        fs.mkdirSync(dir, { recursive: true });
        const outerW = rng.int(960, 1920);
        const outerH = rng.int(640, 1080);
        const oversizedW = outerW + rng.int(50, 2400);
        const oversizedH = outerH + rng.int(50, 1600);
        const sizemode = rng.pick(['maximized', 'fullscreen', 'normal']);
        const payload = {
            'chrome://browser/content/browser.xhtml': {
                'main-window': {
                    width: String(oversizedW),
                    height: String(oversizedH),
                    sizemode
                }
            }
        };
        const xulPath = path.join(dir, 'xulstore.json');
        fs.writeFileSync(xulPath, JSON.stringify(payload), 'utf8');

        const changed = hooks.clampXulStoreWindowBounds(dir, outerW, outerH);
        assert.equal(changed, true, `Oversized xulstore trial #${i} must clamp`);
        const after = JSON.parse(fs.readFileSync(xulPath, 'utf8'));
        const mw = after['chrome://browser/content/browser.xhtml']['main-window'];
        assert.ok(Number(mw.width) <= outerW, `Clamped width ${mw.width} > outerW ${outerW}`);
        assert.ok(Number(mw.height) <= outerH, `Clamped height ${mw.height} > outerH ${outerH}`);
        assert.equal(mw.sizemode, 'normal', `sizemode "${sizemode}" must normalize to "normal"`);
    }
});

// ---------------------------------------------------------------------------
// Chaos Suite 3: Auditor Adversarial Torture (0 False Negatives & 0 False Positives)
// ---------------------------------------------------------------------------
test(`Chaos Suite 3A (seed=${CHAOS_SEED}): Single-fault injection torture achieves 100% fault detection (0 false negatives)`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x55eaf305);

    const osConfigs = [
        { targetOs: 'mac', presetId: 'mac-mbp14-m4-pro-14c-48g', nonEnLang: 'ja-JP' },
        { targetOs: 'win', presetId: 'win-dell-xps16-9640-rtx4070-32g', nonEnLang: 'de-DE' },
        { targetOs: 'lin', presetId: 'lin-thinkpad-t14-gen4-amd-32g', nonEnLang: 'vi-VN' }
    ];

    // Confirm all clean baselines pass 100% before injecting single faults
    for (const cfg of osConfigs) {
        const clean = makeCleanTelemetryFixture(cfg.targetOs, cfg.presetId, `clean-base-${cfg.targetOs}`);
        const res = evaluatePlatformCoherence(clean, cfg.targetOs, { canvasNoise: false });
        const failed = res.checks.filter((c) => !c.passed);
        assert.equal(
            failed.length,
            0,
            `Clean baseline for ${cfg.targetOs} must pass 0 failures, got: ${JSON.stringify(failed)}`
        );
    }

    const ROUNDS = 10;
    for (let round = 0; round < ROUNDS; round++) {
        for (const cfg of osConfigs) {
            const { targetOs, presetId, nonEnLang } = cfg;
            const ctx = `[seed=${CHAOS_SEED} round=${round} os=${targetOs}]`;

            // Fault 1: outerWidth > availWidth OR outerHeight > availHeight
            {
                const fx = makeCleanTelemetryFixture(targetOs, presetId, `f1-${targetOs}-${round}`);
                if (rng.bool()) {
                    fx.screen.outerWidth = fx.screen.availWidth + rng.int(1, 200);
                } else {
                    fx.screen.outerHeight = fx.screen.availHeight + rng.int(1, 200);
                    fx.screen.innerHeight = Math.min(fx.screen.innerHeight, fx.screen.outerHeight - 90);
                }
                const res = evaluatePlatformCoherence(fx, targetOs);
                const check = res.checks.find((c) => c.name === 'screen-media-query-parity');
                assert.equal(check?.passed, false, `${ctx} Fault 1 (outer > avail) was NOT detected!`);
            }

            // Fault 2: outerHeight - innerHeight < minimum Firefox chrome height (browserChromeHeightRange[0] = 74px)
            {
                const fx = makeCleanTelemetryFixture(targetOs, presetId, `f2-${targetOs}-${round}`);
                const minRuntimeChrome = CAMOUFOX_COHERENCE_CONSTANTS.browserChromeHeightRange[0];
                fx.screen.innerHeight = fx.screen.outerHeight - rng.int(0, minRuntimeChrome - 1);
                const res = evaluatePlatformCoherence(fx, targetOs);
                const check = res.checks.find((c) => c.name === 'screen-media-query-parity');
                assert.equal(
                    check?.passed,
                    false,
                    `${ctx} Fault 2 (chrome ${fx.screen.outerHeight - fx.screen.innerHeight}px < ${minRuntimeChrome}px) was NOT detected!`
                );
            }

            // Fault 3: Live telemetry.webgpu.adapterInfo cross-vendor/cross-gen leak masked behind clean hardwareProfile
            {
                const fx = makeCleanTelemetryFixture(targetOs, presetId, `f3-${targetOs}-${round}`);
                const leakedAdapter =
                    targetOs === 'mac'
                        ? { vendor: 'nvidia', architecture: 'ada-lovelace' }
                        : targetOs === 'win'
                          ? { vendor: 'apple', architecture: 'metal-3' }
                          : { vendor: 'intel', architecture: 'gen-12lp' };
                // hardwareProfile.webgpuAdapterInfo & webgl.GPUAdapterInfo stay CLEAN; only live webgpu.adapterInfo leaks
                fx.webgpu.adapterInfo = leakedAdapter;
                const skuRes = validateHardwareModelSpec(fx, targetOs);
                assert.equal(skuRes.passed, false, `${ctx} Fault 3 (live webgpu cross-vendor leak) missed by validateHardwareModelSpec!`);
                const auditRes = evaluatePlatformCoherence(fx, targetOs);
                const skuCheck = auditRes.checks.find((c) => c.name === 'exact-hardware-sku-model-coherence');
                assert.equal(skuCheck?.passed, false, `${ctx} Fault 3 missed by evaluatePlatformCoherence!`);
            }

            // Fault 4: Cross-OS UCRT vs libm / tampered IEEE-754 mathPrecision.hex swap (with bit-matching numeric values)
            {
                const fx = makeCleanTelemetryFixture(targetOs, presetId, `f4-${targetOs}-${round}`);
                const sigEntries = Object.entries(CAMOUFOX_COHERENCE_CONSTANTS.mathPrecisionSignatures || {});
                const otherOses = ['win', 'mac', 'lin'].filter((o) => o !== targetOs);
                const disjointCandidates = [];
                for (const [probeKey, perOs] of sigEntries) {
                    const allowed = new Set(perOs?.[targetOs] || []);
                    for (const otherOs of otherOses) {
                        for (const hex of perOs?.[otherOs] || []) {
                            if (!allowed.has(hex)) {
                                disjointCandidates.push({ probeKey, hex });
                            }
                        }
                    }
                }
                let chosenKey;
                let swappedHex;
                if (disjointCandidates.length > 0) {
                    const picked = rng.pick(disjointCandidates);
                    chosenKey = picked.probeKey;
                    swappedHex = picked.hex;
                } else {
                    chosenKey = 'sin1e6';
                    const baseHex = fx.mathPrecision.hex[chosenKey];
                    const flipped = (BigInt(baseHex) ^ 0x10n).toString(16).padStart(16, '0');
                    swappedHex = `0x${flipped}`;
                }
                const swappedNum = hexToFloat64(swappedHex);
                fx.mathPrecision[chosenKey] = swappedNum;
                fx.mathPrecision.hex[chosenKey] = swappedHex;
                fx.worker.math[chosenKey] = swappedNum;
                const res = evaluatePlatformCoherence(fx, targetOs);
                const check = res.checks.find((c) => c.name === 'graphics-audio-math-integrity');
                assert.equal(
                    check?.passed,
                    false,
                    `${ctx} Fault 4 (math swap ${chosenKey}=${swappedHex}) was NOT detected!`
                );
            }

            // Fault 7: Non-deterministic Canvas readback when canvasNoise: false (even when WebGPU is unavailable!)
            {
                const fx = makeCleanTelemetryFixture(targetOs, presetId, `f7-${targetOs}-${round}`);
                fx.webgpu.available = false; // ensure old silent WebGPU-blocked bypass stays dead
                if (rng.bool()) {
                    fx.canvas2d.deterministicReadback = false;
                } else {
                    fx.webgl.readPixelsDeterministic = false;
                }
                const res = evaluatePlatformCoherence(fx, targetOs, { canvasNoise: false });
                const check = res.checks.find((c) => c.name === 'graphics-audio-math-integrity');
                assert.equal(check?.passed, false, `${ctx} Fault 7 (non-deterministic canvas with canvasNoise=false) was NOT detected!`);

                // Control: explicit canvasNoise: true waives deterministic readback check
                const noiseRes = evaluatePlatformCoherence(fx, targetOs, { canvasNoise: true });
                const noiseCheck = noiseRes.checks.find((c) => c.name === 'graphics-audio-math-integrity');
                assert.equal(noiseCheck?.passed, true, `${ctx} Explicit canvasNoise=true should not false-positive on randomized readback`);
            }

            // Fault 6 (Win / Lin): Non-English Win/Lin with en-US voice isDefault: true
            if (targetOs === 'win' || targetOs === 'lin') {
                const fx = makeCleanTelemetryFixture(targetOs, presetId, `f6-${targetOs}-${round}`, {
                    language: nonEnLang
                });
                const enVoice = fx.speechVoices.find((v) => /^en/i.test(String(v.lang || ''))) || {
                    name: targetOs === 'win' ? 'Microsoft David Desktop - English (United States)' : 'English (America)',
                    lang: 'en-US',
                    voiceURI: targetOs === 'win' ? 'urn:moz-tts:sapi:Microsoft David?en-US' : 'urn:moz-tts:speechd:English%20(America)?en',
                    isDefault: true
                };
                enVoice.isDefault = true;
                enVoice.default = true;
                if (!fx.speechVoices.includes(enVoice)) fx.speechVoices.push(enVoice);
                const res = evaluatePlatformCoherence(fx, targetOs);
                const check = res.checks.find((c) => c.name === 'speech-voices-coherence');
                assert.equal(check?.passed, false, `${ctx} Fault 6 (non-English ${targetOs} with en-US default voice) was NOT detected!`);
            }
        }

        // Fault 3B: Cross-gen Intel WebGPU leak (Gen9 Intel GPU with live gen-12lp WebGPU adapter masked behind clean hw)
        {
            const fx = makeCleanTelemetryFixture('mac', 'mac-mbp13-intel-i5-iris655', `f3b-intel-gen-${round}`);
            fx.webgpu.adapterInfo = { vendor: 'intel', architecture: 'gen-12lp' };
            const skuRes = validateHardwareModelSpec(fx, 'mac');
            assert.equal(skuRes.passed, false, `Round ${round}: Legacy Gen9 Intel GPU with live gen-12lp WebGPU leak MUST fail`);
        }

        // Fault 5: Win10 scrollbarWidth: 0 without Win11 marker fonts
        {
            const fx = makeCleanTelemetryFixture('win', 'win-dell-xps16-9640-rtx4070-32g', `f5-win10-${round}`);
            const win11Set = new Set(CAMOUFOX_COHERENCE_CONSTANTS.windows11MarkerFonts.map((f) => f.toLowerCase()));
            fx.fonts = fx.fonts.filter((f) => !win11Set.has(String(f).toLowerCase()));
            fx.screen.scrollbarWidth = 0;
            const res = evaluatePlatformCoherence(fx, 'win');
            const check = res.checks.find((c) => c.name === 'screen-media-query-parity');
            assert.equal(check?.passed, false, `Round ${round}: Fault 5 (Win10 0px scrollbar without Win11 fonts) was NOT detected!`);
        }
    }
});

test(`Chaos Suite 3B (seed=${CHAOS_SEED}): Clean cross-OS edge fixtures produce 0 false positives`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x66fc0406);

    // 1. Non-English macOS with Samantha default + metadata-less "Apple M1, or similar" across ALL valid Apple Silicon core counts
    const nonEnglishMacLocales = ['ja-JP', 'zh-CN', 'de-DE', 'vi-VN', 'th-TH', 'fr-FR'];
    for (const cores of [8, 10, 11, 12, 14, 16, 20, 24, 28, 32]) {
        const lang = rng.pick(nonEnglishMacLocales);
        const fx = makeCleanTelemetryFixture('mac', 'mac-mbp14-m4-pro-14c-48g', `edge-mac-${cores}`, {
            language: lang
        });
        delete fx.hardwareProfile;
        fx.navigator.hardwareConcurrency = cores;
        fx.worker.hardwareConcurrency = cores;
        fx.iframeParity.hardwareConcurrency = cores;
        fx.webgl.unmaskedVendor = 'Apple';
        fx.webgl.unmaskedRenderer = 'Apple M1, or similar';
        fx.webgl.maxTextureSize = rng.pick([8192, 16384]);
        fx.webgl.maxCubeMapTextureSize = rng.pick([4096, 8192, 16384]);
        fx.webgl.maxViewportDims = rng.pick([[16384, 8192], [16384, 16384]]);
        delete fx.webgl.GPUAdapterInfo;
        fx.webgpu = { available: false, requestAdapterNative: true, adapterInfo: null };
        fx.speechVoices = [
            { name: 'Samantha', lang: 'en-US', voiceURI: 'urn:moz-tts:osx:com.apple.speech.synthesis.voice.samantha', default: true, isDefault: true, localService: true },
            { name: 'Kyoko', lang: 'ja-JP', voiceURI: 'urn:moz-tts:osx:com.apple.voice.compact.ja-JP.Kyoko', default: false, isDefault: false, localService: true }
        ];

        const skuRes = validateHardwareModelSpec(fx, 'mac');
        assert.equal(skuRes.passed, true, `Metadata-less Apple M1, or similar (${cores}c) false positive: ${JSON.stringify(skuRes.issues)}`);
        const auditRes = evaluatePlatformCoherence(fx, 'mac');
        const failed = auditRes.checks.filter((c) => !c.passed);
        assert.equal(failed.length, 0, `Non-English macOS (${lang}, ${cores}c) false positive: ${JSON.stringify(failed)}`);
    }

    // 2. Ubuntu Linux "5.0 (X11; Ubuntu)" + Intel(R) HD Graphics, or similar (tex=4096, vp=[8192, 8192]) & Radeon HD 3200
    for (const [vendor, renderer] of [
        ['Intel', 'Intel(R) HD Graphics, or similar'],
        ['AMD', 'Radeon HD 3200 Graphics, or similar']
    ]) {
        const fx = makeCleanTelemetryFixture('lin', 'lin-laptop-i5-8250u-uhd620-16g', `edge-ubuntu-${vendor}`);
        delete fx.hardwareProfile;
        fx.navigator.userAgent = 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0';
        fx.navigator.appVersion = '5.0 (X11; Ubuntu)';
        fx.worker.userAgent = fx.navigator.userAgent;
        fx.iframeParity.userAgent = fx.navigator.userAgent;
        fx.iframeParity.appVersion = fx.navigator.appVersion;
        fx.webgl.unmaskedVendor = vendor;
        fx.webgl.unmaskedRenderer = renderer;
        fx.webgl.maxTextureSize = 4096;
        fx.webgl.maxCubeMapTextureSize = 4096;
        fx.webgl.maxRenderbufferSize = 4096;
        fx.webgl.maxViewportDims = [8192, 8192];
        delete fx.webgl.GPUAdapterInfo;
        fx.webgpu = { available: false, requestAdapterNative: true, adapterInfo: null };
        fx.speechVoices = OS_SPEECH_VOICES_CATALOG.linux.slice(0, 4).map((v) => ({
            ...v,
            default: false,
            isDefault: false,
            localService: false
        }));

        const skuRes = validateHardwareModelSpec(fx, 'lin');
        assert.equal(skuRes.passed, true, `Ubuntu Linux ${renderer} (tex=4096) false positive: ${JSON.stringify(skuRes.issues)}`);
        const auditRes = evaluatePlatformCoherence(fx, 'lin');
        const failed = auditRes.checks.filter((c) => !c.passed);
        assert.equal(failed.length, 0, `Ubuntu Linux ${renderer} false positive: ${JSON.stringify(failed)}`);
    }

    // 3. Win11 with 0px overlay scrollbar + Liberation Sans
    {
        const fx = makeCleanTelemetryFixture('win', 'win-dell-xps16-9640-rtx4070-32g', 'edge-win11-overlay');
        fx.fonts = [...OS_FONT_CATALOG.windows, 'Liberation Sans'];
        fx.screen.scrollbarWidth = 0;
        fx.speechVoices = OS_SPEECH_VOICES_CATALOG.windows.slice(0, 4).map((v) => ({
            ...v,
            default: false,
            isDefault: false,
            localService: true
        }));
        const auditRes = evaluatePlatformCoherence(fx, 'win');
        const failed = auditRes.checks.filter((c) => !c.passed);
        assert.equal(failed.length, 0, `Win11 0px overlay scrollbar + Liberation Sans false positive: ${JSON.stringify(failed)}`);
    }
});

// ---------------------------------------------------------------------------
// Chaos Suite 4: Live Headless Multi-OS Smoke on tp5 (gated by CAMOUFOX_CHAOS_LIVE=1)
// ---------------------------------------------------------------------------
test(
    `Chaos Suite 4 (Live Headless Multi-OS Smoke on tp5, seed=${CHAOS_SEED}): real headless Camoufox across windows, macos, and linux`,
    {
        skip:
            process.env.CAMOUFOX_CHAOS_LIVE !== '1'
                ? 'Set CAMOUFOX_CHAOS_LIVE=1 on tp5 to execute live headless multi-OS Camoufox chaos smoke'
                : false,
        timeout: 180_000
    },
    async () => {
        const rng = createRng(CHAOS_SEED ^ 0x770e1507);
        const { Camoufox } = await import('camoufox');

        // Local loopback HTTP fixture so Blob Workers, WebGL, Canvas, matchMedia & Storage work offline
        const server = http.createServer((_req, res) => {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end('<!doctype html><html><head><meta charset="utf-8"><title>Camoufox Chaos Smoke</title></head><body><h1>ok</h1></body></html>');
        });
        await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
        const { port } = server.address();
        const smokeUrl = `http://127.0.0.1:${port}/`;

        const targetOses = ['windows', 'macos', 'linux'];
        try {
            for (const targetOs of targetOses) {
                const pool = listUsableDevicePresets({ os: targetOs, forRandomPool: true });
                assert.ok(pool.length > 0, `No eligible presets for live smoke OS=${targetOs}`);
                const preset = rng.pick(pool);
                const spec = buildCoherentLaunchSpec({
                    preset,
                    hostPlatform: process.platform,
                    headless: true,
                    cloudMode: false,
                    locale: ['en-US', 'en'],
                    timezone: 'America/New_York'
                });

                let browser = null;
                let context = null;
                let page = null;
                try {
                    const { result: launched, error: launchErr, warnings } = await recordWarnings(async () =>
                        Camoufox({
                            os: spec.os,
                            webgl_config: spec.webgl_config,
                            cpu: spec.cpu,
                            locale: spec.locale,
                            config: spec.config,
                            firefox_user_prefs: spec.firefox_user_prefs,
                            canvas_noise: spec.canvas_noise,
                            headless: process.platform === 'linux' ? 'virtual' : true,
                            exclude_addons: ['UBO'],
                            i_know_what_im_doing: true
                        })
                    );
                    assert.equal(
                        launchErr,
                        undefined,
                        `Live Camoufox launch failed for ${preset.presetId}: ${launchErr?.message}`
                    );
                    const leakWarnings = getLeakWarnings(warnings);
                    assert.equal(
                        leakWarnings.length,
                        0,
                        `Live Camoufox emitted LeakWarnings for ${preset.presetId}: ${JSON.stringify(leakWarnings)}`
                    );
                    browser = launched;

                    if (typeof browser.newContext === 'function') {
                        context = await browser.newContext();
                        page = await context.newPage();
                    } else {
                        page = await browser.newPage();
                    }
                    await page.goto(smokeUrl, { waitUntil: 'domcontentloaded', timeout: 30_000 });

                    const telemetry = await collectBrowserFingerprint(page);
                    const skuRes = validateHardwareModelSpec(telemetry, spec.shortOs);
                    assert.equal(
                        skuRes.passed,
                        true,
                        `Live ${preset.presetId} (${targetOs}) validateHardwareModelSpec failed: ${JSON.stringify(skuRes.issues)}`
                    );

                    const audit = evaluatePlatformCoherence(telemetry, spec.shortOs, {
                        canvasNoise: spec.canvas_noise
                    });
                    const criticalFailures = audit.checks.filter((c) => c.status !== 'not-tested' && !c.passed);
                    assert.equal(
                        criticalFailures.length,
                        0,
                        `Live ${preset.presetId} (${targetOs}) coherence audit failed: ${JSON.stringify(criticalFailures)}`
                    );

                    // Direct live geometry & DPR parity assertions
                    assert.equal(
                        telemetry.screen.mediaQueries.dprResolutionMatches,
                        true,
                        `Live ${preset.presetId}: window.devicePixelRatio (${telemetry.screen.devicePixelRatio}) !== matchMedia(resolution)`
                    );
                    assert.ok(
                        telemetry.screen.outerWidth <= telemetry.screen.availWidth,
                        `Live ${preset.presetId}: outerWidth ${telemetry.screen.outerWidth} > availWidth ${telemetry.screen.availWidth}`
                    );
                    assert.ok(
                        telemetry.screen.outerHeight <= telemetry.screen.availHeight,
                        `Live ${preset.presetId}: outerHeight ${telemetry.screen.outerHeight} > availHeight ${telemetry.screen.availHeight}`
                    );
                    const minRuntimeChrome = CAMOUFOX_COHERENCE_CONSTANTS.browserChromeHeightRange[0];
                    assert.ok(
                        telemetry.screen.outerHeight - telemetry.screen.innerHeight >= minRuntimeChrome,
                        `Live ${preset.presetId}: outerHeight-innerHeight (${telemetry.screen.outerHeight - telemetry.screen.innerHeight}) < ${minRuntimeChrome}px`
                    );
                } finally {
                    try { if (page) await page.close(); } catch {}
                    try { if (context) await context.close(); } catch {}
                    try { if (browser) await browser.close(); } catch {}
                }
            }
        } finally {
            await new Promise((resolve) => server.close(resolve));
        }
    }
);
