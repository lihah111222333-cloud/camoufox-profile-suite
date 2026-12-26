import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as camouUtils from 'camoufox/dist/utils.js';
import * as camouCoherence from 'camoufox/dist/coherence.js';
import { handleLocales } from 'camoufox/dist/locales.js';
import { parsePyJson } from 'camoufox/dist/pycompat.js';
import { recordWarnings } from 'camoufox/dist/warnings.js';

import {
    SDK_LAUNCHER_CONSTANTS,
    BROWSER_CHROME_HEIGHT,
    getInstalledCamoufoxMajorVersion,
    normalizeShortOs,
    resolveCanonicalWebglDonor,
    resolveEffectiveHardwareSpec,
    resolveDefaultCanvasNoise,
    buildCoherentBfpGeometry,
    buildCoherentLaunchSpec,
    selectHostAffinityPresetPool,
    validateFinalCamouConfig,
    assertCoherentCamouConfig
} from '../src/camoufox/launch-profile-builder.js';
import {
    USABLE_DEVICE_PRESET_CATALOG,
    EXPERIMENTAL_UNSUPPORTED_PRESETS,
    resolveDeterministicDeviceProfile
} from '../src/camoufox/device-presets.js';
import { validateHardwareModelSpec } from '../src/camoufox/hardware-models.js';
import {
    CAMOUFOX_COHERENCE_CONSTANTS,
    evaluatePlatformCoherence
} from '../src/camoufox/coherence-auditor.js';
import {
    COUNTRY_MATRIX,
    SUPPORTED_COUNTRIES,
    buildEnvSlice,
    normalizeLocaleList,
    resolveDefaultHeadless
} from '../farm/core/env-matrix.js';
import {
    PROXY_HARDENING_PREFS,
    normalizeCamoufoxProxy,
    mergeProxyHardeningPrefs,
    syncReusedProfileGeoMetadata
} from '../farm/core/account-profile.mjs';
import {
    buildCamoufoxLaunchOptions as buildNetdLaunchOptions,
    normalizeProxyOption,
    pinUiLanguage
} from '../farm/scripts/netd-batch-gmail.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function extractFinalConfig(builtLaunchOpts) {
    const rawBlob = camouUtils.camouConfigBlob(builtLaunchOpts);
    assert.ok(rawBlob && typeof rawBlob === 'string', 'camoufox launchOptions must emit CAMOU_CONFIG blob');
    return parsePyJson(rawBlob);
}

async function captureLeakWarnings(fn) {
    const { result, error, warnings } = await recordWarnings(fn);
    if (error) throw error;
    const leakWarnings = (warnings || []).filter((w) => w?.category === 'LeakWarning');
    return { result, warnings: leakWarnings };
}

test('Phase 3 Contract 1: Full-catalog SDK coherence gate across ALL usable presets, overrides, cloudMode, and headless tp5 Linux', async () => {
    assert.ok(USABLE_DEVICE_PRESET_CATALOG.length >= 25, 'Expected full usable preset catalog');
    assert.equal(
        USABLE_DEVICE_PRESET_CATALOG.some((p) => p.presetId === 'win-snapdragon-x-elite-12c-32g'),
        false,
        'Unsupported Snapdragon Windows ARM preset must NOT be in USABLE_DEVICE_PRESET_CATALOG'
    );
    assert.ok(
        EXPERIMENTAL_UNSUPPORTED_PRESETS.some((p) => p.presetId === 'win-snapdragon-x-elite-12c-32g'),
        'Snapdragon preset must be isolated in EXPERIMENTAL_UNSUPPORTED_PRESETS'
    );
    const major = getInstalledCamoufoxMajorVersion();
    assert.ok(Number.isInteger(major) && major >= 146, `Expected valid Camoufox major version, got ${major}`);

    // 1. Every single usable preset in both headed/local and cloudMode + pure headless tp5 Linux
    const modes = [
        { label: 'local-headed', hostPlatform: 'darwin', hostCpuModel: 'Apple M4 Max', headless: false, cloudMode: false },
        { label: 'cloud-xvnc', hostPlatform: 'linux', hostCpuModel: 'AMD EPYC 9654', headless: false, cloudMode: true, maxDisplayWidth: 1440, maxDisplayHeight: 900 },
        { label: 'tp5-headless', hostPlatform: 'linux', hostCpuModel: 'AMD EPYC 9654', headless: true, cloudMode: false }
    ];

    for (const preset of USABLE_DEVICE_PRESET_CATALOG) {
        const shortOs = normalizeShortOs(preset.os);
        for (const mode of modes) {
            const spec = buildCoherentLaunchSpec({
                preset,
                hostPlatform: mode.hostPlatform,
                hostCpuModel: mode.hostCpuModel,
                headless: mode.headless,
                cloudMode: mode.cloudMode,
                maxDisplayWidth: mode.maxDisplayWidth,
                maxDisplayHeight: mode.maxDisplayHeight,
                locale: ['en-US', 'en'],
                timezone: 'America/New_York'
            });

            // Verify tp5 headless and cloudMode invariants
            if (mode.headless || mode.cloudMode) {
                assert.equal(
                    spec.canvas_noise,
                    true,
                    `${preset.presetId} (${mode.label}): canvas_noise must default to true`
                );
                assert.equal(
                    spec.firefox_user_prefs['gfx.blacklist.webgpu'],
                    4,
                    `${preset.presetId} (${mode.label}): WebGPU must be blocked (4)`
                );
            }

            const { result: built, warnings } = await captureLeakWarnings(() =>
                camouUtils.launchOptions({
                    os: spec.os,
                    webgl_config: spec.webgl_config,
                    cpu: spec.cpu,
                    locale: spec.locale,
                    config: spec.config,
                    firefox_user_prefs: spec.firefox_user_prefs,
                    canvas_noise: spec.canvas_noise,
                    i_know_what_im_doing: true,
                    headless: true
                })
            );

            assert.equal(
                warnings.length,
                0,
                `${preset.presetId} (${mode.label}) emitted LeakWarnings: ${JSON.stringify(warnings)}`
            );

            const finalCfg = extractFinalConfig(built);
            const sdkViolations = camouCoherence.validate(finalCfg, shortOs);
            assert.deepEqual(
                sdkViolations,
                [],
                `${preset.presetId} (${mode.label}) failed camoufox coherence.validate: ${JSON.stringify(sdkViolations)}`
            );

            const gateRes = validateFinalCamouConfig(finalCfg, shortOs, {
                firefoxUserPrefs: spec.firefox_user_prefs
            });
            assert.equal(
                gateRes.ok,
                true,
                `${preset.presetId} (${mode.label}) failed validateFinalCamouConfig: ${JSON.stringify(gateRes.violations)}`
            );

            // Explicit geometry & DPR parity invariants
            assert.equal(finalCfg['screen.availTop'], 0);
            assert.equal(finalCfg['screen.availLeft'], 0);
            assert.ok(finalCfg['window.outerWidth'] <= finalCfg['screen.availWidth']);
            assert.ok(finalCfg['window.outerHeight'] <= finalCfg['screen.availHeight']);
            assert.ok(finalCfg['window.outerHeight'] - finalCfg['window.innerHeight'] >= BROWSER_CHROME_HEIGHT);

            const devPx = Number(spec.firefox_user_prefs['layout.css.devPixelsPerPx']);
            assert.equal(
                Number(finalCfg['window.devicePixelRatio']),
                devPx,
                `${preset.presetId} (${mode.label}): DPR must equal layout.css.devPixelsPerPx`
            );
            if (mode.cloudMode) {
                assert.equal(devPx, 1);
                assert.ok(finalCfg['window.outerWidth'] <= 1440);
                assert.ok(finalCfg['window.outerHeight'] <= 900);
            }
        }
    }

    // 2. Representative overrides.{gpu, cores, screen, canvas}
    const winNvidia = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'win-dell-xps16-9640-rtx4070-32g');
    const winAmd = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows' && /AMD|Ryzen/i.test(p.cpuModel || ''));
    const macApple = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp14-m3-pro-12c-18g');
    const macIntel = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'macos' && p.architecture === 'x86');
    assert.ok(winNvidia && winAmd && macApple && macIntel);

    const overrideCases = [
        {
            label: 'win-gpu-swap-amd-to-nvidia',
            preset: winAmd,
            overrides: { gpu: winNvidia, cores: 16, screen: { width: 2560, height: 1440, devicePixelRatio: 1 }, canvas: 'noise' }
        },
        {
            label: 'win-intel-cores-override',
            preset: winNvidia,
            overrides: { cores: 14, screen: { width: 1920, height: 1080, devicePixelRatio: 1.25 }, canvas: 'real' }
        },
        {
            label: 'mac-apple-silicon-16c-override',
            preset: macApple,
            overrides: { cores: 16, canvas: 'real' }
        }
    ];

    for (const oc of overrideCases) {
        const spec = buildCoherentLaunchSpec({
            preset: oc.preset,
            overrides: oc.overrides,
            headless: true,
            hostPlatform: 'linux',
            locale: ['en-US', 'en']
        });
        const built = await camouUtils.launchOptions({
            os: spec.os,
            webgl_config: spec.webgl_config,
            cpu: spec.cpu,
            locale: spec.locale,
            config: spec.config,
            firefox_user_prefs: spec.firefox_user_prefs,
            canvas_noise: spec.canvas_noise,
            i_know_what_im_doing: true,
            headless: true
        });
        const finalCfg = extractFinalConfig(built);
        assert.deepEqual(camouCoherence.validate(finalCfg, spec.shortOs), [], `Override case ${oc.label} failed`);
        assert.equal(spec.canvas_noise, oc.overrides.canvas === 'noise');
    }

    // Fail-closed negative checks for impossible hardware overrides
    assert.throws(
        () => resolveCanonicalWebglDonor(EXPERIMENTAL_UNSUPPORTED_PRESETS[0], 'windows'),
        /unsupported|Qualcomm|ARM/i
    );
    assert.throws(
        () => resolveEffectiveHardwareSpec(winAmd, { cores: 14 }, 'windows'),
        /Intel-only/i
    );
    assert.throws(
        () => resolveEffectiveHardwareSpec(macIntel, { gpu: macApple }, 'macos'),
        /Incompatible macOS hardware override/i
    );
    assert.throws(
        () =>
            assertCoherentCamouConfig(
                {
                    'screen.width': 1440,
                    'screen.height': 900,
                    'screen.availWidth': 1440,
                    'screen.availHeight': 824,
                    'window.outerWidth': 1440,
                    'window.outerHeight': 824,
                    'window.innerWidth': 1440,
                    'window.innerHeight': 800,
                    'window.devicePixelRatio': 2
                },
                'mac',
                { devPixelsPerPx: '1.0' }
            ),
        (err) => err?.code === 'CAMOUFOX_COHERENCE_VIOLATION' && Array.isArray(err.violations) && err.violations.length >= 2
    );
});

test('Phase 3 Contract 2: Local headed host-architecture affinity vs tp5 headless/cloudMode full cross-OS pool', () => {
    // 1. macOS arm64 M4 Max local headed -> prefers M3-M5 Apple Silicon, excludes Intel Mac & 24c studio & Snapdragon
    const m4Pool = selectHostAffinityPresetPool(USABLE_DEVICE_PRESET_CATALOG, {
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostArch: 'arm64',
        hostCpuModel: 'Apple M4 Max',
        headless: false,
        cloudMode: false
    });
    assert.ok(m4Pool.length > 0);
    assert.ok(m4Pool.every((p) => p.architecture === 'arm' && /\bApple\s+M[345]\b/i.test(p.cpuModel || '')));
    assert.equal(m4Pool.some((p) => p.presetId === 'mac-studio-m2-ultra-24c-128g'), false);

    // 2. macOS arm64 M1 local headed -> prefers M1/M2 Apple Silicon
    const m1Pool = selectHostAffinityPresetPool(USABLE_DEVICE_PRESET_CATALOG, {
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostArch: 'arm64',
        hostCpuModel: 'Apple M1',
        headless: false,
        cloudMode: false
    });
    assert.ok(m1Pool.length > 0);
    assert.ok(m1Pool.every((p) => p.architecture === 'arm' && /\bApple\s+M[12]\b/i.test(p.cpuModel || '')));

    // 3. Linux x64 AMD host in local headed mode -> prefers AMD x86_64 presets
    const linuxAmdPool = selectHostAffinityPresetPool(USABLE_DEVICE_PRESET_CATALOG, {
        targetOs: 'linux',
        hostPlatform: 'linux',
        hostArch: 'x64',
        hostCpuModel: 'AMD Ryzen 7 7840U',
        headless: false,
        cloudMode: false
    });
    assert.ok(linuxAmdPool.length > 0);
    assert.ok(linuxAmdPool.every((p) => p.architecture === 'x86' && /\b(AMD|Ryzen)\b/i.test(p.cpuModel || '')));

    // 4. tp5 headless / cloudMode keeps the FULL eligible cross-OS/cross-device pool (no host restriction)
    const eligibleAll = USABLE_DEVICE_PRESET_CATALOG.filter(
        (p) => p.supportedByCamoufox !== false && p.excludeFromRandomPool !== true
    );
    const tp5HeadlessPool = selectHostAffinityPresetPool(USABLE_DEVICE_PRESET_CATALOG, {
        hostPlatform: 'linux',
        hostArch: 'x64',
        hostCpuModel: 'AMD EPYC 9654',
        headless: true,
        cloudMode: false
    });
    assert.equal(tp5HeadlessPool.length, eligibleAll.length);
    assert.ok(tp5HeadlessPool.some((p) => p.os === 'macos' && p.architecture === 'arm'));
    assert.ok(tp5HeadlessPool.some((p) => p.os === 'windows'));
    assert.ok(tp5HeadlessPool.some((p) => p.os === 'linux'));

    // 5. Option A canvas_noise defaults on tp5 headless vs local headed Mac
    assert.equal(
        resolveDefaultCanvasNoise({
            targetOs: 'linux',
            hostPlatform: 'linux',
            headless: true,
            webglDonor: ['Intel', 'Intel(R) HD Graphics 400, or similar']
        }),
        true,
        'tp5 Linux headless targeting Linux must still default canvas_noise=true (avoid llvmpipe hash leak)'
    );
    assert.equal(
        resolveDefaultCanvasNoise({
            targetOs: 'macos',
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M4 Max',
            headless: false,
            cloudMode: false,
            webglDonor: ['Apple', 'Apple M1, or similar']
        }),
        true,
        'Local headed Apple Silicon Mac targeting Apple Silicon Mac must default canvas_noise=true (deterministic CanvasRandomization FPP prevents cross-profile Canvas 2D clustering)'
    );
    assert.equal(
        resolveDefaultCanvasNoise({
            targetOs: 'macos',
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M4 Max',
            headless: false,
            cloudMode: false,
            webglDonor: ['Apple', 'Apple M1, or similar'],
            explicitCanvasMode: 'real'
        }),
        false,
        'Explicit canvas real opt-out must still disable canvas_noise on Apple Silicon'
    );
});

test('Phase 3 Contract 3: State-isolation sentinel confirms running server-fp-fixes.test.mjs never touches real Studio state under HOME', () => {
    const fakeHome = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-sentinel-home-'));
    const realStyleStateDir = path.join(fakeHome, '.local', 'state', 'gmail-account-creator');
    fs.mkdirSync(realStyleStateDir, { recursive: true, mode: 0o700 });
    const sentinelPath = path.join(realStyleStateDir, 'desktop-state.json');
    const sentinelPayload = JSON.stringify({ sentinel: 'DO_NOT_TOUCH', profiles: [], trash: [] }) + '\n';
    fs.writeFileSync(sentinelPath, sentinelPayload, 'utf8');

    try {
        const childEnv = { ...process.env, HOME: fakeHome };
        delete childEnv.GMAIL_CREATOR_STATE_DIR;
        delete childEnv.CAMOUFOX_STORAGE_DIR;
        delete childEnv.CAMOUFOX_PROFILES_DIR;
        delete childEnv.XDG_STATE_HOME;

        const run = spawnSync(
            process.execPath,
            ['--test', path.join(REPO_ROOT, 'tests', 'server-fp-fixes.test.mjs')],
            {
                cwd: REPO_ROOT,
                env: childEnv,
                encoding: 'utf8',
                timeout: 120_000
            }
        );
        assert.equal(
            run.status,
            0,
            `server-fp-fixes.test.mjs failed under fake HOME (exit ${run.status}):\n${run.stdout}\n${run.stderr}`
        );
        const afterBytes = fs.readFileSync(sentinelPath, 'utf8');
        assert.equal(
            afterBytes,
            sentinelPayload,
            'Running server-fp-fixes.test.mjs mutated the sentinel Studio state file under HOME!'
        );
    } finally {
        fs.rmSync(fakeHome, { recursive: true, force: true });
    }
});

test('Phase 3 Contract 4: Metadata-less live-telemetry regression (0 false positives + 3 closed false negatives + Rule O)', () => {
    // 1. Metadata-less Apple Silicon across all valid SDK core counts (with "Apple M1, or similar" bucket and hardwareProfile: null)
    const macAppleProfile = resolveDeterministicDeviceProfile('meta-less-m3pro', {
        os: 'macos',
        presetId: 'mac-mbp14-m3-pro-12c-18g'
    });
    for (const cores of [8, 10, 12, 14, 16, 24]) {
        const tel = structuredClone(macAppleProfile.telemetry);
        tel.hardwareProfile = null;
        tel.navigator.hardwareConcurrency = cores;
        tel.webgl.unmaskedVendor = 'Apple';
        tel.webgl.unmaskedRenderer = 'Apple M1, or similar';
        // Non-English macOS with Samantha as default voice must NOT false-positive
        tel.navigator.language = 'ja-JP';
        tel.navigator.languages = ['ja-JP', 'ja', 'en'];
        tel.intl.locale = 'ja-JP';
        if (tel.worker) {
            tel.worker.hardwareConcurrency = cores;
            tel.worker.language = 'ja-JP';
            tel.worker.languages = ['ja-JP', 'ja', 'en'];
        }
        if (tel.iframeParity) {
            tel.iframeParity.hardwareConcurrency = cores;
            tel.iframeParity.language = 'ja-JP';
            tel.iframeParity.languages = ['ja-JP', 'ja', 'en'];
        }
        tel.speechVoices = [
            { name: 'Kyoko', lang: 'ja-JP', voiceURI: 'urn:moz-tts:osx:com.apple.voice.compact.ja-JP.Kyoko', default: false },
            { name: 'Samantha', lang: 'en-US', voiceURI: 'urn:moz-tts:osx:com.apple.voice.compact.en-US.Samantha', default: true }
        ];
        // Valid real fpgen macOS WebGL limits
        tel.webgl.parameters = {
            ...(tel.webgl.parameters || {}),
            MAX_TEXTURE_SIZE: 8192,
            MAX_CUBE_MAP_TEXTURE_SIZE: 4096,
            MAX_VIEWPORT_DIMS: [16384, 8192]
        };

        const hwRes = validateHardwareModelSpec(tel);
        assert.equal(
            hwRes.passed,
            true,
            `Metadata-less Apple Silicon ${cores}c failed validateHardwareModelSpec: ${JSON.stringify(hwRes.violations)}`
        );
        const cohRes = evaluatePlatformCoherence(tel, 'macos');
        assert.equal(
            cohRes.passed,
            true,
            `Metadata-less Apple Silicon ${cores}c failed evaluatePlatformCoherence: ${JSON.stringify(cohRes.checks.filter((c) => !c.passed))}`
        );
    }

    // 2. Metadata-less Intel Mac
    const intelMacPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'macos' && p.architecture === 'x86');
    assert.ok(intelMacPreset);
    const intelMacProfile = resolveDeterministicDeviceProfile('meta-less-intel-mac', {
        os: 'macos',
        presetId: intelMacPreset.presetId
    });
    const intelMacTel = structuredClone(intelMacProfile.telemetry);
    intelMacTel.hardwareProfile = null;
    const intelMacHw = validateHardwareModelSpec(intelMacTel);
    assert.equal(intelMacHw.passed, true, `Intel Mac metadata-less failed: ${JSON.stringify(intelMacHw.issues)}`);
    assert.equal(evaluatePlatformCoherence(intelMacTel, 'macos').passed, true);

    // 3. Metadata-less Windows 11 (0px overlay scrollbar + Liberation Sans + 0 default speech voices)
    const winProfile = resolveDeterministicDeviceProfile('meta-less-win11', {
        os: 'windows',
        presetId: 'win-dell-xps16-9640-rtx4070-32g'
    });
    const winTel = structuredClone(winProfile.telemetry);
    winTel.hardwareProfile = null;
    winTel.screen.scrollbarWidth = 0;
    winTel.fonts = [...new Set([...(winTel.fonts || []), 'Segoe UI Variable', 'Liberation Sans'])];
    winTel.speechVoices = [
        { name: 'Microsoft David', lang: 'en-US', voiceURI: 'urn:moz-tts:sapi:Microsoft David', default: false }
    ];
    assert.equal(validateHardwareModelSpec(winTel).passed, true);
    assert.equal(
        evaluatePlatformCoherence(winTel, 'windows').passed,
        true,
        'Win11 0px scrollbar + Liberation Sans + 0 default voices must pass without false positives'
    );

    // 4. Metadata-less Linux (Ubuntu appVersion + valid fpgen WebGL limits + 0 default voices; WebGPU unavailable on Linux Firefox)
    const linIntelPreset = USABLE_DEVICE_PRESET_CATALOG.find(
        (p) => p.os === 'linux' && /Intel/i.test(p.cpuModel || '')
    );
    assert.ok(linIntelPreset);
    const linProfile = resolveDeterministicDeviceProfile('meta-less-linux', {
        os: 'linux',
        presetId: linIntelPreset.presetId
    });
    const linTel = structuredClone(linProfile.telemetry);
    linTel.hardwareProfile = null;
    linTel.webgpu = { available: false, requestAdapterNative: true, adapterAvailable: false };
    linTel.navigator.userAgent = linTel.navigator.userAgent.replace('(X11; Linux x86_64;', '(X11; Ubuntu; Linux x86_64;');
    linTel.navigator.appVersion = '5.0 (X11; Ubuntu)';
    if (linTel.worker) {
        linTel.worker.userAgent = linTel.navigator.userAgent;
    }
    if (linTel.iframeParity) {
        linTel.iframeParity.userAgent = linTel.navigator.userAgent;
        linTel.iframeParity.appVersion = '5.0 (X11; Ubuntu)';
    }
    linTel.webgl.unmaskedVendor = 'Intel';
    linTel.webgl.unmaskedRenderer = 'Intel(R) HD Graphics, or similar';
    linTel.webgl.maxTextureSize = 4096;
    linTel.webgl.maxViewportDims = [8192, 8192];
    linTel.speechVoices = [
        { name: 'English (America)', lang: 'en-US', voiceURI: 'urn:moz-tts:speechd:English%20(America)?en-US', default: false }
    ];
    const linHwRes = validateHardwareModelSpec(linTel, 'lin');
    assert.equal(linHwRes.passed, true, `Linux fpgen WebGL limits failed: ${JSON.stringify(linHwRes.issues)}`);
    const linCohRes = evaluatePlatformCoherence(linTel, 'linux');
    assert.equal(
        linCohRes.passed,
        true,
        `Linux Ubuntu appVersion failed: ${JSON.stringify(linCohRes.checks.filter((c) => !c.passed))}`
    );

    // 5. Negative tests: verify ALL closed false negatives ARE caught!
    // (a) outerHeight - innerHeight < 86
    const badChromeTel = structuredClone(winProfile.telemetry);
    badChromeTel.screen.outerHeight = 900;
    badChromeTel.screen.innerHeight = 850; // chrome = 50 < 86
    const badChromeRes = evaluatePlatformCoherence(badChromeTel, 'windows');
    assert.equal(badChromeRes.passed, false, 'Must catch outerHeight - innerHeight < 86');
    assert.equal(badChromeRes.checks.find((c) => c.name === 'screen-media-query-parity').passed, false);

    // (b) outerWidth > availWidth / outerHeight > availHeight
    const badOuterTel = structuredClone(winProfile.telemetry);
    badOuterTel.screen.availHeight = badOuterTel.screen.height - 48;
    badOuterTel.screen.outerHeight = badOuterTel.screen.height; // exceeds availHeight
    const badOuterRes = evaluatePlatformCoherence(badOuterTel, 'windows');
    assert.equal(badOuterRes.passed, false, 'Must catch outerHeight > availHeight');
    assert.equal(badOuterRes.checks.find((c) => c.name === 'screen-media-query-parity').passed, false);

    // (c) Rule O live WebGPU mismatch MUST NOT be masked by clean static hardwareProfile
    const ruleOLeakTel = structuredClone(winProfile.telemetry);
    ruleOLeakTel.webgpu = {
        available: true,
        adapterAvailable: true,
        adapterInfo: {
            vendor: 'apple',
            architecture: 'metal-3',
            device: 'Apple M4 Max',
            description: 'Apple M4 Max'
        }
    };
    const ruleORes = validateHardwareModelSpec(ruleOLeakTel);
    assert.equal(ruleORes.passed, false, 'Rule O must catch live WebGPU vendor/arch leak even when hardwareProfile is clean');

    // (d) UCRT vs libm mathPrecision.hex mismatch (Windows-only UCRT hex on Linux target MUST fail)
    const mathSigs = CAMOUFOX_COHERENCE_CONSTANTS.mathPrecisionSignatures;
    const winOnlyUcrtHex = mathSigs?.powPiNeg100?.win?.find((h) => !mathSigs.powPiNeg100.lin.includes(h));
    assert.ok(winOnlyUcrtHex, 'Expected Windows-only UCRT hex signature in mathPrecisionSignatures.powPiNeg100.win');
    const badMathTel = structuredClone(linTel);
    badMathTel.mathPrecision = {
        ...(badMathTel.mathPrecision || {}),
        hex: {
            ...(badMathTel.mathPrecision?.hex || {}),
            powPiNeg100: winOnlyUcrtHex
        }
    };
    const badMathRes = evaluatePlatformCoherence(badMathTel, 'linux');
    assert.equal(badMathRes.passed, false, 'Check 6 must catch Windows-only UCRT mathPrecision.hex on Linux target');
    assert.equal(badMathRes.checks.find((c) => c.name === 'graphics-audio-math-integrity').passed, false);
});

test('Phase 3 Contract 5: Farm coherence (all 20 countries pass Camoufox handleLocales, socks5h->socks5, proxy hardening prefs, no macOS fonts on Win, no Chromium Accept-Language)', async () => {
    // 1. All 20 countries pass Camoufox handleLocales without throwing InvalidLocale (especially SG!)
    assert.equal(SUPPORTED_COUNTRIES.length, 20);
    assert.ok(COUNTRY_MATRIX.SG.languages.includes('zh-SG'));
    assert.equal(COUNTRY_MATRIX.SG.languages.includes('zh-Hans'), false);
    for (const cc of SUPPORTED_COUNTRIES) {
        const entry = COUNTRY_MATRIX[cc];
        const cfg = {};
        await assert.doesNotReject(
            () => handleLocales(entry.languages, cfg),
            `COUNTRY_MATRIX.${cc}.languages (${JSON.stringify(entry.languages)}) failed Camoufox handleLocales`
        );
        assert.ok(cfg['locale:language'], `${cc} must populate locale:language`);
    }

    // Forced locale normalization
    assert.deepEqual(normalizeLocaleList('en-US'), ['en-US', 'en']);
    const forcedEnv = buildEnvSlice('JP', { locale: 'en-US' });
    assert.equal(forcedEnv.locale, 'en-US');
    assert.equal(forcedEnv.languages[0], 'en-US');

    // Headless auto-default on tp5 Linux without DISPLAY (Xvfb 'virtual' by default; bare true via explicit opt-in)
    assert.equal(resolveDefaultHeadless(undefined, {}, 'linux'), 'virtual');
    assert.equal(resolveDefaultHeadless(undefined, { FARM_HEADLESS_MODE: 'true' }, 'linux'), true);
    assert.equal(resolveDefaultHeadless(undefined, { CAMOUFOX_NO_XVFB: '1' }, 'linux'), true);
    assert.equal(resolveDefaultHeadless(undefined, { DISPLAY: ':0' }, 'linux'), false);
    assert.equal(resolveDefaultHeadless(false, {}, 'linux'), false);
    assert.equal(resolveDefaultHeadless(true, { DISPLAY: ':0' }, 'darwin'), true);

    // 2. socks5h:// -> socks5:// normalization + proxy hardening prefs
    assert.equal(
        normalizeCamoufoxProxy('socks5h://user:pass@1.2.3.4:1080'),
        'socks5://user:pass@1.2.3.4:1080'
    );
    assert.deepEqual(
        normalizeCamoufoxProxy({ server: 'socks5h://1.2.3.4:1080', username: 'u', password: 'p' }),
        { server: 'socks5://1.2.3.4:1080', username: 'u', password: 'p' }
    );
    const mergedPrefsOpts = mergeProxyHardeningPrefs(
        { firefox_user_prefs: { 'custom.pref': 1 } },
        true
    );
    assert.equal(mergedPrefsOpts.firefox_user_prefs['custom.pref'], 1);
    for (const [k, v] of Object.entries(PROXY_HARDENING_PREFS)) {
        assert.equal(mergedPrefsOpts.firefox_user_prefs[k], v);
    }

    // Reused profile geo metadata sync
    const tmpProfilesRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'farm-geo-sync-'));
    try {
        const pid = 'farm-sync-profile-1';
        const profDir = path.join(tmpProfilesRoot, pid);
        fs.mkdirSync(profDir, { recursive: true });
        const metaPath = path.join(profDir, 'profile.json');
        fs.writeFileSync(metaPath, JSON.stringify({ id: pid, timezoneId: 'America/New_York', locale: 'en-US' }));
        const syncRes = await syncReusedProfileGeoMetadata(pid, {
            profilesDir: tmpProfilesRoot,
            timezoneId: 'Asia/Singapore',
            locale: ['en-SG', 'en', 'zh-SG'],
            country: 'SG'
        });
        assert.equal(syncRes.updated, true);
        const disk = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        assert.equal(disk.timezoneId, 'Asia/Singapore');
        assert.deepEqual(disk.locale, ['en-SG', 'en', 'zh-SG']);
        assert.equal(disk.country, 'SG');
    } finally {
        fs.rmSync(tmpProfilesRoot, { recursive: true, force: true });
    }

    // 3. netd-batch-gmail launch options: socks5h normalized, explicit os, proxy hardening prefs, safe no-op pinUiLanguage
    const normProxy = normalizeProxyOption('socks5h://u:p@198.51.100.9:1080');
    assert.equal(normProxy.server.startsWith('socks5://'), true);
    assert.equal(normProxy.server.startsWith('socks5h://'), false);
    const netdOpts = buildNetdLaunchOptions({
        timezone: 'Asia/Singapore',
        proxy: 'socks5h://u:p@198.51.100.9:1080',
        headless: true
    });
    assert.equal(netdOpts.os, 'windows');
    assert.equal(netdOpts.proxy.server.startsWith('socks5://'), true);
    assert.equal(netdOpts.proxy.server.startsWith('socks5h://'), false);
    assert.equal(netdOpts.firefox_user_prefs['network.proxy.socks_remote_dns'], true);
    assert.equal(netdOpts.firefox_user_prefs['network.proxy.failover_direct'], false);
    assert.equal(netdOpts.firefox_user_prefs['network.trr.mode'], 5);

    let routeInvoked = false;
    pinUiLanguage({ route: async () => { routeInvoked = true; } });
    assert.equal(routeInvoked, false, 'pinUiLanguage must NOT register page.route Accept-Language header mutation');

    // 4. Static source regression guards across farm/
    const runnerSrc = fs.readFileSync(path.join(REPO_ROOT, 'farm', 'core', 'runner.js'), 'utf8');
    const farmCliSrc = fs.readFileSync(path.join(REPO_ROOT, 'farm', 'bin', 'farm.mjs'), 'utf8');
    const mexcSrc = fs.readFileSync(path.join(REPO_ROOT, 'farm', 'scripts', 'mexc-register.mjs'), 'utf8');
    const webglFpSrc = fs.readFileSync(path.join(REPO_ROOT, 'farm', 'core', 'webgl-fp.js'), 'utf8');

    for (const [name, src] of [
        ['farm/core/runner.js', runnerSrc],
        ['farm/bin/farm.mjs', farmCliSrc],
        ['farm/scripts/mexc-register.mjs', mexcSrc]
    ]) {
        assert.equal(
            src.includes('PingFang SC'),
            false,
            `${name} must NOT inject macOS PingFang SC fonts on Windows`
        );
        assert.equal(
            src.includes("en-US,en;q=0.9"),
            false,
            `${name} must NOT override HTTP headers with Chromium Accept-Language q=0.9`
        );
    }
    assert.equal(
        webglFpSrc.includes('.replace(OR_SIMILAR_SUFFIX'),
        false,
        'farm/core/webgl-fp.js must NOT strip ", or similar" from Firefox WebGL renderer buckets'
    );
});
