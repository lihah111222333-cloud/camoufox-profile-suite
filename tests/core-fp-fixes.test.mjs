import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import * as client from '../src/camoufox/client.js';
import {
    CAMOUFOX_COHERENCE_CONSTANTS,
    evaluatePlatformCoherence
} from '../src/camoufox/coherence-auditor.js';
import {
    lookupGpuPerformanceSpec,
    computeGpuPerformanceScalingWeights,
    validateGpuPerformanceScalingCoherence
} from '../src/camoufox/gpu-performance-scaler.js';
import {
    USABLE_DEVICE_PRESET_CATALOG,
    createCoherentMediaDevices,
    resolveDeterministicDeviceProfile
} from '../src/camoufox/device-presets.js';

function createMockCamoufoxHarness() {
    const launches = [];
    const contexts = [];
    client.setCamoufoxModule({
        AsyncCamoufox: async (opts) => {
            launches.push(opts);
            return {
                isConnected: () => true,
                on: () => {},
                close: async () => {},
                newContext: async (ctxOpts) => {
                    contexts.push(ctxOpts);
                    const page = {
                        url: () => 'about:blank',
                        on: () => {},
                        close: async () => {}
                    };
                    return {
                        route: async () => {},
                        unroute: async () => {},
                        on: () => {},
                        pages: () => [page],
                        newPage: async () => page,
                        storageState: async () => ({ cookies: [], origins: [] }),
                        close: async () => {}
                    };
                }
            };
        }
    });
    return { launches, contexts };
}

test('P0 #2 (client.js): omits Playwright context geolocation unless explicitly granted, and never passes it when permissions.default.geo === 0', async (t) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'core-fp-geo-'));
    const { launches, contexts } = createMockCamoufoxHarness();
    t.after(async () => {
        await client.stopAllActiveProfiles('test-cleanup');
        await client.closeSharedBrowser();
        client.setCamoufoxModule(null);
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const pPrompt = await client.createProfile('geo-prompt', null, {
        os: 'windows',
        profilesDir: tmpDir,
        useSharedBrowser: false,
        country: 'US'
    });
    await client.startProfile(pPrompt.id, {
        profilesDir: tmpDir,
        useSharedBrowser: false,
        firefox_user_prefs: { 'permissions.default.geo': 0 }
    });
    assert.equal(Object.hasOwn(contexts[0], 'geolocation'), false);
    // P0-NEW-3: geoip=false must NOT unconditionally inject geolocation:* coordinates (prevents silent permissions.default.geo = 1)
    assert.equal(Object.hasOwn(launches[0].config, 'geolocation:latitude'), false);
    assert.equal(Object.hasOwn(launches[0].config, 'geolocation:longitude'), false);
    await client.stopProfile(pPrompt.id, { profilesDir: tmpDir });

    const pDefault = await client.createProfile('geo-default', null, {
        os: 'windows',
        profilesDir: tmpDir,
        useSharedBrowser: false,
        country: 'US'
    });
    await client.startProfile(pDefault.id, {
        profilesDir: tmpDir,
        useSharedBrowser: false
    });
    assert.equal(Object.hasOwn(contexts[1], 'geolocation'), false);
    await client.stopProfile(pDefault.id, { profilesDir: tmpDir });

    const pGranted = await client.createProfile('geo-granted', null, {
        os: 'windows',
        profilesDir: tmpDir,
        useSharedBrowser: false,
        country: 'US'
    });
    await client.startProfile(pGranted.id, {
        profilesDir: tmpDir,
        useSharedBrowser: false,
        contextOptions: { permissions: ['geolocation'] }
    });
    assert.ok(contexts[2].geolocation);
    assert.ok(Number.isFinite(contexts[2].geolocation.latitude));
    await client.stopProfile(pGranted.id, { profilesDir: tmpDir });

    // Even if contextOptions.permissions grants geolocation, explicit permissions.default.geo === 0 blocks context override
    const pConflict = await client.createProfile('geo-conflict', null, {
        os: 'windows',
        profilesDir: tmpDir,
        useSharedBrowser: false,
        country: 'US'
    });
    await client.startProfile(pConflict.id, {
        profilesDir: tmpDir,
        useSharedBrowser: false,
        firefox_user_prefs: { 'permissions.default.geo': 0 },
        contextOptions: { permissions: ['geolocation'] }
    });
    assert.equal(Object.hasOwn(contexts[3], 'geolocation'), false);
    await client.stopProfile(pConflict.id, { profilesDir: tmpDir });
});

test('P1 #13 (client.js): getOrCreateSharedBrowser configKey separates canvas_noise settings', async (t) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'core-fp-shared-'));
    const { launches } = createMockCamoufoxHarness();
    t.after(async () => {
        await client.stopAllActiveProfiles('test-cleanup');
        await client.closeSharedBrowser();
        client.setCamoufoxModule(null);
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    await client.startProfile('shared-noise-on', {
        os: 'windows',
        profilesDir: tmpDir,
        useSharedBrowser: true,
        canvas_noise: true
    });
    await client.startProfile('shared-noise-off', {
        os: 'windows',
        profilesDir: tmpDir,
        useSharedBrowser: true,
        canvas_noise: false
    });
    assert.equal(launches.length, 2);
    assert.equal(launches[0].canvas_noise, true);
    assert.equal(launches[1].canvas_noise, false);
});

test('P1 #23 (client.js): startProfile wires complete SDK-validated hardware preset (cores, webgl_config, cpu, BFP screen/window) and keeps Win11 overlay scrollbars', async (t) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'core-fp-hw-'));
    const { launches } = createMockCamoufoxHarness();
    t.after(async () => {
        await client.stopAllActiveProfiles('test-cleanup');
        client.setCamoufoxModule(null);
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const profile = await client.createProfile('hw-wired', null, {
        os: 'windows',
        profilesDir: tmpDir,
        useSharedBrowser: false,
        presetId: 'win-desktop-i9-14900k-rtx4090-64g',
        country: 'US'
    });
    await client.startProfile(profile.id, {
        profilesDir: tmpDir,
        useSharedBrowser: false
    });

    const cfg = launches[0].config;
    assert.equal(cfg['navigator.hardwareConcurrency'], 32);
    assert.equal(Object.hasOwn(cfg, 'webGl:vendor'), false);
    assert.equal(Object.hasOwn(cfg, 'webGl:renderer'), false);
    assert.ok(Array.isArray(launches[0].webgl_config) && launches[0].webgl_config.length === 2);
    assert.equal(launches[0].cpu?.arch, 'x86');
    assert.equal(launches[0].cpu?.manufacturer, 'intel');
    assert.ok(Number.isFinite(cfg['screen.width']));
    assert.ok(Number.isFinite(cfg['screen.height']));
    assert.equal(cfg['screen.availHeight'], cfg['screen.height'] - 48);
    assert.ok(cfg['window.outerWidth'] <= cfg['screen.availWidth']);
    assert.ok(cfg['window.outerHeight'] <= cfg['screen.availHeight']);
    assert.ok(cfg['window.outerHeight'] - cfg['window.innerHeight'] >= 86);
    assert.notEqual(launches[0].firefox_user_prefs['ui.useOverlayScrollbars'], 0);
    assert.notEqual(launches[0].firefox_user_prefs['widget.non-native-theme.scrollbar.style'], 4);
    await client.stopProfile(profile.id, { profilesDir: tmpDir });

    // Explicit caller config takes precedence over preset hardware defaults
    await client.startProfile(profile.id, {
        profilesDir: tmpDir,
        useSharedBrowser: false,
        config: { 'navigator.hardwareConcurrency': 16 }
    });
    assert.equal(launches[1].config['navigator.hardwareConcurrency'], 16);
    assert.equal(Object.hasOwn(launches[1].config, 'webGl:renderer'), false);
    await client.stopProfile(profile.id, { profilesDir: tmpDir });
});

test('BLOCKER 1 regression: real camoufox launchOptions() succeeds with 0 ValueErrors across representative USABLE_DEVICE_PRESET_CATALOG presets', async (t) => {
    let camoufoxUtils;
    try {
        camoufoxUtils = await import('camoufox/dist/utils.js');
    } catch {
        t.skip('camoufox package is not installed in this environment');
        return;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'core-fp-real-launchopts-'));
    const { launches } = createMockCamoufoxHarness();
    t.after(async () => {
        await client.stopAllActiveProfiles('test-cleanup');
        client.setCamoufoxModule(null);
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const targetPresetIds = [
        'win-desktop-i9-14900k-rtx4090-64g',
        'win-dell-xps16-9640-rtx4070-32g',
        'win-lunar-lake-ultra7-258v-32g',
        'mac-mbp14-m3-pro-12c-18g',
        'mac-mbp16-m5-pro-18c-64g',
        'lin-thinkpad-x1-i7-16g'
    ];
    const presetsToCheck = targetPresetIds
        .map((id) => USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === id))
        .filter(Boolean);
    assert.ok(presetsToCheck.length >= 4);

    for (const preset of presetsToCheck) {
        const created = await client.createProfile(`real-${preset.presetId}`, null, {
            os: preset.os,
            presetId: preset.presetId,
            profilesDir: tmpDir,
            useSharedBrowser: false,
            country: 'US'
        });
        await client.startProfile(created.id, {
            profilesDir: tmpDir,
            useSharedBrowser: false,
            headless: true
        });
        const capturedLaunchOpts = launches.at(-1);
        await client.stopProfile(created.id, { profilesDir: tmpDir });

        const resolved = await camoufoxUtils.launchOptions({
            ...capturedLaunchOpts,
            headless: true
        });
        assert.ok(resolved && typeof resolved === 'object', `launchOptions failed for ${preset.presetId}`);
        assert.ok(resolved.env && typeof resolved.env === 'object');
    }
});

test('P0 #4, P0 #8, P1 #11, P1 #18, P2 #29 (coherence-auditor.js): enforces deterministic canvas policy, -apple-system leak, suspended audio outputLatency, Win11 vs Win10 scrollbars, browserChromeHeight=86, and Check 16 unmeasured GPU scaling', () => {
    assert.equal(CAMOUFOX_COHERENCE_CONSTANTS.browserChromeHeight, 86);
    assert.deepEqual(CAMOUFOX_COHERENCE_CONSTANTS.browserChromeHeightRange, [74, 92]);

    const winProfile = resolveDeterministicDeviceProfile('audit-win-core-fp', {
        os: 'windows',
        presetId: 'win-dell-xps16-9640-rtx4070-32g'
    });

    // Clean baseline passes and marks Check 16 GPU performance as not measured when absent
    const cleanRes = evaluatePlatformCoherence(structuredClone(winProfile.telemetry), 'windows');
    assert.equal(cleanRes.passed, true);
    const chk16Clean = cleanRes.checks.find((c) => c.name === 'exact-hardware-sku-model-coherence');
    assert.equal(chk16Clean.gpuPerformanceMeasured, false);
    assert.match(chk16Clean.details, /GPU performance scaling not measured/);

    // P1-NEW-12: deterministic graphics enforcement is explicit (NOT silently waived just because WebGPU is blocked).
    // When canvasNoise is explicitly false (or omitted), randomized Canvas readback MUST fail even if WebGPU is absent/blocked.
    const unexpectedNoiseTel = structuredClone(winProfile.telemetry);
    unexpectedNoiseTel.webgpu = { available: false, requestAdapterNative: true, adapterAvailable: false };
    unexpectedNoiseTel.canvas2d.deterministicReadback = false;
    unexpectedNoiseTel.webgl.readPixelsDeterministic = false;
    const unexpectedNoiseRes = evaluatePlatformCoherence(unexpectedNoiseTel, 'windows');
    assert.equal(unexpectedNoiseRes.passed, false);
    const gfxChk = unexpectedNoiseRes.checks.find((c) => c.name === 'graphics-audio-math-integrity');
    assert.equal(gfxChk.passed, false);
    assert.match(gfxChk.details, /Canvas 2D toDataURL\(\) returned randomized/);

    // When canvasNoise is explicitly enabled (Option A cross-OS/headless FPP placeholder), randomized readback is expected and passes
    const explicitNoiseTel = structuredClone(winProfile.telemetry);
    explicitNoiseTel.canvasNoiseActive = true;
    explicitNoiseTel.webgpu = { available: false, requestAdapterNative: true };
    explicitNoiseTel.canvas2d.deterministicReadback = false;
    explicitNoiseTel.webgl.readPixelsDeterministic = false;
    const explicitNoiseRes = evaluatePlatformCoherence(explicitNoiseTel, 'windows', { canvasNoise: true });
    assert.equal(explicitNoiseRes.passed, true);
    assert.equal(
        explicitNoiseRes.checks.find((c) => c.name === 'graphics-audio-math-integrity').passed,
        true
    );

    // Explicit enforceDeterministicGraphics: true overrides canvasNoiseActive and still fails
    const strictDeterministicRes = evaluatePlatformCoherence(explicitNoiseTel, 'windows', {
        enforceDeterministicGraphics: true
    });
    assert.equal(strictDeterministicRes.passed, false);

    // P0 #8: -apple-system font metric leak on non-macOS preset surfaces advisory WARN by default
    // (without failing Check 12 iframe parity!), and hard-fails when strictAppleSystemFont: true
    const appleFontTel = structuredClone(winProfile.telemetry);
    appleFontTel.appleSystemFontMetrics = {
        appleSystemMonospaceWidth: 2507.73,
        monospaceWidth: 2622.08,
        leaked: true
    };
    const appleFontAdvisory = evaluatePlatformCoherence(appleFontTel, 'windows');
    assert.equal(appleFontAdvisory.passed, true);
    const fontChkWarn = appleFontAdvisory.checks.find((c) => c.name === 'storage-pdf-fonts-coherence');
    assert.equal(fontChkWarn.passed, true);
    assert.ok(Array.isArray(fontChkWarn.warnings) && fontChkWarn.warnings.length === 1);
    assert.match(fontChkWarn.details, /\[WARN:.*-apple-system font metrics/);
    const iframeChkClean = appleFontAdvisory.checks.find((c) => c.name === 'iframe-contentwindow-parity');
    assert.equal(iframeChkClean.passed, true);

    const appleFontStrict = evaluatePlatformCoherence(appleFontTel, 'windows', {
        strictAppleSystemFont: true
    });
    assert.equal(appleFontStrict.passed, false);
    const fontChkStrict = appleFontStrict.checks.find((c) => c.name === 'storage-pdf-fonts-coherence');
    assert.equal(fontChkStrict.passed, false);
    assert.match(fontChkStrict.details, /-apple-system font metrics/);
    assert.equal(
        appleFontStrict.checks.find((c) => c.name === 'iframe-contentwindow-parity').passed,
        true
    );

    // macOS preset with -apple-system metrics is normal and must NOT fail
    const macProfile = resolveDeterministicDeviceProfile('audit-mac-core-fp', {
        os: 'macos',
        presetId: 'mac-mbp14-m3-pro-12c-18g'
    });
    const macAppleFontTel = structuredClone(macProfile.telemetry);
    macAppleFontTel.appleSystemFontMetrics = {
        appleSystemMonospaceWidth: 2507.73,
        monospaceWidth: 2622.08,
        leaked: true
    };
    assert.equal(evaluatePlatformCoherence(macAppleFontTel, 'macos').passed, true);

    // P1 #11: AudioContext.outputLatency > 0 while state === 'suspended' fails Check 17
    const badAudioTel = structuredClone(winProfile.telemetry);
    badAudioTel.audio.state = 'suspended';
    badAudioTel.audio.baseLatency = 0;
    badAudioTel.audio.outputLatency = 0.022;
    const badAudioRes = evaluatePlatformCoherence(badAudioTel, 'windows');
    assert.equal(badAudioRes.passed, false);
    const audioChk = badAudioRes.checks.find((c) => c.name === 'display-gamut-touch-and-audio-coherence');
    assert.equal(audioChk.passed, false);
    assert.match(audioChk.details, /outputLatency=0\.022 while state="suspended"/);

    // P1 #18 / P1-9: Win11 (with Win11 marker fonts) allows 0px overlay scrollbar; Win10 (without Win11 marker fonts) flags 0px
    const win11OverlayTel = structuredClone(winProfile.telemetry);
    win11OverlayTel.screen.scrollbarWidth = 0;
    assert.equal(evaluatePlatformCoherence(win11OverlayTel, 'windows').passed, true);

    const win10MarkerSet = new Set(CAMOUFOX_COHERENCE_CONSTANTS.windows11MarkerFonts || []);
    const win10BadScrollbarTel = structuredClone(winProfile.telemetry);
    win10BadScrollbarTel.fonts = (win10BadScrollbarTel.fonts || []).filter((f) => !win10MarkerSet.has(f));
    win10BadScrollbarTel.screen.scrollbarWidth = 0;
    const badScrollbarRes = evaluatePlatformCoherence(win10BadScrollbarTel, 'windows');
    assert.equal(badScrollbarRes.passed, false);
    const scrChk = badScrollbarRes.checks.find((c) => c.name === 'screen-media-query-parity');
    assert.equal(scrChk.passed, false);
    assert.match(scrChk.details, /0px overlay scrollbar/);

    // Realistic Windows 17px scrollbar passes
    const goodScrollbarTel = structuredClone(winProfile.telemetry);
    goodScrollbarTel.screen.scrollbarWidth = 17;
    assert.equal(evaluatePlatformCoherence(goodScrollbarTel, 'windows').passed, true);
});

test('P1 #23 & P2 #29 (gpu-performance-scaler.js): donor GPUs recognized, unknown GPUs return null (not Apple M5 Pro), Apple Metal 2147483644 accepted, Arc 140V arch xe2-lpg', () => {
    const gtx980 = lookupGpuPerformanceSpec(
        'ANGLE (NVIDIA, NVIDIA GeForce GTX 980 Direct3D11 vs_5_0 ps_5_0, D3D11)'
    );
    assert.ok(gtx980);
    assert.equal(gtx980.model, 'NVIDIA GeForce GTX 980');
    assert.equal(gtx980.vendor, 'nvidia');

    const r9 = lookupGpuPerformanceSpec(
        'ANGLE (AMD, AMD Radeon R9 200 Series Direct3D11 vs_5_0 ps_5_0, D3D11)'
    );
    assert.ok(r9);
    assert.equal(r9.model, 'AMD Radeon R9 200 Series');
    assert.equal(r9.vendor, 'amd');

    assert.equal(lookupGpuPerformanceSpec(''), null);
    assert.equal(lookupGpuPerformanceSpec('Unknown Fictional GPU 9999'), null);

    assert.throws(
        () =>
            computeGpuPerformanceScalingWeights('Unknown Fictional GPU 9999', {
                hostBaseline: {
                    hostFp32Tflops: 10,
                    hostMemoryBandwidthGBps: 200,
                    hostPixelFillRateGPixels: 100
                }
            }),
        /Unknown GPU performance model/
    );

    const arc140v = lookupGpuPerformanceSpec('Intel(R) Arc(TM) 140V Graphics');
    assert.equal(arc140v.architecture, 'xe2-lpg');

    const m3Pro = lookupGpuPerformanceSpec('Apple M3 Pro');
    assert.equal(m3Pro.webgpuMaxBufferSize, 2147483644);
    const m3Baseline = {
        hostFp32Tflops: 7.4,
        hostMemoryBandwidthGBps: 153.6,
        hostPixelFillRateGPixels: 116.0
    };
    const m3Weights = computeGpuPerformanceScalingWeights('Apple M3 Pro', {
        hostBaseline: m3Baseline
    });
    const m3GeckoMetalValid = validateGpuPerformanceScalingCoherence({
        webgl: { unmaskedRenderer: 'Apple M3 Pro' },
        webgpu: { limits: { maxBufferSize: 2147483644, maxComputeWorkgroupSizeX: 1024 } },
        gpuPerformance: m3Weights
    });
    assert.equal(m3GeckoMetalValid.passed, true);
    assert.equal(m3GeckoMetalValid.measured, true);

    const unmeasured = validateGpuPerformanceScalingCoherence({});
    assert.equal(unmeasured.measured, false);
    assert.equal(unmeasured.skipped, true);
});

test('P2 #27 (device-presets.js): Windows Integrated Camera labels use authentic USB VID:PID pairs rather than random MD5 hex', () => {
    const validUsbVendors = new Set(['04f2', '0c45', '5986', '0408', '13d3', '0bda', '1bcf']);
    let sawIntegratedCamera = 0;
    for (let i = 0; i < 40; i++) {
        const devices = createCoherentMediaDevices(`win-cam-seed-${i}`, 'windows', {
            includeLabels: true
        });
        const cam = devices.find((d) => d.kind === 'videoinput');
        const match = cam.hardwareLabel.match(/^Integrated Camera \(([0-9a-f]{4}):([0-9a-f]{4})\)$/);
        if (match) {
            sawIntegratedCamera++;
            assert.ok(
                validUsbVendors.has(match[1]),
                `Unexpected non-authentic USB VID "${match[1]}" in "${cam.hardwareLabel}"`
            );
        }
    }
    assert.ok(sawIntegratedCamera > 0, 'Expected at least one Integrated Camera sample across 40 seeds');
});

test('Telemetry audit fix (client.js & launch-profile-builder.js): sets intl.regional_prefs.use_os_locales=true and spoofed geo.provider.* without auto-granting permissions.default.geo', async (t) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'core-fp-intl-geo-'));
    const { launches, contexts } = createMockCamoufoxHarness();
    t.after(async () => {
        await client.stopAllActiveProfiles('test-cleanup');
        await client.closeSharedBrowser();
        client.setCamoufoxModule(null);
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const pLaos = await client.createProfile('laos-intl-geo', 'socks5://127.0.0.1:1080', {
        os: 'macos',
        profilesDir: tmpDir,
        useSharedBrowser: false,
        geoip: false,
        country: 'LA',
        locale: ['lo-LA', 'lo', 'en-US', 'en'],
        timezoneId: 'Asia/Vientiane',
        firefox_user_prefs: { 'permissions.default.geo': 0 }
    });
    await client.startProfile(pLaos.id, {
        profilesDir: tmpDir,
        useSharedBrowser: false,
        geoip: false,
        firefox_user_prefs: { 'permissions.default.geo': 0 }
    });

    const launchedPrefs = launches[0].firefox_user_prefs;
    assert.equal(launchedPrefs['intl.regional_prefs.use_os_locales'], true);
    assert.equal(launchedPrefs['permissions.default.geo'], 0);
    assert.equal(launchedPrefs['geo.provider.use_corelocation'], false);
    assert.equal(launchedPrefs['geo.provider.ms-windows-location'], false);
    assert.equal(launchedPrefs['geo.provider.use_gpsd'], false);
    assert.equal(launchedPrefs['geo.provider.use_geoclue'], false);
    assert.ok(
        typeof launchedPrefs['geo.provider.network.url'] === 'string' &&
            launchedPrefs['geo.provider.network.url'].startsWith('data:application/json,'),
        'Expected spoofed data:application/json geo.provider.network.url'
    );
    assert.equal(Object.hasOwn(launches[0].config || {}, 'geolocation:latitude'), false);
    assert.equal(Object.hasOwn(contexts[0], 'geolocation'), false);
    await client.stopProfile(pLaos.id, { profilesDir: tmpDir });
});
