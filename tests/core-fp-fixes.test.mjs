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
    assert.ok(Number.isFinite(launches[0].config['geolocation:latitude']));
    assert.ok(Number.isFinite(launches[0].config['geolocation:longitude']));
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

test('P1 #23 (client.js): startProfile wires stored hardwareProfile/presetId into dedicated launchOpts.config without overriding explicit user config', async (t) => {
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
    assert.equal(cfg['webGl:vendor'], 'Google Inc. (NVIDIA)');
    assert.match(cfg['webGl:renderer'], /RTX 4090/);
    assert.ok(Number.isFinite(cfg['screen.width']));
    assert.ok(Number.isFinite(cfg['screen.height']));
    await client.stopProfile(profile.id, { profilesDir: tmpDir });

    // Explicit caller config takes precedence over preset hardware defaults
    await client.startProfile(profile.id, {
        profilesDir: tmpDir,
        useSharedBrowser: false,
        config: { 'navigator.hardwareConcurrency': 16 }
    });
    assert.equal(launches[1].config['navigator.hardwareConcurrency'], 16);
    assert.match(launches[1].config['webGl:renderer'], /RTX 4090/);
    await client.stopProfile(profile.id, { profilesDir: tmpDir });
});

test('P0 #4, P0 #8, P1 #11, P1 #18, P2 #29 (coherence-auditor.js): flags canvasNoiseActive non-determinism, -apple-system leak, suspended audio outputLatency, 0px Windows scrollbar, browserChromeHeight=85, and Check 16 unmeasured GPU scaling', () => {
    assert.equal(CAMOUFOX_COHERENCE_CONSTANTS.browserChromeHeight, 85);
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

    // P0 #4: canvasNoiseActive: true MUST NOT silently waive non-deterministic canvas readbacks
    const noisyCanvasTel = structuredClone(winProfile.telemetry);
    noisyCanvasTel.canvasNoiseActive = true;
    noisyCanvasTel.webgpu = { available: true, requestAdapterNative: true, adapterAvailable: false };
    noisyCanvasTel.canvas2d.deterministicReadback = false;
    noisyCanvasTel.webgl.readPixelsDeterministic = false;
    const noisyRes = evaluatePlatformCoherence(noisyCanvasTel, 'windows');
    assert.equal(noisyRes.passed, false);
    const gfxChk = noisyRes.checks.find((c) => c.name === 'graphics-audio-math-integrity');
    assert.equal(gfxChk.passed, false);
    assert.match(gfxChk.details, /Canvas 2D toDataURL\(\) returned randomized/);

    // P0 #8: -apple-system font metric leak on non-macOS preset fails Check 11
    const appleFontTel = structuredClone(winProfile.telemetry);
    appleFontTel.appleSystemFontMetrics = {
        appleSystemMonospaceWidth: 2507.73,
        monospaceWidth: 2622.08,
        leaked: true
    };
    const appleFontRes = evaluatePlatformCoherence(appleFontTel, 'windows');
    assert.equal(appleFontRes.passed, false);
    const fontChk = appleFontRes.checks.find((c) => c.name === 'storage-pdf-fonts-coherence');
    assert.equal(fontChk.passed, false);
    assert.match(fontChk.details, /-apple-system font metrics/);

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

    // P1 #18: Windows 0px overlay scrollbar width fails Check 5
    const badScrollbarTel = structuredClone(winProfile.telemetry);
    badScrollbarTel.screen.scrollbarWidth = 0;
    const badScrollbarRes = evaluatePlatformCoherence(badScrollbarTel, 'windows');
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
