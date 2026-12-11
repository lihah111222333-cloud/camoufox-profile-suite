import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
    USABLE_DEVICE_PRESET_CATALOG,
    EXPERIMENTAL_UNSUPPORTED_PRESETS
} from '../fingerprint/src/camoufox/device-presets.js';
import {
    checkCameraModelLabelMatch,
    getCameraLabelCandidatesForPreset,
    resolveCameraModelForPreset,
    validateCameraModelForPreset,
    writeFacecamDiskPack
} from '../fingerprint/desktop/camera-fingerprint.mjs';

/**
 * Explicit ground-truth expectation table for EVERY preset in the repository's
 * device preset pool (36 usable + 1 experimental = 37 presets).
 *
 * Headless Mac Studio / Mac Pro policy:
 * - Default (`kycExternalWebcam: false`): `videoInputCount: 0, label: '', 0x0`
 *   (matches real desktop hardware with no built-in webcam).
 * - KYC mode (`kycExternalWebcam: true`): `HD Pro Webcam C920, 1920x1080, count: 1`
 *   (simulates an attached external USB webcam so KYC verification can proceed).
 */
const EXPECTED_PRESET_CAMERA_TABLE = Object.freeze({
    // ---- macOS Apple Silicon & Intel ----
    'mac-mba13-m1-8c-16g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1280, maxHeight: 720, videoInputCount: 1 },
    'mac-mba13-m2-8c-16g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mba15-m3-8c-24g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mbp14-m1-pro-10c-32g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mbp14-m2-pro-10c-16g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mbp16-m2-max-12c-64g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mbp14-m3-pro-12c-18g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mbp16-m3-max-16c-64g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mbp14-m4-pro-14c-48g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mbp16-m4-max-16c-128g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mbp14-m5-10c-24g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mbp16-m5-pro-18c-64g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-mini-m4-10c-16g': { os: 'macos', label: 'HD Pro Webcam C920', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-imac24-m3-8c-16g': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'mac-studio-m2-ultra-24c-128g': { os: 'macos', label: '', maxWidth: 0, maxHeight: 0, videoInputCount: 0, kycLabel: 'HD Pro Webcam C920' },
    'mac-mbp13-intel-i5-iris655': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1280, maxHeight: 720, videoInputCount: 1 },
    'mac-mbp16-intel-i9-radeon5500m': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1280, maxHeight: 720, videoInputCount: 1 },
    'mac-imac27-intel-5700xt': { os: 'macos', label: 'FaceTime HD Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },

    // ---- Windows ----
    'win-thinkpad-x1-gen11-i7-32g': { os: 'windows', label: 'Integrated Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-thinkpad-x1-gen12-ultra7-32g': { os: 'windows', label: 'Integrated Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-dell-xps13-9340-ultra7-32g': { os: 'windows', label: 'Integrated Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-dell-xps16-9640-rtx4070-32g': { os: 'windows', label: 'Integrated Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-surface-laptop5-i7-16g': { os: 'windows', label: 'Surface Camera Front', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-surface-pro9-i7-16g-touch': { os: 'windows', label: 'Surface Camera Front', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-rog-zephyrus-g14-2024-rtx4070': { os: 'windows', label: 'Integrated Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-razer-blade16-i9-rtx4090': { os: 'windows', label: 'Integrated Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-lunar-lake-ultra7-258v-32g': { os: 'windows', label: 'Integrated Camera', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-desktop-i5-12400f-rtx3060-16g': { os: 'windows', label: 'HD Pro Webcam C920', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-desktop-i7-13700k-rtx4070-32g': { os: 'windows', label: 'HD Pro Webcam C920', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-desktop-r7-7800x3d-rtx4080-32g': { os: 'windows', label: 'HD Pro Webcam C920', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-desktop-i9-14900k-rtx4090-64g': { os: 'windows', label: 'HD Pro Webcam C920', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'win-snapdragon-x-elite-12c-32g': { os: 'windows', label: 'Surface Camera Front', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },

    // ---- Linux ----
    'lin-framework13-r7-7840u-32g': { os: 'linux', label: 'Integrated_Webcam_HD', maxWidth: 1280, maxHeight: 720, videoInputCount: 1 },
    'lin-system76-lemur-pro-i7-32g': { os: 'linux', label: 'Integrated_Webcam_HD', maxWidth: 1280, maxHeight: 720, videoInputCount: 1 },
    'lin-thinkpad-t14-gen4-amd-32g': { os: 'linux', label: 'Integrated_Webcam_HD', maxWidth: 1280, maxHeight: 720, videoInputCount: 1 },
    'lin-workstation-r9-7950x-rx7800xt-64g': { os: 'linux', label: 'HD Pro Webcam C920', maxWidth: 1920, maxHeight: 1080, videoInputCount: 1 },
    'lin-laptop-i5-8250u-uhd620-16g': { os: 'linux', label: 'Integrated_Webcam_HD', maxWidth: 1280, maxHeight: 720, videoInputCount: 1 }
});

test('explicit EXPECTED_PRESET_CAMERA_TABLE covers 100% of repo device presets with zero mismatches', () => {
    const allPresets = [...USABLE_DEVICE_PRESET_CATALOG, ...EXPERIMENTAL_UNSUPPORTED_PRESETS];
    const catalogIds = allPresets.map((p) => p.presetId).sort();
    const expectedIds = Object.keys(EXPECTED_PRESET_CAMERA_TABLE).sort();
    assert.deepEqual(catalogIds, expectedIds, 'EXPECTED_PRESET_CAMERA_TABLE must cover every preset in the repo 1:1');

    for (const preset of allPresets) {
        const exp = EXPECTED_PRESET_CAMERA_TABLE[preset.presetId];
        const model = resolveCameraModelForPreset(preset);
        const check = checkCameraModelLabelMatch(preset, model);

        assert.equal(model.source, 'preset', `preset ${preset.presetId} unexpectedly fell back`);
        assert.equal(model.os, exp.os, `preset ${preset.presetId} OS mismatch`);
        assert.equal(model.label, exp.label, `preset ${preset.presetId} label mismatch`);
        assert.equal(model.maxWidth, exp.maxWidth, `preset ${preset.presetId} maxWidth mismatch`);
        assert.equal(model.maxHeight, exp.maxHeight, `preset ${preset.presetId} maxHeight mismatch`);
        assert.equal(model.videoInputCount, exp.videoInputCount, `preset ${preset.presetId} videoInputCount mismatch`);
        assert.equal(check.ok, true, `preset ${preset.presetId} failed checkCameraModelLabelMatch: ${check.reason}`);
        assert.equal(check.failureCode, null);

        // If headless, also verify KYC external webcam mode
        if (exp.kycLabel) {
            const kycModel = resolveCameraModelForPreset(preset, { kycExternalWebcam: true });
            const kycCheck = checkCameraModelLabelMatch(preset, kycModel, { kycExternalWebcam: true });
            assert.equal(kycModel.source, 'preset');
            assert.equal(kycModel.label, exp.kycLabel);
            assert.equal(kycModel.maxWidth, 1920);
            assert.equal(kycModel.maxHeight, 1080);
            assert.equal(kycModel.videoInputCount, 1);
            assert.equal(kycCheck.ok, true);
        }
    }
});

test('anti-regression: NO mbp, mba, or imac preset may EVER map to USB Camera under any input shape', () => {
    const allPresets = [...USABLE_DEVICE_PRESET_CATALOG, ...EXPERIMENTAL_UNSUPPORTED_PRESETS];
    const appleCameraPresets = allPresets.filter((p) =>
        /(mbp|mba|imac)/i.test(`${p.presetId} ${p.deviceModel || ''}`)
    );
    assert.ok(appleCameraPresets.length >= 14, `expected >= 14 mbp/mba/imac presets, got ${appleCameraPresets.length}`);

    for (const preset of appleCameraPresets) {
        const variants = [
            preset,
            { presetId: preset.presetId },
            { id: preset.presetId },
            { preset: preset.presetId },
            { name: preset.presetId },
            preset.presetId
        ];
        for (const variant of variants) {
            const m = resolveCameraModelForPreset(variant);
            assert.notEqual(m.label, 'USB Camera', `${JSON.stringify(variant)} must NEVER map to USB Camera`);
            assert.equal(m.label, 'FaceTime HD Camera', `${JSON.stringify(variant)} must map to FaceTime HD Camera`);
            assert.equal(m.source, 'preset');
        }
    }

    // Also cover synthetic mac-mba-m1-* and mac-mbp16-m4-max-16c-128g shapes explicitly
    const mbp16 = resolveCameraModelForPreset('mac-mbp16-m4-max-16c-128g');
    assert.equal(mbp16.label, 'FaceTime HD Camera');
    assert.equal(mbp16.maxWidth, 1920);
    assert.equal(mbp16.maxHeight, 1080);
    assert.equal(mbp16.videoInputCount, 1);

    for (const mbaM1 of ['mac-mba-m1-8c-16g', 'mac-mba-m1-8c-8g', 'mac-mba13-m1-8c-16g']) {
        const m = resolveCameraModelForPreset(mbaM1);
        assert.equal(m.label, 'FaceTime HD Camera');
        assert.equal(m.maxWidth, 1280);
        assert.equal(m.maxHeight, 720);
        assert.equal(m.videoInputCount, 1);
    }

    // Headless Mac Studio & Mac Pro both modes
    for (const headless of ['mac-studio-m2-ultra-24c-128g', 'mac-pro-m2-ultra-24c-192g']) {
        const off = resolveCameraModelForPreset(headless, { kycExternalWebcam: false });
        assert.equal(off.videoInputCount, 0);
        assert.equal(off.label, '');
        const on = resolveCameraModelForPreset(headless, { kycExternalWebcam: true });
        assert.equal(on.videoInputCount, 1);
        assert.equal(on.label, 'HD Pro Webcam C920');
        assert.equal(on.maxWidth, 1920);
        assert.equal(on.maxHeight, 1080);
    }
});

test('checkCameraModelLabelMatch flags cameraModelLabelMismatch on hardware-family mismatches', () => {
    const mbp16 = { presetId: 'mac-mbp16-m4-max-16c-128g', os: 'macos' };
    assert.deepEqual(getCameraLabelCandidatesForPreset(mbp16), ['FaceTime HD Camera']);

    const badMac = checkCameraModelLabelMatch(mbp16, { label: 'USB Camera', videoInputCount: 1 });
    assert.equal(badMac.ok, false);
    assert.equal(badMac.failureCode, 'cameraModelLabelMismatch');
    assert.deepEqual(badMac.expectedLabels, ['FaceTime HD Camera']);
    assert.equal(badMac.actualLabel, 'USB Camera');
    assert.match(String(badMac.reason), /USB Camera/);

    const badWin = checkCameraModelLabelMatch(
        { presetId: 'win-thinkpad-x1-gen12-ultra7-32g', os: 'windows' },
        { label: 'FaceTime HD Camera', videoInputCount: 1 }
    );
    assert.equal(badWin.ok, false);
    assert.equal(badWin.failureCode, 'cameraModelLabelMismatch');

    const badHeadless = validateCameraModelForPreset(
        { presetId: 'mac-studio-m2-ultra-24c-128g', os: 'macos' },
        { label: 'FaceTime HD Camera', videoInputCount: 1 },
        { kycExternalWebcam: false }
    );
    assert.equal(badHeadless.valid, false);

    // Unknown bare preset with no OS falls back to USB Camera with source='fallback'
    const unknown = resolveCameraModelForPreset({ presetId: 'custom-unrecognized-device-9000' });
    assert.equal(unknown.source, 'fallback');
    assert.equal(unknown.label, 'USB Camera');
});

test('writeFacecamDiskPack preserves FaceTime HD Camera & preset when opts.preset is omitted and emits cameraModelLabelMismatch fields', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'facecam-preset-guard-'));
    try {
        const profileId = 'camoufox-mbp16-regression';
        const mbp16Preset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp16-m4-max-16c-128g');
        assert.ok(mbp16Preset);

        // Step 1: initial launch writes config.json with full preset
        const r1 = writeFacecamDiskPack(
            profileId,
            { width: 1280, height: 720, fps: 30, label: 'FaceTime HD Camera' },
            { idle: ['AAAA'], turn: ['BBBB'] },
            { facecamRoot: tmpRoot, preset: mbp16Preset }
        );
        assert.equal(r1.ok, true);
        assert.equal(r1.label, 'FaceTime HD Camera');
        assert.equal(r1.maxWidth, 1920);
        assert.equal(r1.maxHeight, 1080);
        assert.equal(r1.cameraModel.source, 'preset');
        assert.equal(r1.cameraModelLabelMismatch, false);
        assert.deepEqual(r1.cameraModelExpectedLabels, ['FaceTime HD Camera']);
        assert.equal(r1.cameraModelValidation.ok, true);
        assert.equal(r1.cameraModelError, null);

        // Step 2: reproduce server.mjs:19025 refresh call WITHOUT opts.preset
        const r2 = writeFacecamDiskPack(
            profileId,
            { width: 1280, height: 720, fps: 30, label: 'FaceTime HD Camera' },
            { idle: ['CCCC'], turn: ['DDDD'] },
            { facecamRoot: tmpRoot }
        );
        assert.equal(r2.ok, true);
        assert.equal(r2.label, 'FaceTime HD Camera', 'must NOT clobber FaceTime HD Camera with USB Camera');
        assert.equal(r2.maxWidth, 1920, 'must preserve 1920 maxWidth from saved preset');
        assert.equal(r2.maxHeight, 1080, 'must preserve 1080 maxHeight from saved preset');
        assert.equal(r2.cameraModel.source, 'preset');
        assert.equal(r2.cameraModel.presetId, 'mac-mbp16-m4-max-16c-128g');
        assert.equal(r2.cameraModelLabelMismatch, false);
        assert.equal(r2.cameraModelError, null);

        const cfgOnDisk = JSON.parse(fs.readFileSync(path.join(r2.dir, 'config.json'), 'utf8'));
        assert.equal(cfgOnDisk.label, 'FaceTime HD Camera');
        assert.equal(cfgOnDisk.maxWidth, 1920);
        assert.equal(cfgOnDisk.cameraModelLabelMismatch, false);
        assert.deepEqual(cfgOnDisk.cameraModelExpectedLabels, ['FaceTime HD Camera']);
        assert.equal(cfgOnDisk.cameraModelValidation.ok, true);

        // Step 3: fresh profile with no preset & no os but explicit cameraOptions.label must honor explicit label
        const r3 = writeFacecamDiskPack(
            'camoufox-fresh-no-preset',
            { width: 1280, height: 720, fps: 30, label: 'FaceTime HD Camera' },
            { idle: ['EEEE'] },
            { facecamRoot: tmpRoot }
        );
        assert.equal(r3.ok, true);
        assert.equal(r3.label, 'FaceTime HD Camera');
        assert.equal(r3.cameraModel.source, 'fallback');
        assert.equal(r3.cameraModelLabelMismatch, false);
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});
