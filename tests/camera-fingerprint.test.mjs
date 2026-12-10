import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    deriveCameraIds,
    resolveCameraModelForPreset,
    writeFacecamDiskPack
} from '../fingerprint/desktop/camera-fingerprint.mjs';
import { installKernelCamera } from '../camera/kernel/install.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

test('deriveCameraIds produces stable 44-char base64 IDs unique per profile', () => {
    const a1 = deriveCameraIds('camoufox-684fc687-64b');
    const a2 = deriveCameraIds('camoufox-684fc687-64b');
    const b1 = deriveCameraIds('camoufox-cd14f6df-0ee');

    assert.deepEqual(a1, a2);
    assert.notEqual(a1.deviceId, b1.deviceId);
    assert.notEqual(a1.groupId, b1.groupId);
    assert.notEqual(a1.deviceId, a1.groupId);

    for (const id of [a1.deviceId, a1.groupId, b1.deviceId, b1.groupId]) {
        assert.equal(id.length, 44, `expected 44 chars, got ${id.length}: ${id}`);
        assert.ok(id.endsWith('='), `expected trailing '=': ${id}`);
        assert.match(id, /^[A-Za-z0-9+/]{43}=$/);
    }
});

test('resolveCameraModelForPreset maps MacBook Air M1, Mac mini, Mac Studio, and OS fallbacks', () => {
    const mbaM1 = resolveCameraModelForPreset({
        presetId: 'mac-mba13-m1-8c-16g',
        deviceModel: 'MacBook Air (M1, 2020)',
        os: 'macos'
    });
    assert.equal(mbaM1.source, 'preset');
    assert.equal(mbaM1.label, 'FaceTime HD Camera');
    assert.equal(mbaM1.maxWidth, 1280);
    assert.equal(mbaM1.maxHeight, 720);
    assert.equal(mbaM1.maxFps, 30);
    assert.equal(mbaM1.videoInputCount, 1);

    const macMini = resolveCameraModelForPreset({
        presetId: 'mac-mini-m4-10c-16g',
        deviceModel: 'Mac mini (M4, 2024)',
        os: 'macos'
    });
    assert.equal(macMini.source, 'preset');
    assert.equal(macMini.label, 'HD Pro Webcam C920');
    assert.equal(macMini.maxWidth, 1920);
    assert.equal(macMini.maxHeight, 1080);
    assert.equal(macMini.maxFps, 30);
    assert.equal(macMini.videoInputCount, 1);

    const macStudioHeadless = resolveCameraModelForPreset({
        presetId: 'mac-studio-m2-ultra-24c-128g',
        deviceModel: 'Mac Studio (M2 Ultra, 2023)',
        os: 'macos'
    });
    assert.equal(macStudioHeadless.source, 'preset');
    assert.equal(macStudioHeadless.label, '');
    assert.equal(macStudioHeadless.maxWidth, 0);
    assert.equal(macStudioHeadless.maxHeight, 0);
    assert.equal(macStudioHeadless.maxFps, 0);
    assert.equal(macStudioHeadless.videoInputCount, 0);

    const macStudioKyc = resolveCameraModelForPreset(
        {
            presetId: 'mac-studio-m2-ultra-24c-128g',
            deviceModel: 'Mac Studio (M2 Ultra, 2023)',
            os: 'macos'
        },
        { kycExternalWebcam: true }
    );
    assert.equal(macStudioKyc.source, 'preset');
    assert.equal(macStudioKyc.label, 'HD Pro Webcam C920');
    assert.equal(macStudioKyc.maxWidth, 1920);
    assert.equal(macStudioKyc.maxHeight, 1080);
    assert.equal(macStudioKyc.videoInputCount, 1);

    const fallbackMac = resolveCameraModelForPreset(null, { os: 'macos' });
    assert.equal(fallbackMac.source, 'fallback');
    assert.equal(fallbackMac.label, 'FaceTime HD Camera');
    assert.equal(fallbackMac.maxWidth, 1280);
    assert.equal(fallbackMac.videoInputCount, 1);

    const fallbackWin = resolveCameraModelForPreset(null, { os: 'windows' });
    assert.equal(fallbackWin.source, 'fallback');
    assert.equal(fallbackWin.label, 'Integrated Camera');
    assert.equal(fallbackWin.maxWidth, 1280);
    assert.equal(fallbackWin.videoInputCount, 1);
    assert.notEqual(fallbackWin.label, fallbackMac.label);
});

test('kernel actor source invariants prevent prototype/realm/pref regressions', () => {
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera/kernel/child.sys.mjs'), 'utf8');
    const bootstrapSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera/kernel/bootstrap.sys.mjs'), 'utf8');

    // Never define getUserMedia or enumerateDevices as own properties on navigator.mediaDevices
    assert.ok(!childSrc.includes('definePageProp(pageWin, md, "getUserMedia"'), 'getUserMedia must not be attached to instance');
    assert.ok(!childSrc.includes('definePageProp(pageWin, md, "enumerateDevices"'), 'enumerateDevices must not be attached to instance');
    assert.ok(childSrc.includes('definePageProp(pageWin, pageWin.MediaDevices.prototype, "getUserMedia"'));
    assert.ok(childSrc.includes('definePageProp(pageWin, pageWin.MediaDevices.prototype, "enumerateDevices"'));

    // Native function.length alignment (getUserMedia.length === 1, enumerateDevices.length === 0)
    assert.ok(childSrc.includes('Object.defineProperty(exportedGum, "length", { value: 1'));
    assert.ok(childSrc.includes('Object.defineProperty(exportedEnum, "length", { value: 0'));

    // Page-realm Promise for enumerateDevices (avoid Xray Permission denied on .catch/.then)
    const enumStart = childSrc.indexOf('  _handleEnumerateDevices(');
    assert.ok(enumStart > 0, '_handleEnumerateDevices definition must exist');
    const enumBody = childSrc.slice(enumStart, enumStart + 2400);
    assert.ok(enumBody.includes('new pageWin.Promise('), 'enumerateDevices must return pageWin.Promise');

    // Permissions semantics: NEVER force permissions.query to "granted"; enforce NotAllowedError / NotFoundError
    assert.ok(!childSrc.includes('state: "granted"'), 'permissions.query must not be forced to granted');
    assert.ok(childSrc.includes('"NotAllowedError"'), 'denied realProbe must reject with NotAllowedError');
    assert.ok(childSrc.includes('"NotFoundError"'), 'notfound realProbe / 0 cameras must reject with NotFoundError');

    // Real OS camera probe & isolation invariants (realProbe in {ok, skipped} with lastRealProbe)
    assert.ok(childSrc.includes('_runRealCameraProbeOnce('));
    assert.ok(childSrc.includes('lastRealProbe'));
    assert.ok(childSrc.includes('realStreamIsolated'));
    assert.ok(childSrc.includes('stopAllTracks(realStream)'));
    assert.ok(childSrc.includes('getIntPrefSafe("camoufox.camera.maxWidth"'));
    assert.ok(!childSrc.includes('getStringPrefSafe("camoufox.camera.maxWidth"'));

    // Reload / same-tab navigation safety: NEVER dedupe on outer contentWindow (WindowProxy reused across reloads)
    assert.ok(!childSrc.includes('installedWindows.has(xrayWin)'), 'child.sys.mjs must not dedupe on outer xrayWin (breaks reload)');
    assert.ok(childSrc.includes('installedInnerWindowIds'), 'child.sys.mjs must track innerWindowId per inner window');
    assert.ok(childSrc.includes('installedInnerWindowIds.delete('), 'child.sys.mjs must release innerWindowId in didDestroy');

    // Parent actor must forward all camera prefs & realProbe marker
    for (const pref of [
        'camoufox.camera.groupId',
        'camoufox.camera.maxWidth',
        'camoufox.camera.maxHeight',
        'camoufox.camera.maxFps',
        'camoufox.camera.videoInputCount',
        'camoufox.camera.realProbe',
        'camoufox.camera.realProbeDone'
    ]) {
        assert.ok(bootstrapSrc.includes(pref), `bootstrap.sys.mjs missing pref ${pref}`);
    }
});

test('camera/kernel files exist in repo and install.mjs is idempotent', () => {
    const kernelDir = path.join(REPO_ROOT, 'camera', 'kernel');
    for (const f of ['autoconfig.js', 'camoufox-cfg-snippet.js', 'bootstrap.sys.mjs', 'child.sys.mjs', 'install.mjs']) {
        assert.ok(fs.existsSync(path.join(kernelDir, f)), `missing camera/kernel/${f}`);
    }

    const tmpApp = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-kernel-install-'));
    try {
        const resDir = path.join(tmpApp, 'Contents', 'Resources');
        fs.mkdirSync(resDir, { recursive: true });
        fs.writeFileSync(path.join(resDir, 'camoufox.cfg'), '// Base Camoufox cfg\ndefaultPref("test.pref", 1);\n', 'utf8');

        const r1 = installKernelCamera({ targets: [tmpApp], kernelDir });
        assert.equal(r1.targetsCount, 1);
        assert.equal(r1.changedCount, 4);

        const cfgAfter1 = fs.readFileSync(path.join(resDir, 'camoufox.cfg'), 'utf8');
        const childAfter1 = fs.readFileSync(path.join(resDir, 'camera-inject', 'child.sys.mjs'), 'utf8');
        const bootAfter1 = fs.readFileSync(path.join(resDir, 'camera-inject', 'bootstrap.sys.mjs'), 'utf8');
        const autoAfter1 = fs.readFileSync(path.join(resDir, 'defaults', 'pref', 'autoconfig.js'), 'utf8');
        assert.ok(cfgAfter1.startsWith('//'), 'camoufox.cfg must start with // comment');
        assert.equal(cfgAfter1.split('CAMOUFOX KERNEL CAMERA INJECTION START').length - 1, 1);

        // Second run must be strictly idempotent (0 changes, identical files)
        const r2 = installKernelCamera({ targets: [tmpApp], kernelDir });
        assert.equal(r2.targetsCount, 1);
        assert.equal(r2.changedCount, 0);
        assert.equal(fs.readFileSync(path.join(resDir, 'camoufox.cfg'), 'utf8'), cfgAfter1);
        assert.equal(fs.readFileSync(path.join(resDir, 'camera-inject', 'child.sys.mjs'), 'utf8'), childAfter1);
        assert.equal(fs.readFileSync(path.join(resDir, 'camera-inject', 'bootstrap.sys.mjs'), 'utf8'), bootAfter1);
        assert.equal(fs.readFileSync(path.join(resDir, 'defaults', 'pref', 'autoconfig.js'), 'utf8'), autoAfter1);
    } finally {
        fs.rmSync(tmpApp, { recursive: true, force: true });
    }
});

test('writeFacecamDiskPack emits full auditable config.json schema for preset and fallback', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'facecam-test-'));
    try {
        const resPreset = writeFacecamDiskPack(
            'camoufox-test-m3',
            { width: 640, height: 480, fps: 30 },
            { idle: ['AAAA'], blink: ['BBBB'], turn: ['CCCC'] },
            {
                facecamRoot: tmpRoot,
                preset: {
                    presetId: 'mac-mbp14-m3-pro-12c-18g',
                    deviceModel: 'MacBook Pro 14" (M3 Pro, 2023)',
                    os: 'macos'
                }
            }
        );
        assert.equal(resPreset.ok, true);
        const cfgPreset = JSON.parse(fs.readFileSync(path.join(resPreset.dir, 'config.json'), 'utf8'));
        for (const k of ['width', 'height', 'fps', 'label', 'deviceId', 'groupId', 'maxWidth', 'maxHeight', 'maxFps', 'videoInputCount', 'cameraModel']) {
            assert.ok(k in cfgPreset, `config.json missing ${k}`);
        }
        assert.equal(cfgPreset.width, 640);
        assert.equal(cfgPreset.height, 480);
        assert.equal(cfgPreset.maxWidth, 1920);
        assert.equal(cfgPreset.maxHeight, 1080);
        assert.equal(cfgPreset.cameraModel.source, 'preset');
        assert.equal(cfgPreset.cameraModel.presetId, 'mac-mbp14-m3-pro-12c-18g');

        const resFallback = writeFacecamDiskPack(
            'camoufox-test-win',
            { width: 640, height: 480, fps: 30 },
            { idle: ['AAAA'] },
            {
                facecamRoot: tmpRoot,
                preset: null,
                os: 'windows'
            }
        );
        assert.equal(resFallback.ok, true);
        const cfgFallback = JSON.parse(fs.readFileSync(path.join(resFallback.dir, 'config.json'), 'utf8'));
        assert.equal(cfgFallback.cameraModel.source, 'fallback');
        assert.equal(cfgFallback.label, 'Integrated Camera');
        assert.notEqual(cfgFallback.deviceId, cfgPreset.deviceId);
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('child.sys.mjs keeps browser/OS camera indicator active via isolated shadow stream and survives reloads', () => {
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'child.sys.mjs'), 'utf8');

    // 1. Reload / same-tab navigation must never dedupe on outer WindowProxy
    assert.ok(!childSrc.includes('installedWindows.has(xrayWin)'), 'must not dedupe on outer xrayWin');
    assert.ok(childSrc.includes('installedInnerWindowIds'), 'must dedupe by innerWindowId');
    assert.ok(childSrc.includes('installedRealms'), 'must dedupe by inner-realm pageWin.Object');
    assert.ok(childSrc.includes('installedInnerWindowIds.delete('), 'must release innerWindowId in didDestroy');

    // 2. Must call native Xray WebIDL getUserMedia so browser red camera icon & macOS green dot activate
    assert.ok(
        childSrc.includes('xrayWin.MediaDevices.prototype.getUserMedia'),
        'must invoke native Xray WebIDL MediaDevices.prototype.getUserMedia'
    );
    assert.ok(childSrc.includes('xrayNativeGum.call(xrayMd'), 'must call native Xray getUserMedia on xrayMd');

    // 3. Guard against the race bug where `let result = "timeout"` killed the stream immediately on resolve
    assert.ok(!childSrc.includes('let result = "timeout"'), 'must NOT initialize result to "timeout" before race');
    assert.ok(childSrc.includes('let timedOut = false;'), 'must use an explicit timedOut flag');

    // 4. Must NOT skip native camera invocation when realProbeResult === "ok" (only honor explicit denied/notfound)
    assert.ok(
        childSrc.includes('cfg.realProbeDone && (cfg.realProbeResult === "denied" || cfg.realProbeResult === "notfound")'),
        'must only short-circuit persisted denied/notfound, never skip active indicator on ok'
    );

    // 5. Detached shadow stream lifecycle & strict isolation from returned synthetic stream
    assert.ok(childSrc.includes('this._shadowRealStreams = new Set()'), 'must track shadow real streams');
    assert.ok(childSrc.includes('this._shadowRealStreams.add(realStream)'), 'must keep shadow real stream alive');
    assert.ok(childSrc.includes('_bindShadowStreamLifecycle('), 'must bind shadow stream teardown to synthetic track stop/ended');
    assert.ok(childSrc.includes('this._stopAllShadowRealStreams()'), 'must stop all shadow real streams in didDestroy');
    assert.ok(childSrc.includes('pageStream !== probeOutcome.realStream'), 'must assert returned stream is strictly isolated from realStream');
    assert.ok(childSrc.includes('shadowCameraActive'), 'must expose shadowCameraActive diagnostic flag');
});

test('server.mjs loadCameraPack retries and falls back to disk pack instead of disabling camera', () => {
    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs'), 'utf8');
    const fnStart = serverSrc.indexOf('const loadCameraPack = async');
    assert.ok(fnStart >= 0, 'loadCameraPack must exist in server.mjs');
    const fnBody = serverSrc.slice(fnStart, fnStart + 2200);

    assert.ok(fnBody.includes('attempt < 2'), 'loadCameraPack must retry transient feed fetch failures');
    assert.ok(fnBody.includes('pack.idle.length > 0'), 'loadCameraPack must not cache empty idle packs');
    assert.ok(fnBody.includes("path.join(dir, 'idle.json')"), 'loadCameraPack must fall back to persisted disk idle.json');
    assert.ok(fnBody.includes("path.join(dir, 'actions.json')"), 'loadCameraPack must fall back to persisted disk actions.json');
});

test('server.mjs self-check enforces full-environment + shadowCameraActive invariants and periodic fallback', () => {
    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs'), 'utf8');
    const checkStart = serverSrc.indexOf('const runEnvironmentSelfCheck = async');
    assert.ok(checkStart > 0, 'runEnvironmentSelfCheck must exist in server.mjs');
    const checkEnd = serverSrc.indexOf('const runSelfCheckSafe =', checkStart);
    const checkBody = serverSrc.slice(checkStart, checkEnd > checkStart ? checkEnd : checkStart + 20000);

    for (const key of [
        'actorFilesPresent',
        'kernelOk',
        'framesGrowing',
        'gumLengthOk',
        'ownPropOnInstanceFalse',
        'ownPropOnEnumerateFalse',
        'enumLengthOk',
        'deviceSettingsMatch',
        'capabilitiesMatchModel',
        'realProbeValid',
        'shadowCameraActive',
        'realStreamIsolated',
        'webdriverFalse',
        'platformMatchesOs',
        'uaMatchesOs',
        'cameraOsMatchesPreset',
        'coresAndScreenValid'
    ]) {
        assert.ok(checkBody.includes(key), `runEnvironmentSelfCheck missing check: ${key}`);
    }
    assert.ok(checkBody.includes('fallbackEnvPage'), 'periodic self-check must fall back to open page env when probe tab is closed');
    assert.ok(serverSrc.includes('CAMERA_SELFCHECK_INTERVAL_MS'), 'must support configurable 30s periodic self-check interval');
});

test('installer wiring, probe.py gestures, and CameraSource panel alerts remain intact', () => {
    const syncSrc = fs.readFileSync(path.join(REPO_ROOT, 'ops', 'scripts', 'sync-studio-app.mjs'), 'utf8');
    const stageSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'scripts', 'stage-resources.mjs'), 'utf8');
    assert.ok(syncSrc.includes('installKernelCamera'), 'sync-studio-app.mjs must wire installKernelCamera');
    assert.ok(stageSrc.includes('installKernelCamera'), 'stage-resources.mjs must wire installKernelCamera');

    const probeSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'browser_camera', 'probe.py'), 'utf8');
    for (const action of ['left', 'right', 'up', 'down', 'nod', 'turn', 'mouth', 'blink', 'reset']) {
        assert.ok(probeSrc.includes(`'${action}'`) || probeSrc.includes(`"${action}"`), `probe.py missing gesture action ${action}`);
    }
    assert.ok(probeSrc.includes('cfx-probe-state'), 'probe.py must publish #cfx-probe-state for main-world self-check');

    const uiSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'src', 'components', 'CameraSource.tsx'), 'utf8');
    assert.ok(uiSrc.includes("'blink'") || uiSrc.includes('"blink"'), 'CameraSource.tsx must include blink gesture button');
    assert.ok(uiSrc.includes('camera-selfcheck-error'), 'CameraSource.tsx must render red self-check error badge');
    assert.ok(uiSrc.includes('role="alert"'), 'CameraSource.tsx must render alert toast on self-check failure');
});
