import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    DIFFUSION_PACK_EXPECTED_ACTION_FRAMES,
    DIFFUSION_PACK_EXPECTED_IDLE,
    DIFFUSION_PACK_REQUIRED_ACTIONS,
    deriveCameraIds,
    prepareFacecamDiskConfig,
    readVerifiedLocalDiffusionPack,
    resolveCameraModelForPreset,
    writeFacecamDiskPack
} from '../fingerprint/desktop/camera-fingerprint.mjs';
import { installKernelCamera } from '../camera/kernel/install.mjs';
import { mergeCameraSourcesDoc, syncCameraSourcesFile } from '../ops/scripts/sync-studio-app.mjs';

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

test('server.mjs loadCameraPack retries multi-node, logs pack.log/pack-error.json, and falls back to flat disk pack', () => {
    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs'), 'utf8');
    const fnStart = serverSrc.indexOf('const loadCameraPack = async');
    assert.ok(fnStart >= 0, 'loadCameraPack must exist in server.mjs');
    const fnEnd = serverSrc.indexOf('import {\n    FACECAM_ROOT', fnStart);
    const fnBody = serverSrc.slice(fnStart, fnEnd > fnStart ? fnEnd : fnStart + 4200);

    assert.ok(fnBody.includes('attempt < 2'), 'loadCameraPack must retry transient feed fetch failures');
    assert.ok(fnBody.includes('pack.idle.length > 0'), 'loadCameraPack must not cache empty idle packs');
    assert.ok(fnBody.includes('actionCount > 0'), 'loadCameraPack must reject empty-actions packs');
    assert.ok(fnBody.includes("path.join(dir, 'idle.json')"), 'loadCameraPack must fall back to persisted disk idle.json');
    assert.ok(fnBody.includes("path.join(dir, 'actions.json')"), 'loadCameraPack must fall back to persisted disk actions.json');
    assert.ok(serverSrc.includes('90000'), 'server.mjs pack timeout must be raised to 90000ms');
    assert.ok(serverSrc.includes('/tmp/facecam/pack.log'), 'server.mjs must write pack attempts to /tmp/facecam/pack.log');
    assert.ok(serverSrc.includes('/tmp/facecam/pack-error.json'), 'server.mjs must write /tmp/facecam/pack-error.json on failure');
    assert.ok(serverSrc.includes('192.168.3.10:8089') && serverSrc.includes('192.168.3.13:8089'), 'server.mjs must rotate across 192.168.3.10..13:8089');
    assert.ok(serverSrc.includes('该环境未加载动作帧包，请重启环境'), 'POST /api/camera/gesture must return 409 message when actions are missing');
});

test('server.mjs self-check enforces full-environment + shadowCameraActive + actionsLoaded invariants and periodic fallback', () => {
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
        'actionsLoaded',
        'webdriverFalse',
        'platformMatchesOs',
        'uaMatchesOs',
        'cameraOsMatchesPreset',
        'coresAndScreenValid'
    ]) {
        assert.ok(checkBody.includes(key), `runEnvironmentSelfCheck missing check: ${key}`);
    }
    assert.ok(checkBody.includes('动作帧未加载'), 'actionsLoaded failure must surface 动作帧未加载 for panel badge');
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

test('camera realism (FPN realm, AE <= 2.2% clamp, pacing/hidden fallback, metadata, constraints/audio, metrics pipeline) invariants hold', () => {
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'child.sys.mjs'), 'utf8');

    // 1. FPN: pageWin realm pixels, NEVER bare createImageData(
    assert.ok(childSrc.includes('pageWin.Uint8ClampedArray'), 'child.sys.mjs must use pageWin.Uint8ClampedArray for FPN');
    assert.ok(childSrc.includes('pageWin.ImageData'), 'child.sys.mjs must use pageWin.ImageData for FPN');
    assert.ok(!childSrc.includes('createImageData('), 'child.sys.mjs must NOT call createImageData(');

    // 2. AE: clamp <= 0.022, sceneMean scene-following, DEADBAND constant, decimated 6-frame metering, KP <= 0.08
    assert.ok(childSrc.includes('fpnError'), 'child.sys.mjs must expose fpnError diagnostic field');
    assert.ok(childSrc.includes('_kernelDiag.ae'), 'child.sys.mjs must write _kernelDiag.ae');
    assert.ok(childSrc.includes('sceneMean'), 'child.sys.mjs AE must track sceneMean');
    assert.ok(/\bDEADBAND\s*=/.test(childSrc), 'child.sys.mjs AE must declare DEADBAND constant');
    assert.ok(childSrc.includes('% 6 === 0'), 'child.sys.mjs AE must meter every 6 frames to prevent rAF overshoot');
    const kpMatch = childSrc.match(/\bKP\s*=\s*([0-9]+(?:\.[0-9]+)?)/);
    assert.ok(kpMatch && Number(kpMatch[1]) <= 0.08 + 1e-9, `child.sys.mjs AE KP must be <= 0.08, got ${kpMatch?.[1]}`);
    const clampMatch = childSrc.match(/\bAE_GAIN_CLAMP\s*=\s*([0-9]+(?:\.[0-9]+)?)/);
    let upperDelta = null;
    if (clampMatch) {
        upperDelta = Number(clampMatch[1]);
    } else {
        const gainMaxMatch = childSrc.match(/\bGAIN_MAX\s*=\s*([0-9]+(?:\.[0-9]+)?)/);
        assert.ok(gainMaxMatch, 'child.sys.mjs must declare AE_GAIN_CLAMP or numeric GAIN_MAX');
        upperDelta = Number(gainMaxMatch[1]) - 1;
    }
    assert.ok(
        Number.isFinite(upperDelta) && upperDelta > 0 && upperDelta <= 0.022 + 1e-9,
        `AE hard clamp upper bound must be > 0 and <= 0.022, got ${upperDelta}`
    );

    // 3. Pacing: requestAnimationFrame, captureStream() with NO fps argument (prevent Gecko beat aliasing), presentedFps/vsyncMs/pacing
    assert.ok(childSrc.includes('requestAnimationFrame'), 'child.sys.mjs must drive draw loop via requestAnimationFrame');
    const captureCalls = childSrc.match(/\.captureStream\([^)]*\)/g) || [];
    assert.ok(captureCalls.length >= 2, 'child.sys.mjs must invoke .captureStream()');
    for (const call of captureCalls) {
        assert.match(call, /^\.captureStream\(\s*\)$/, `captureStream must not pass fps arg to avoid beat aliasing: ${call}`);
    }
    for (const field of ['presentedFps', 'vsyncMs', 'pacing']) {
        assert.ok(childSrc.includes(field), `child.sys.mjs timing must expose ${field}`);
    }

    // 4. Hidden-tab fallback: document.hidden, visibilitychange, hiddenSwitches
    assert.ok(childSrc.includes('document.hidden'), 'child.sys.mjs must check document.hidden for background fallback');
    assert.ok(childSrc.includes('visibilitychange'), 'child.sys.mjs must listen to visibilitychange');
    assert.ok(childSrc.includes('hiddenSwitches'), 'child.sys.mjs timing must track hiddenSwitches');

    // 5 & 6. Track metadata: getSettings (deviceId/groupId/facingMode) & getCapabilities (maxWidth/maxHeight/maxFps)
    const metaStart = childSrc.indexOf('_patchVideoTrackMetadata(');
    assert.ok(metaStart > 0, '_patchVideoTrackMetadata must exist');
    const metaBody = childSrc.slice(metaStart, metaStart + 3200);
    for (const key of ['deviceId', 'groupId', 'facingMode', 'maxWidth', 'maxHeight', 'maxFps']) {
        assert.ok(metaBody.includes(key), `_patchVideoTrackMetadata missing ${key}`);
    }

    // 7 & 8. Constraints OverconstrainedError, exact branch, and lightweight synthetic audio track (NO AudioContext!)
    assert.ok(childSrc.includes('OverconstrainedError'), 'child.sys.mjs must support OverconstrainedError');
    assert.ok(childSrc.includes('raw.exact') || childSrc.includes('.exact'), 'child.sys.mjs must handle exact constraints');
    assert.ok(childSrc.includes('_attachSyntheticAudioTrack'), 'child.sys.mjs must attach lightweight synthetic audio track');
    assert.ok(!/new\s+.*AudioContext/i.test(childSrc), 'child.sys.mjs must NOT instantiate AudioContext');
    assert.ok(!childSrc.includes('MediaStreamAudioDestinationNode'), 'child.sys.mjs must NOT use MediaStreamAudioDestinationNode');

    // 11. Metrics collection pipeline: probe.py endpoints + collect_metrics.py CLI flags
    const probeSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'browser_camera', 'probe.py'), 'utf8');
    for (const token of ['/request-metrics', '/metrics-status', 'cfx-metrics']) {
        assert.ok(probeSrc.includes(token), `probe.py missing ${token}`);
    }
    const collectorPath = path.join(REPO_ROOT, 'camera', 'browser_camera', 'collect_metrics.py');
    assert.ok(fs.existsSync(collectorPath), 'camera/browser_camera/collect_metrics.py must exist');
    const collectorSrc = fs.readFileSync(collectorPath, 'utf8');
    for (const flag of ['--width', '--height', '--wait']) {
        assert.ok(collectorSrc.includes(flag), `collect_metrics.py must support ${flag}`);
    }
});

test('CamInjChild _startDrawLoop switches between raf and timeout pacing on document.hidden and maintains >= 28 fps', async () => {
    const prevActor = globalThis.JSWindowActorChild;
    const prevServices = globalThis.Services;
    globalThis.JSWindowActorChild = class {};
    globalThis.Services = {
        prefs: {
            getBoolPref: (_k, d) => d,
            getIntPref: (_k, d) => d,
            getStringPref: (_k, d) => d
        }
    };
    try {
        const { CamInjChild } = await import(`../camera/kernel/child.sys.mjs?t=${Date.now()}`);
        const child = new CamInjChild();
        const listeners = new Map();
        const rafTimers = new Map();
        let nextRafId = 1;
        const doc = {
            hidden: false,
            addEventListener(ev, fn) { listeners.set(ev, fn); },
            removeEventListener(ev) { listeners.delete(ev); }
        };
        const xrayWin = {
            document: doc,
            performance: { now: () => performance.now() },
            setTimeout: (fn, ms) => setTimeout(fn, ms),
            clearTimeout: (id) => clearTimeout(id),
            requestAnimationFrame: (cb) => {
                const id = nextRafId++;
                const t = setTimeout(() => {
                    rafTimers.delete(id);
                    cb(performance.now());
                }, 16);
                rafTimers.set(id, t);
                return id;
            },
            cancelAnimationFrame: (id) => {
                const t = rafTimers.get(id);
                if (t) clearTimeout(t);
                rafTimers.delete(id);
            }
        };
        child._xrayWin = xrayWin;
        child._pageWin = {};
        child._cfg.fps = 30;
        child._outFps = 30;
        let painted = 0;
        child._paintCurrentFrame = () => { painted += 1; return true; };
        child._publishKernelDiag = () => {};

        child._startDrawLoop();
        await new Promise((r) => setTimeout(r, 350));
        assert.equal(child._timing.pacing, 'raf', 'visible document must use raf pacing');
        assert.equal(child._timing.hiddenSwitches, 0);

        // Simulate tab moving to background (document.hidden = true + visibilitychange)
        doc.hidden = true;
        listeners.get('visibilitychange')?.();
        assert.equal(child._timing.pacing, 'timeout', 'hidden document must switch to timeout pacing');
        assert.equal(child._timing.hiddenSwitches, 1);

        const p0 = painted;
        const t0 = performance.now();
        await new Promise((r) => setTimeout(r, 1100));
        const hiddenDurSec = (performance.now() - t0) / 1000;
        const hiddenFps = (painted - p0) / hiddenDurSec;
        assert.ok(hiddenFps >= 28, `hidden timeout pacing must sustain >= 28 fps, got ${hiddenFps.toFixed(2)}`);
        assert.ok(child._kernelDiag.timing.presentedFps >= 28, `timing.presentedFps must be >= 28 while hidden, got ${child._kernelDiag.timing.presentedFps}`);

        // Simulate returning to foreground
        doc.hidden = false;
        listeners.get('visibilitychange')?.();
        assert.equal(child._timing.pacing, 'raf', 'visible document must switch back to raf pacing');
        assert.equal(child._timing.hiddenSwitches, 2);

        child._stopDrawLoop();
    } finally {
        globalThis.JSWindowActorChild = prevActor;
        globalThis.Services = prevServices;
    }
});

test('child.sys.mjs uses cover-fit aspect-ratio crop (never stretches faces) and exposes contentAspect/canvasAspect', async () => {
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'child.sys.mjs'), 'utf8');
    assert.ok(childSrc.includes('_computeCoverRect('), 'child.sys.mjs must define _computeCoverRect helper');
    assert.ok(childSrc.includes('Math.max(cw / fw, ch / fh)'), 'cover-fit must scale by Math.max(W/frameW, H/frameH)');
    assert.ok(childSrc.includes('drawW') && childSrc.includes('drawH'), 'cover-fit must compute drawW and drawH');
    assert.ok(childSrc.includes('contentAspect') && childSrc.includes('canvasAspect'), 'child.sys.mjs must expose contentAspect and canvasAspect');
    assert.ok(!childSrc.includes('ctx.drawImage(drawable, 0, 0, W, H)'), 'must not use bare ctx.drawImage(drawable, 0, 0, W, H)');
    assert.ok(!childSrc.includes('ctx.drawImage(drawable, 0, 0, dstW, dstH)'), 'must not use bare ctx.drawImage(drawable, 0, 0, dstW, dstH)');

    const prevActor = globalThis.JSWindowActorChild;
    const prevServices = globalThis.Services;
    globalThis.JSWindowActorChild = class {};
    globalThis.Services = {
        prefs: {
            getBoolPref: (_k, d) => d,
            getIntPref: (_k, d) => d,
            getStringPref: (_k, d) => d
        }
    };
    try {
        const { CamInjChild } = await import(`../camera/kernel/child.sys.mjs?cover=${Date.now()}`);
        const child = new CamInjChild();
        const calls = [];
        const mockCtx = { drawImage: (...args) => calls.push(args) };

        // 1) Matching aspect 960x720 -> 960x720 draws 1:1 without crop
        const r1 = child._drawCover(mockCtx, { width: 960, height: 720 }, 960, 720);
        assert.equal(r1.cropped, false);
        assert.equal(r1.dx, 0);
        assert.equal(r1.dy, 0);
        assert.equal(r1.drawW, 960);
        assert.equal(r1.drawH, 720);
        assert.equal(r1.contentAspect, r1.canvasAspect);
        assert.equal(child._kernelDiag.contentAspect, child._kernelDiag.canvasAspect);
        assert.deepEqual(calls[0].slice(1), [0, 0, 960, 720]);

        // 2) Wide canvas 960x720 -> 1280x720 crops top/bottom evenly (drawW=1280, drawH=960, dx=0, dy=-120)
        const r2 = child._drawCover(mockCtx, { width: 960, height: 720 }, 1280, 720);
        assert.equal(r2.cropped, true);
        assert.equal(r2.dx, 0);
        assert.equal(r2.dy, -120);
        assert.equal(r2.drawW, 1280);
        assert.equal(r2.drawH, 960);
        assert.equal(r2.contentAspect, 1.3333);
        assert.equal(r2.canvasAspect, 1.7778);
        assert.equal(child._kernelDiag.contentAspect, 1.3333);
        assert.equal(child._kernelDiag.canvasAspect, 1.7778);
        assert.deepEqual(calls[1].slice(1), [0, -120, 1280, 960]);

        // 3) Narrower canvas 1280x720 -> 960x720 crops left/right evenly (drawW=1280, drawH=720, dx=-160, dy=0)
        const r3 = child._drawCover(mockCtx, { width: 1280, height: 720 }, 960, 720);
        assert.equal(r3.cropped, true);
        assert.equal(r3.dx, -160);
        assert.equal(r3.dy, 0);
        assert.equal(r3.drawW, 1280);
        assert.equal(r3.drawH, 720);
        assert.equal(r3.contentAspect, 1.7778);
        assert.equal(r3.canvasAspect, 1.3333);
        assert.deepEqual(calls[2].slice(1), [-160, 0, 1280, 720]);
    } finally {
        globalThis.JSWindowActorChild = prevActor;
        globalThis.Services = prevServices;
    }
});

test('child.sys.mjs prevents solid-green canvas on resize/no-frame and tracks assetsPartial/missingActions', async () => {
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'child.sys.mjs'), 'utf8');
    for (const sym of ['_resizeCanvasIfNeeded(', '_paintBlackFallback(', 'canvasResizes', 'lastPaintAt', 'paintSkips', '"no_frame"', 'assetsPartial', 'missingActions']) {
        assert.ok(childSrc.includes(sym), `child.sys.mjs missing ${sym}`);
    }

    const prevActor = globalThis.JSWindowActorChild;
    const prevServices = globalThis.Services;
    globalThis.JSWindowActorChild = class {};
    globalThis.Services = {
        prefs: {
            getBoolPref: (_k, d) => d,
            getIntPref: (_k, d) => d,
            getStringPref: (_k, d) => d
        }
    };
    try {
        const { CamInjChild } = await import(`../camera/kernel/child.sys.mjs?green=${Date.now()}`);
        const child = new CamInjChild();
        const ops = [];
        const mockCtx = {
            globalCompositeOperation: 'source-over',
            globalAlpha: 1,
            fillStyle: '',
            save() {},
            restore() {},
            drawImage(...args) { ops.push(['draw', ...args.slice(1)]); },
            fillRect(...args) { ops.push(['fill', this.fillStyle, ...args]); },
            getImageData() { return { data: new Uint8ClampedArray(64) }; }
        };
        const mockCanvas = { width: 960, height: 720, isConnected: true };
        child._xrayWin = { document: { documentElement: { appendChild() {} } } };
        child._pageWin = {};
        child._canvas = mockCanvas;
        child._ctx = mockCtx;
        child._outWidth = 960;
        child._outHeight = 720;
        child._publishKernelDiag = () => {
            child._kernelDiag.lastPaintAt = child._lastPaintAt;
            child._kernelDiag.canvasResizes = child._canvasResizes;
            child._kernelDiag.paintSkips = child._paintSkips;
        };

        // 1) No usable drawable -> fills #000 (never blank/green), increments paintSkips, sets error="no_frame"
        const okEmpty = child._paintCurrentFrame(false);
        assert.equal(okEmpty, false);
        assert.equal(child._paintSkips, 1);
        assert.equal(child._kernelDiag.error, 'no_frame');
        assert.ok(child._lastPaintAt > 0);
        assert.deepEqual(ops[ops.length - 1], ['fill', '#000', 0, 0, 960, 720]);

        // 2) Usable idle frame clears "no_frame", and resize only fires on actual dim change + repaints synchronously
        const fakeBmp = { width: 1280, height: 720 };
        child._idleBitmaps = [fakeBmp];
        const okReal = child._paintCurrentFrame(false);
        assert.equal(okReal, true);
        assert.equal(child._kernelDiag.error, null);
        const sameResize = child._resizeCanvasIfNeeded(960, 720, true);
        assert.equal(sameResize, false);
        assert.equal(child._canvasResizes, 0);

        const framesBeforeResize = child._framesDrawn;
        child._outWidth = 1280;
        child._outHeight = 720;
        const changedResize = child._resizeCanvasIfNeeded(1280, 720, true);
        assert.equal(changedResize, true);
        assert.equal(child._canvasResizes, 1);
        assert.equal(child._framesDrawn, framesBeforeResize + 1, 'resize must repaint synchronously');

        // 3) assetsPartial & missingActions track incomplete vs complete 8-action packs
        child._idleRaw = ['AAAA'];
        child._actionsRaw = { left: ['L'], right: ['R'] };
        child._updateAssetsDiag();
        assert.equal(child._kernelDiag.assetsPartial, true);
        assert.deepEqual(child._kernelDiag.missingActions, ['blink', 'down', 'mouth', 'nod', 'turn', 'up']);

        child._actionsRaw = {
            blink: ['1'], down: ['2'], left: ['3'], mouth: ['4'],
            nod: ['5'], right: ['6'], turn: ['7'], up: ['8']
        };
        child._updateAssetsDiag();
        assert.equal(child._kernelDiag.assetsPartial, false);
        assert.deepEqual(child._kernelDiag.missingActions, []);
    } finally {
        globalThis.JSWindowActorChild = prevActor;
        globalThis.Services = prevServices;
    }
});

test('CamInjChild strictly obeys getUserMedia & applyConstraints (exact/min/max/ideal/aspectRatio/OverconstrainedError/telemetry)', async () => {
    const prevActor = globalThis.JSWindowActorChild;
    const prevServices = globalThis.Services;
    const prevCu = globalThis.Cu;
    globalThis.JSWindowActorChild = class {};
    globalThis.Services = {
        prefs: {
            getBoolPref: (_k, d) => d,
            getIntPref: (_k, d) => d,
            getStringPref: (_k, d) => d
        }
    };
    globalThis.Cu = {
        exportFunction: (fn) => fn,
        cloneInto: (obj) => structuredClone(obj)
    };
    try {
        const { CamInjChild } = await import(`../camera/kernel/child.sys.mjs?constraints=${Date.now()}`);
        const child = new CamInjChild();

        class MockOverconstrainedError extends Error {
            constructor(constraint, msg) {
                super(msg || constraint);
                this.name = 'OverconstrainedError';
                this.constraint = constraint;
            }
        }
        class MockDOMException extends Error {
            constructor(msg, name) {
                super(msg);
                this.name = name || 'DOMException';
            }
        }
        const mockTrack = () => ({
            kind: 'video',
            id: 'v0',
            readyState: 'live',
            getSettings() { return {}; },
            getCapabilities() { return {}; },
            stop() {}
        });
        const mockCanvas = {
            width: 1280,
            height: 720,
            isConnected: true,
            setAttribute() {},
            style: {},
            getContext() {
                return {
                    globalCompositeOperation: 'source-over',
                    globalAlpha: 1,
                    fillStyle: '',
                    save() {},
                    restore() {},
                    drawImage() {},
                    fillRect() {},
                    getImageData() { return { data: new Uint8ClampedArray(64) }; }
                };
            },
            captureStream() {
                const tr = mockTrack();
                return {
                    getVideoTracks: () => [tr],
                    getAudioTracks: () => [],
                    getTracks: () => [tr]
                };
            }
        };
        const pageWin = {
            Object,
            Array,
            Promise,
            Error,
            TypeError,
            DOMException: MockDOMException,
            OverconstrainedError: MockOverconstrainedError,
            MediaStream: class { getVideoTracks() { return []; } getAudioTracks() { return []; } getTracks() { return []; } }
        };
        child._pageWin = pageWin;
        child._xrayWin = {
            document: {
                hidden: false,
                documentElement: { appendChild() {} },
                createElement: () => mockCanvas,
                addEventListener() {},
                removeEventListener() {}
            },
            performance: { now: () => performance.now() },
            setTimeout: (fn, ms) => setTimeout(fn, ms),
            clearTimeout: (id) => clearTimeout(id)
        };
        child._cfg = {
            width: 1280,
            height: 720,
            fps: 30,
            label: 'FaceTime HD Camera',
            deviceId: 'dev-1',
            groupId: 'grp-1',
            maxWidth: 1920,
            maxHeight: 1080,
            maxFps: 30,
            videoInputCount: 1,
            realProbe: false,
            realProbeDone: false,
            realProbeResult: ''
        };
        child._outWidth = 1280;
        child._outHeight = 720;
        child._outFps = 30;
        child._paintCurrentFrame = () => true;
        child._startDrawLoop = () => {};
        child._markReady();

        // 1) Priority: exact > min/max > ideal > default, fractional frameRate preserved
        const s24 = await child._handleGetUserMedia({
            video: { width: { ideal: 960 }, height: { ideal: 720 }, frameRate: { exact: 24 } }
        });
        const t24 = s24.getVideoTracks()[0];
        assert.equal(t24.getSettings().width, 960);
        assert.equal(t24.getSettings().height, 720);
        assert.equal(t24.getSettings().frameRate, 24);
        assert.equal(t24.getSettings().aspectRatio, 1.3333);
        assert.equal(pageWin.__CAMERA_KERNEL__, undefined, '__CAMERA_KERNEL__ must not be exposed on pageWin');
        assert.equal(pageWin.__CAMERA_GESTURE__, undefined, '__CAMERA_GESTURE__ must not be exposed on pageWin');
        assert.deepEqual(child._kernelDiag.requested, {
            width: { ideal: 960 },
            height: { ideal: 720 },
            frameRate: { exact: 24 },
            aspectRatio: null
        });
        assert.deepEqual(child._kernelDiag.applied, {
            width: 960,
            height: 720,
            frameRate: 24,
            aspectRatio: 1.3333
        });

        // 2) getCapabilities derives aspectRatio from [minW/maxH, maxW/minH] instead of hardcoded 0.5..2.0
        const caps = t24.getCapabilities();
        assert.deepEqual(caps.width, { min: 160, max: 1920 });
        assert.deepEqual(caps.height, { min: 120, max: 1080 });
        assert.deepEqual(caps.frameRate, { min: 1, max: 30 });
        assert.deepEqual(caps.aspectRatio, {
            min: Number((160 / 1080).toFixed(4)),
            max: Number((1920 / 120).toFixed(4))
        });

        // 3) aspectRatio-only joint solve: { aspectRatio: 1.5 } -> 1080x720 (exact 1.5)
        const sAr = await child._handleGetUserMedia({ video: { aspectRatio: 1.5 } });
        const arSet = sAr.getVideoTracks()[0].getSettings();
        assert.equal(arSet.width, 1080);
        assert.equal(arSet.height, 720);
        assert.equal(arSet.aspectRatio, 1.5);

        // 4) Conflicting exact width/height + aspectRatio -> OverconstrainedError('aspectRatio')
        await assert.rejects(
            () => child._handleGetUserMedia({
                video: { width: { exact: 1280 }, height: { exact: 720 }, aspectRatio: { exact: 1.5 } }
            }),
            (err) => err?.name === 'OverconstrainedError' && err?.constraint === 'aspectRatio'
        );
        // Failed constraint must not clobber previously applied state
        assert.equal(child._outWidth, 1080);
        assert.equal(child._outHeight, 720);

        // 5) Out-of-range exact width / frameRate -> OverconstrainedError with exact constraint name
        await assert.rejects(
            () => child._handleGetUserMedia({ video: { width: { exact: 4000 } } }),
            (err) => err?.name === 'OverconstrainedError' && err?.constraint === 'width'
        );
        await assert.rejects(
            () => child._handleGetUserMedia({ video: { frameRate: { exact: 120 } } }),
            (err) => err?.name === 'OverconstrainedError' && err?.constraint === 'frameRate'
        );

        // 6) ideal out-of-range clamps cleanly without throwing
        const sIdeal = await child._handleGetUserMedia({ video: { frameRate: { ideal: 120 }, width: { ideal: 9999 } } });
        assert.equal(sIdeal.getVideoTracks()[0].getSettings().frameRate, 30);
        assert.equal(sIdeal.getVideoTracks()[0].getSettings().width, 1920);

        // 7) applyConstraints updates frameRate live & preserves current dimensions; invalid exact rejects cleanly
        const sLive = await child._handleGetUserMedia({ video: { width: 1280, height: 720, frameRate: 30 } });
        const trLive = sLive.getVideoTracks()[0];
        assert.equal(trLive.getSettings().frameRate, 30);
        await trLive.applyConstraints({ frameRate: 15 });
        assert.equal(trLive.getSettings().frameRate, 15);
        assert.equal(trLive.getSettings().width, 1280);
        assert.equal(trLive.getSettings().height, 720);
        assert.deepEqual(trLive.getConstraints(), { frameRate: 15 });
        assert.equal(pageWin.__CAMERA_KERNEL__, undefined);
        assert.equal(child._kernelDiag.applied.frameRate, 15);

        await assert.rejects(
            () => trLive.applyConstraints({ frameRate: { exact: 120 } }),
            (err) => err?.name === 'OverconstrainedError' && err?.constraint === 'frameRate'
        );
        assert.equal(trLive.getSettings().frameRate, 15, 'rejected applyConstraints must keep previous frameRate');

        // 8) advanced array applies satisfiable entry and skips unsatisfiable entry
        const sAdv = await child._handleGetUserMedia({
            video: {
                width: { min: 640, max: 1920 },
                advanced: [
                    { width: 4000 },
                    { width: 1280, height: 960, frameRate: 24 }
                ]
            }
        });
        const advSet = sAdv.getVideoTracks()[0].getSettings();
        assert.equal(advSet.width, 1280);
        assert.equal(advSet.height, 960);
        assert.equal(advSet.frameRate, 24);
    } finally {
        globalThis.JSWindowActorChild = prevActor;
        globalThis.Services = prevServices;
        globalThis.Cu = prevCu;
    }
});

test('CamInjChild phase-accumulator draw loop matches 10/15/24/30fps accurately on 60Hz rAF and keeps action duration fps-invariant', async () => {
    const prevActor = globalThis.JSWindowActorChild;
    const prevServices = globalThis.Services;
    globalThis.JSWindowActorChild = class {};
    globalThis.Services = {
        prefs: {
            getBoolPref: (k, d) => (k === 'camoufox.camera.timingJitter' ? false : d),
            getIntPref: (_k, d) => d,
            getStringPref: (_k, d) => d
        }
    };
    try {
        const { CamInjChild } = await import(`../camera/kernel/child.sys.mjs?pacing=${Date.now()}`);
        const child = new CamInjChild();
        let rafCb = null;
        let simNow = 0;
        child._xrayWin = {
            document: { hidden: false, addEventListener() {}, removeEventListener() {} },
            performance: { now: () => simNow },
            setTimeout: (fn, ms) => setTimeout(fn, ms),
            clearTimeout: (id) => clearTimeout(id),
            requestAnimationFrame: (cb) => { rafCb = cb; return 1; },
            cancelAnimationFrame: () => { rafCb = null; }
        };
        child._pageWin = {};
        child._publishKernelDiag = () => {};

        let paints = 0;
        child._paintCurrentFrame = () => { paints += 1; return true; };
        child._startDrawLoop();

        const step60Hz = (seconds) => {
            const ticks = Math.round(seconds * 60);
            const dt = 1000 / 60;
            for (let i = 0; i < ticks; i += 1) {
                simNow += dt;
                if (rafCb) {
                    const cb = rafCb;
                    rafCb = null;
                    cb(simNow);
                }
            }
        };

        for (const targetFps of [10, 15, 24, 30]) {
            child._outFps = targetFps;
            child._resetDrawPacing();
            // Warm up 0.2s
            step60Hz(0.2);
            const p0 = paints;
            step60Hz(5.0);
            const measuredFps = (paints - p0) / 5.0;
            const relErr = Math.abs(measuredFps - targetFps) / targetFps;
            assert.ok(
                relErr <= 0.05,
                `60Hz rAF phase accumulator for ${targetFps}fps got ${measuredFps.toFixed(2)}fps (err=${(relErr * 100).toFixed(2)}%)`
            );
        }
        child._stopDrawLoop();

        // Action wall-clock duration invariance: 32 frames at 15fps vs 30fps share exact same wall-clock holdMs & ping-pong sweep
        child._actionsRaw = { turn: Array.from({ length: 32 }, (_, i) => `f${i}`) };
        const fakeFrames = Array.from({ length: 32 }, (_, i) => ({ id: i, width: 640, height: 480 }));
        child._actionBitmaps.set('turn', fakeFrames);
        child._outFps = 15;
        child._triggerAction('turn', 2000);
        const dur15 = child._actionUntil - child._actionStartedAt;
        child._outFps = 30;
        child._triggerAction('turn', 2000);
        const dur30 = child._actionUntil - child._actionStartedAt;
        assert.equal(dur15, dur30, 'action wall-clock duration must not drift between 15fps and 30fps');
        // Ping-pong picks valid frame across >2s without stalling or out-of-bounds
        const fStart = child._pickPingPongFrame(fakeFrames, 0, 1000 / 30);
        const fPeak = child._pickPingPongFrame(fakeFrames, Math.ceil(31 * (1000 / 30)), 1000 / 30);
        const fReturn = child._pickPingPongFrame(fakeFrames, Math.ceil(62 * (1000 / 30)), 1000 / 30);
        const fLoop = child._pickPingPongFrame(fakeFrames, Math.ceil(70 * (1000 / 30)), 1000 / 30);
        assert.equal(fStart.id, 0);
        assert.equal(fPeak.id, 31);
        assert.equal(fReturn.id, 0);
        assert.equal(fLoop.id, 8);
    } finally {
        globalThis.JSWindowActorChild = prevActor;
        globalThis.Services = prevServices;
    }
});

test('sensor realism upgrades (1/f pink noise, Y/Cb/Cr chroma, deviceId PRNU, Poisson-Gaussian, vignette, focus breathing) hold invariants', async () => {
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'child.sys.mjs'), 'utf8');
    const probeSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'browser_camera', 'probe.py'), 'utf8');
    const collectorSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'browser_camera', 'collect_metrics.py'), 'utf8');

    // Source-level invariants for all 6 sensor realism stages
    assert.ok(childSrc.includes('_stepTemporalPinkNoise'), 'child.sys.mjs must implement aperiodic 1/f pink temporal noise');
    assert.ok(!childSrc.includes('const POOL_SIZE = 8;'), 'old 8-frame fixed temporal rotation must be replaced');
    assert.ok(childSrc.includes('_hashDeviceSeed'), 'child.sys.mjs must derive PRNU seed from deviceId');
    assert.ok(childSrc.includes('cbGrid') && childSrc.includes('crGrid'), 'child.sys.mjs must generate Y/Cb/Cr decoupled chroma noise');
    assert.ok(childSrc.includes('SHOT_ALPHA') && childSrc.includes('READ_PINK_ALPHA'), 'child.sys.mjs must apply Poisson-Gaussian shot + read noise');
    assert.ok(childSrc.includes('_ensureVignetteTexture'), 'child.sys.mjs must generate radial lens vignette');
    assert.ok(childSrc.includes('_nextFocusBreathingScale'), 'child.sys.mjs must apply smooth focus breathing');

    for (const token of ['computeTemporalWelchPsd', 'computeChromaNoiseMetrics', 'computePoissonGaussianMetrics', 'computeRadialMtfRollOff', '_evaluate_and_record_prnu']) {
        assert.ok(probeSrc.includes(token), `probe.py missing sensor realism probe ${token}`);
    }
    for (const token of ['temporalPsd', 'chromaNoise', 'prnu', 'poissonGaussian', 'vignette', 'focusMtf']) {
        assert.ok(collectorSrc.includes(token), `collect_metrics.py missing sensor realism metric ${token}`);
    }

    // Behavioral checks on CamInjChild: PRNU deviceId determinism/isolation, vignette optical ratio/AE atten, focus breathing excursion
    const prevActor = globalThis.JSWindowActorChild;
    const prevServices = globalThis.Services;
    globalThis.JSWindowActorChild = class {};
    globalThis.Services = {
        prefs: {
            getBoolPref: (_k, d) => d,
            getIntPref: (_k, d) => d,
            getStringPref: (_k, d) => d
        }
    };
    try {
        const { CamInjChild } = await import(`../camera/kernel/child.sys.mjs?realism=${Date.now()}`);
        const makeMockEnv = () => {
            const created = [];
            const pageWin = {
                Uint8ClampedArray,
                ImageData: class { constructor(data, w, h) { this.data = data; this.width = w; this.height = h; } }
            };
            const xrayWin = {
                document: {
                    createElement() {
                        const c = {
                            width: 0,
                            height: 0,
                            _lastImg: null,
                            getContext() {
                                return {
                                    putImageData(img) { c._lastImg = img; },
                                    drawImage() {},
                                    globalCompositeOperation: 'source-over',
                                    globalAlpha: 1
                                };
                            }
                        };
                        created.push(c);
                        return c;
                    }
                }
            };
            return { pageWin, xrayWin, created };
        };

        const childA1 = new CamInjChild();
        const envA1 = makeMockEnv();
        childA1._pageWin = envA1.pageWin;
        childA1._xrayWin = envA1.xrayWin;
        childA1._cfg.deviceId = 'DEV_ALPHA_0001=';
        const fpnA1 = childA1._ensureFpnTexture(64, 48);
        assert.ok(fpnA1 && fpnA1._lastImg, 'PRNU texture must be created');

        const childA2 = new CamInjChild();
        const envA2 = makeMockEnv();
        childA2._pageWin = envA2.pageWin;
        childA2._xrayWin = envA2.xrayWin;
        childA2._cfg.deviceId = 'DEV_ALPHA_0001=';
        const fpnA2 = childA2._ensureFpnTexture(64, 48);

        const childB = new CamInjChild();
        const envB = makeMockEnv();
        childB._pageWin = envB.pageWin;
        childB._xrayWin = envB.xrayWin;
        childB._cfg.deviceId = 'DEV_BETA_9999=';
        const fpnB = childB._ensureFpnTexture(64, 48);

        const pearson = (d1, d2) => {
            let m1 = 0, m2 = 0, n = 0;
            for (let i = 0; i < d1.length; i += 4) { m1 += d1[i]; m2 += d2[i]; n += 1; }
            m1 /= n; m2 /= n;
            let num = 0, s1 = 0, s2 = 0;
            for (let i = 0; i < d1.length; i += 4) {
                const a = d1[i] - m1, b = d2[i] - m2;
                num += a * b; s1 += a * a; s2 += b * b;
            }
            return num / Math.sqrt(s1 * s2);
        };
        const sameNcc = pearson(fpnA1._lastImg.data, fpnA2._lastImg.data);
        const diffNcc = pearson(fpnA1._lastImg.data, fpnB._lastImg.data);
        assert.ok(sameNcc > 0.999, `same deviceId PRNU must match across restarts (got ${sameNcc})`);
        assert.ok(Math.abs(diffNcc) < 0.05, `different deviceId PRNU must be uncorrelated (got ${diffNcc})`);

        // Verify chroma channels are NOT grayscale copies (R != B)
        let chromaDiffCount = 0;
        for (let i = 0; i < fpnA1._lastImg.data.length; i += 4) {
            if (fpnA1._lastImg.data[i] !== fpnA1._lastImg.data[i + 2]) chromaDiffCount += 1;
        }
        assert.ok(chromaDiffCount > 100, 'PRNU must contain decoupled chroma channels');

        // Verify radial vignette optical ratio in [0.89, 0.92] (and [0.85, 0.93]) across both 160x120 and 960x720, plus AE ROI attenuation < 1.5%
        for (const [vw, vh] of [[160, 120], [960, 720]]) {
            const vig = childA1._ensureVignetteTexture(vw, vh);
            assert.ok(vig && childA1._vignetteStats, `vignette texture & stats must exist for ${vw}x${vh}`);
            assert.ok(
                childA1._vignetteStats.cornerCenterRatio >= 0.89 && childA1._vignetteStats.cornerCenterRatio <= 0.92,
                `vignette cornerCenterRatio out of [0.89, 0.92] at ${vw}x${vh}: ${childA1._vignetteStats.cornerCenterRatio}`
            );
            assert.equal(childA1._vignetteStats.cornersRatio.length, 4);
            for (const cr of childA1._vignetteStats.cornersRatio) {
                assert.ok(cr >= 0.89 && cr <= 0.92, `individual corner ratio out of [0.89, 0.92] at ${vw}x${vh}: ${cr}`);
            }
            assert.ok(
                childA1._vignetteStats.aeRoiAttenPct < 1.5,
                `vignette AE ROI attenuation must be < 1.5% at ${vw}x${vh}, got ${childA1._vignetteStats.aeRoiAttenPct}%`
            );
        }

        // Verify focus breathing smooth excursion in [0.15%, 0.35%] with no step jumps across 10s (300 frames)
        let minS = Infinity, maxS = -Infinity, prevS = null, maxStep = 0;
        for (let f = 0; f < 300; f += 1) {
            const s = childA1._nextFocusBreathingScale(100000 + f * 33.333);
            if (s < minS) minS = s;
            if (s > maxS) maxS = s;
            if (prevS !== null) maxStep = Math.max(maxStep, Math.abs(s - prevS) * 100);
            prevS = s;
        }
        const excursionPct = (maxS - minS) * 100;
        assert.ok(excursionPct >= 0.15 && excursionPct <= 0.35, `focus breathing excursionPct=${excursionPct}`);
        assert.ok(maxStep <= 0.05, `focus breathing must be smooth without step jumps (maxStep=${maxStep}%)`);
    } finally {
        globalThis.JSWindowActorChild = prevActor;
        globalThis.Services = prevServices;
    }
});

test('runtime geometry gate (pack_ops gates, backgroundDiff/backgroundEdgeShiftPx/faceGradientP95, camera_geometry_gate telemetry) invariants hold', async () => {
    // 1. Regression guard: retired LivePortrait build_gestures_retarget.py is gone and pack_ops.py owns generation gates
    assert.equal(
        fs.existsSync(path.join(REPO_ROOT, 'camera', 'scripts', 'build_gestures_retarget.py')),
        false,
        'retired build_gestures_retarget.py must stay deleted'
    );
    const packOpsSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'live', 'pack_ops.py'), 'utf8');
    for (const sym of ['evaluate_generation_gates', 'GATE_BG_DIFF_MAX', 'GATE_EDGE_SHIFT_MAX_PX', 'GATE_FACE_GRAD_MIN_P95']) {
        assert.ok(packOpsSrc.includes(sym), `pack_ops.py missing geometry gate symbol ${sym}`);
    }

    // 2. collect_metrics.py must declare all three geometry gate metrics and thresholds and fail on violation
    const collectorSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'browser_camera', 'collect_metrics.py'), 'utf8');
    for (const token of ['backgroundDiff', 'backgroundEdgeShiftPx', 'faceGradientP95', '<= 1.0', '<= 2.0', '>= 85']) {
        assert.ok(collectorSrc.includes(token), `collect_metrics.py missing geometry gate token ${token}`);
    }

    // 3. probe.py must compute geometryGate, render diagnostic panel #geomDiag, and emit camera_geometry_gate telemetry
    const probeSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'browser_camera', 'probe.py'), 'utf8');
    for (const token of ['backgroundDiff', 'backgroundEdgeShiftPx', 'faceGradientP95', 'camera-geometry-diag', 'camera_geometry_gate']) {
        assert.ok(probeSrc.includes(token), `probe.py missing geometry gate token ${token}`);
    }

    // 4. camera-telemetry.mjs ALLOWED_KEYS must contain camera_geometry_gate and round-trip numeric fields cleanly
    const { ALLOWED_KEYS, createCameraTelemetry } = await import('../fingerprint/desktop/camera-telemetry.mjs');
    assert.ok(Array.isArray(ALLOWED_KEYS.camera_geometry_gate), 'ALLOWED_KEYS must include camera_geometry_gate');
    assert.deepEqual(
        [...ALLOWED_KEYS.camera_geometry_gate],
        ['backgroundDiff', 'edgeShiftPx', 'faceP95', 'ok']
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cam-geom-tel-'));
    try {
        const tel = createCameraTelemetry({ dataDir: tmpDir });
        const rec = tel.record('camera_geometry_gate', {
            backgroundDiff: 0.77,
            edgeShiftPx: 0.71,
            faceP95: 109.37,
            ok: true,
            extraShouldDrop: 'nope'
        }, { profileKey: 'camoufox-test-geom' });
        assert.equal(rec.event, 'camera_geometry_gate');
        assert.match(rec.profile_hash, /^[0-9a-f]{12}$/);
        assert.equal(rec.backgroundDiff, 0.77);
        assert.equal(rec.edgeShiftPx, 0.71);
        assert.equal(rec.faceP95, 109.37);
        assert.equal(rec.ok, true);
        assert.equal(rec.dropped_keys, 1);

        const q = tel.query({ window: '24h' });
        assert.equal(q.byEvent.camera_geometry_gate.total, 1);
        assert.equal(q.byEvent.camera_geometry_gate.ok, 1);
        assert.equal(q.latestGeometryGate.faceP95, 109.37);
        tel.close();
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('rAF-stall watchdog (PAINT_STALL_MS=400, blur/focus, 3-rAF recovery, sync paint, camera_pacing_switch) prevents unfocused freeze', async () => {
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'child.sys.mjs'), 'utf8');
    // Strip JS comments so commenting out the watchdog block breaks anti-regression checks
    const uncommentedSrc = childSrc
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|[^:])\/\/[^\n]*/g, '$1');

    // 1. Source-level invariants (active, non-commented code)
    assert.ok(uncommentedSrc.includes('PAINT_STALL_MS = 400'), 'child.sys.mjs must define PAINT_STALL_MS = 400');
    assert.ok(uncommentedSrc.includes('WATCHDOG_INTERVAL_MS = 250'), 'child.sys.mjs must define WATCHDOG_INTERVAL_MS = 250');
    assert.ok(uncommentedSrc.includes('RAF_RECOVER_CONSECUTIVE = 3'), 'child.sys.mjs must define RAF_RECOVER_CONSECUTIVE = 3');
    assert.ok(uncommentedSrc.includes('lastPaintAt'), 'child.sys.mjs must expose lastPaintAt');
    assert.ok(uncommentedSrc.includes('pacingSwitches'), 'child.sys.mjs must expose pacingSwitches');
    assert.ok(uncommentedSrc.includes('lastPacingSwitch'), 'child.sys.mjs must expose lastPacingSwitch');
    assert.ok(uncommentedSrc.includes('addEventListener("blur"'), 'child.sys.mjs must listen for window blur');
    assert.ok(uncommentedSrc.includes('addEventListener("focus"'), 'child.sys.mjs must listen for window focus');
    assert.ok(uncommentedSrc.includes('addEventListener("visibilitychange"'), 'child.sys.mjs must listen for visibilitychange');

    // Immediate synchronous _paintCurrentFrame(true) inside _applyPackPayload
    const applyMatch = uncommentedSrc.match(/async _applyPackPayload\(data\)[\s\S]*?_markReady\(\);/);
    assert.ok(applyMatch && applyMatch[0].includes('this._paintCurrentFrame(true)'), '_applyPackPayload must synchronously call this._paintCurrentFrame(true)');

    // Negative assertion: pacing MUST NOT rely solely on document.hidden — active watchdog + blur MUST co-drive timeout transitions
    assert.ok(
        /stallMs\s*>\s*PAINT_STALL_MS[\s\S]{0,160}switchPacing\("timeout",\s*"watchdog_stall"\)/.test(uncommentedSrc),
        'active watchdog must switch pacing to timeout ("watchdog_stall") when stallMs > PAINT_STALL_MS (must not rely solely on document.hidden)'
    );
    assert.ok(
        uncommentedSrc.includes('scheduleWatchdog()'),
        'draw loop must actively schedule the 250ms watchdog timer'
    );
    assert.ok(
        /switchPacing\("timeout",\s*"blur"\)/.test(uncommentedSrc),
        'window blur listener must actively switch pacing to timeout ("blur")'
    );

    // 2. Telemetry whitelist check for camera_pacing_switch
    const { ALLOWED_KEYS, createCameraTelemetry } = await import('../fingerprint/desktop/camera-telemetry.mjs');
    assert.deepEqual([...ALLOWED_KEYS.camera_pacing_switch], ['pacing', 'reason']);
    const tmpTelDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cam-pacing-tel-'));
    try {
        const tel = createCameraTelemetry({ dataDir: tmpTelDir });
        const rec = tel.record('camera_pacing_switch', {
            pacing: 'timeout',
            reason: 'watchdog_stall',
            secretPath: '/Users/me/secret.jpg'
        }, { profileKey: 'camoufox-test-pacing' });
        assert.equal(rec.event, 'camera_pacing_switch');
        assert.equal(rec.pacing, 'timeout');
        assert.equal(rec.reason, 'watchdog_stall');
        assert.equal(rec.dropped_keys, 1);
        tel.close();
    } finally {
        fs.rmSync(tmpTelDir, { recursive: true, force: true });
    }

    // 3. Behavioral test: document.hidden === false, freeze rAF > 450ms -> watchdog switches to timeout (>=28 fps),
    //    resume 3 consecutive rAFs -> recovers to raf; plus blur -> immediate timeout -> focus + 3 rAFs -> raf
    const prevActor = globalThis.JSWindowActorChild;
    const prevServices = globalThis.Services;
    globalThis.JSWindowActorChild = class {};
    globalThis.Services = {
        prefs: {
            getBoolPref: (_k, d) => d,
            getIntPref: (_k, d) => d,
            getStringPref: (_k, d) => d
        }
    };
    try {
        const { CamInjChild } = await import(`../camera/kernel/child.sys.mjs?watchdog=${Date.now()}`);
        const child = new CamInjChild();
        const docListeners = new Map();
        const winListeners = new Map();
        const rafTimers = new Map();
        const frozenRafQueue = [];
        let rafFrozen = false;
        let nextRafId = 1;

        const doc = {
            hidden: false,
            addEventListener(ev, fn) { docListeners.set(ev, fn); },
            removeEventListener(ev) { docListeners.delete(ev); }
        };
        const xrayWin = {
            document: doc,
            addEventListener(ev, fn) { winListeners.set(ev, fn); },
            removeEventListener(ev) { winListeners.delete(ev); },
            performance: { now: () => performance.now() },
            setTimeout: (fn, ms) => setTimeout(fn, ms),
            clearTimeout: (id) => clearTimeout(id),
            requestAnimationFrame: (cb) => {
                const id = nextRafId++;
                if (rafFrozen) {
                    frozenRafQueue.push({ id, cb });
                    return id;
                }
                const t = setTimeout(() => {
                    rafTimers.delete(id);
                    cb(performance.now());
                }, 16);
                rafTimers.set(id, t);
                return id;
            },
            cancelAnimationFrame: (id) => {
                const t = rafTimers.get(id);
                if (t) clearTimeout(t);
                rafTimers.delete(id);
                const qi = frozenRafQueue.findIndex((item) => item.id === id);
                if (qi >= 0) frozenRafQueue.splice(qi, 1);
            }
        };

        child._xrayWin = xrayWin;
        child._pageWin = {};
        child._cfg.fps = 30;
        child._outFps = 30;
        let painted = 0;
        child._paintCurrentFrame = () => { painted += 1; return true; };
        child._publishKernelDiag = () => {};

        try {
            child._startDrawLoop();
            await new Promise((r) => setTimeout(r, 150));
            assert.equal(child._timing.pacing, 'raf');
            assert.equal(child._timing.pacingSwitches, 0);
            assert.equal(winListeners.has('blur'), true, 'blur listener must be registered');
            assert.equal(winListeners.has('focus'), true, 'focus listener must be registered');

            // Freeze rAF WITHOUT setting document.hidden=true and WITHOUT dispatching blur
            rafFrozen = true;
            for (const t of rafTimers.values()) clearTimeout(t);
            rafTimers.clear();

            // Wait > 450ms (PAINT_STALL_MS=400 + WATCHDOG_INTERVAL_MS=250)
            await new Promise((r) => setTimeout(r, 750));
            assert.equal(doc.hidden, false, 'document.hidden must remain false throughout watchdog stall test');
            assert.equal(child._timing.pacing, 'timeout', 'watchdog must switch stalled raf to timeout when document.hidden===false');
            assert.equal(child._timing.pacingSwitches, 1, 'pacingSwitches must increment to 1 on watchdog stall');
            assert.equal(child._lastPacingSwitch?.reason, 'watchdog_stall');

            // Sustain >= 28 fps while rAF remains frozen and document.hidden === false
            const p0 = painted;
            const t0 = performance.now();
            await new Promise((r) => setTimeout(r, 650));
            const timeoutFps = (painted - p0) / ((performance.now() - t0) / 1000);
            assert.equal(child._timing.pacing, 'timeout', 'must stay in timeout while rAF is frozen');
            assert.ok(timeoutFps >= 28, `watchdog timeout pacing must sustain >= 28 fps, got ${timeoutFps.toFixed(2)}`);

            // Resume rAF manually step-by-step: 1st and 2nd callbacks stay in timeout, 3rd recovers to raf
            assert.ok(frozenRafQueue.length >= 1, 'lightweight rAF recovery probe must be queued while in timeout');
            const flushOneProbe = (ts) => {
                const next = frozenRafQueue.shift();
                assert.ok(next, 'expected queued rAF probe');
                next.cb(ts);
            };
            const baseTs = performance.now();
            flushOneProbe(baseTs);
            assert.equal(child._timing.pacing, 'timeout', '1st rAF must not prematurely recover');
            flushOneProbe(baseTs + 16);
            assert.equal(child._timing.pacing, 'timeout', '2nd rAF must not prematurely recover');
            flushOneProbe(baseTs + 32);
            assert.equal(child._timing.pacing, 'raf', '3rd consecutive rAF must recover back to raf');
            assert.equal(child._timing.pacingSwitches, 2, 'pacingSwitches must increment to 2 on recovery');
            assert.equal(child._lastPacingSwitch?.reason, 'raf_recovered');

            // Unfreeze rAF and verify blur -> immediate timeout -> focus -> raf recovery
            rafFrozen = false;
            winListeners.get('blur')?.();
            assert.equal(child._timing.pacing, 'timeout', 'window blur must immediately switch to timeout');
            assert.equal(child._timing.pacingSwitches, 3);
            assert.equal(child._lastPacingSwitch?.reason, 'blur');

            winListeners.get('focus')?.();
            await new Promise((r) => setTimeout(r, 150));
            assert.equal(child._timing.pacing, 'raf', 'window focus + 3 consecutive rAFs must recover to raf');
            assert.equal(child._timing.pacingSwitches, 4);
            assert.equal(child._lastPacingSwitch?.reason, 'raf_recovered');
        } finally {
            child._stopDrawLoop();
            for (const t of rafTimers.values()) clearTimeout(t);
            rafTimers.clear();
        }
        assert.equal(docListeners.has('visibilitychange'), false, 'visibilitychange listener must be cleaned up');
        assert.equal(winListeners.has('blur'), false, 'blur listener must be cleaned up');
        assert.equal(winListeners.has('focus'), false, 'focus listener must be cleaned up');
    } finally {
        globalThis.JSWindowActorChild = prevActor;
        globalThis.Services = prevServices;
    }
});

test('camera pack sync & self-check run strictly post-launch without blocking browser startup', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cam-post-launch-'));
    try {
        const preset = { presetId: 'mac-mba13-m1', os: 'macos', deviceModel: 'MacBook Air (M1, 2020)' };
        const opts = { width: 960, height: 720, fps: 30 };

        // 1. Cold dir: prepareFacecamDiskConfig writes config.json + empty action, reports hasDiskPack=false
        const cold = prepareFacecamDiskConfig('prof-cold', opts, { facecamRoot: tmpRoot, preset });
        assert.equal(cold.hasDiskPack, false);
        assert.equal(cold.ok, false);
        assert.equal(cold.label, 'FaceTime HD Camera');
        assert.equal(fs.existsSync(path.join(cold.dir, 'config.json')), true);
        assert.equal(fs.readFileSync(path.join(cold.dir, 'action'), 'utf8'), '');

        // 2. Write a pack with preserveAction=true: must not wipe an already-triggered action file
        fs.writeFileSync(path.join(cold.dir, 'action'), '{"action":"blink","ms":900}');
        const written = writeFacecamDiskPack(
            'prof-cold',
            opts,
            { idle: ['AAAA'], blink: ['BBBB'] },
            { facecamRoot: tmpRoot, preset, preserveAction: true }
        );
        assert.equal(written.ok, true);
        assert.equal(fs.readFileSync(path.join(cold.dir, 'action'), 'utf8'), '{"action":"blink","ms":900}');

        // 3. Warm dir: prepareFacecamDiskConfig detects existing idle.json + actions.json and clears stale action
        const warm = prepareFacecamDiskConfig('prof-cold', opts, { facecamRoot: tmpRoot, preset });
        assert.equal(warm.hasDiskPack, true);
        assert.equal(warm.ok, true);
        assert.equal(fs.readFileSync(path.join(warm.dir, 'action'), 'utf8'), '');
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }

    // 4. server.mjs launchLocalBrowserWindowImpl must NOT await loadCameraPack before firefox.launchPersistentContext
    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs'), 'utf8');
    const fnStart = serverSrc.indexOf('async function launchLocalBrowserWindowImpl');
    const launchCtxIdx = serverSrc.indexOf('firefox.launchPersistentContext(', fnStart);
    assert.ok(fnStart > 0 && launchCtxIdx > fnStart, 'launchLocalBrowserWindowImpl and launchPersistentContext must exist');
    const preLaunchSegment = serverSrc.slice(fnStart, launchCtxIdx);
    assert.ok(preLaunchSegment.includes('prepareFacecamDiskConfig('), 'pre-launch must use fast prepareFacecamDiskConfig');
    assert.ok(!preLaunchSegment.includes('loadCameraPack('), 'pre-launch must NOT call loadCameraPack before launchPersistentContext');
    assert.ok(!preLaunchSegment.includes('writeFacecamDiskPack('), 'pre-launch must NOT call writeFacecamDiskPack before launchPersistentContext');

    // Post-launch timer runs loadCameraPack + runEnvironmentSelfCheck after launchPersistentContext and is cleaned up
    const postLaunchStart = serverSrc.indexOf('postLaunchCameraTimer = setTimeout', launchCtxIdx);
    const postLaunchEnd = serverSrc.indexOf('session.postLaunchCameraTimer = postLaunchCameraTimer;', postLaunchStart);
    assert.ok(postLaunchStart > launchCtxIdx && postLaunchEnd > postLaunchStart, 'postLaunchCameraTimer must be scheduled after launchPersistentContext');
    const postLaunchWindow = serverSrc.slice(postLaunchStart, postLaunchEnd);
    assert.ok(postLaunchWindow.includes('await loadCameraPack('), 'post-launch task must perform loadCameraPack asynchronously');
    assert.ok(postLaunchWindow.includes('runEnvironmentSelfCheck'), 'post-launch task must run environment self-check');
    assert.ok(serverSrc.includes('clearTimeout(session.postLaunchCameraTimer)'), 'cleanupSession must clear postLaunchCameraTimer');

    // 5. child.sys.mjs must hot-install on CamInj:PackUpdated when pack arrives after launch
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'child.sys.mjs'), 'utf8');
    assert.ok(childSrc.includes('this._maybeInstall(true)'), 'CamInj:PackUpdated must hot-install when pack arrives post-launch');
});

const seedSyntheticLocalDiffusionPack = (profileDir, { recordingBatch = 'user-real-01', tag = 'DIFF' } = {}) => {
    const diffDir = path.join(profileDir, 'packs', 'diffusion');
    fs.mkdirSync(path.join(diffDir, 'idle'), { recursive: true });
    const makeFakeJpeg = (label) => {
        const body = Buffer.from(`${tag}:${label}`.padEnd(40, 'X'), 'utf8');
        return Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), body, Buffer.from([0xff, 0xd9])]);
    };
    const frames = { idle: DIFFUSION_PACK_EXPECTED_IDLE };
    for (let i = 0; i < DIFFUSION_PACK_EXPECTED_IDLE; i += 1) {
        fs.writeFileSync(path.join(diffDir, 'idle', `frame_${String(i).padStart(4, '0')}.jpg`), makeFakeJpeg(`idle_${i}`));
    }
    for (const act of DIFFUSION_PACK_REQUIRED_ACTIONS) {
        frames[act] = DIFFUSION_PACK_EXPECTED_ACTION_FRAMES;
        const actDir = path.join(diffDir, act);
        fs.mkdirSync(actDir, { recursive: true });
        for (let i = 0; i < DIFFUSION_PACK_EXPECTED_ACTION_FRAMES; i += 1) {
            fs.writeFileSync(path.join(actDir, `frame_${String(i).padStart(4, '0')}.jpg`), makeFakeJpeg(`${act}_${i}`));
        }
    }
    const manifest = {
        generatedAt: new Date().toISOString(),
        size: '1280x720',
        packSource: 'diffusion',
        recordingBatch,
        frames,
        gates: { passed: true }
    };
    fs.writeFileSync(path.join(diffDir, 'manifest.json'), JSON.stringify(manifest, null, 2));
    return {
        diffDir,
        expectedIdle0B64: makeFakeJpeg('idle_0').toString('base64'),
        expectedTurn0B64: makeFakeJpeg('turn_0').toString('base64')
    };
};

test('config.json writes preserve packSource, recordingBatch, and custom fields even when opts.preset is passed', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cam-cfg-preserve-'));
    try {
        const profileId = 'camoufox-preserve-test';
        const profileDir = path.join(tmpRoot, profileId);
        fs.mkdirSync(profileDir, { recursive: true });
        fs.writeFileSync(path.join(profileDir, 'config.json'), JSON.stringify({
            mode: 'pack',
            packSource: 'diffusion',
            recordingBatch: 'user-real-01',
            customKeepField: 'keep-me-42'
        }, null, 2));

        const preset = {
            presetId: 'mac-mbp16-m4-max-16c-128g',
            deviceModel: 'MacBook Pro 16" (M4 Max, 2024)',
            os: 'macos'
        };
        const seeded = prepareFacecamDiskConfig(
            profileId,
            { width: 1280, height: 720, fps: 30 },
            { facecamRoot: tmpRoot, preset, os: 'macos' }
        );
        assert.equal(seeded.packSource, 'diffusion');
        assert.equal(seeded.recordingBatch, 'user-real-01');
        const cfgAfterSeed = JSON.parse(fs.readFileSync(path.join(profileDir, 'config.json'), 'utf8'));
        assert.equal(cfgAfterSeed.packSource, 'diffusion', 'prepareFacecamDiskConfig must preserve packSource with opts.preset');
        assert.equal(cfgAfterSeed.recordingBatch, 'user-real-01', 'prepareFacecamDiskConfig must preserve recordingBatch');
        assert.equal(cfgAfterSeed.customKeepField, 'keep-me-42', 'prepareFacecamDiskConfig must preserve custom fields');
        assert.equal(cfgAfterSeed.cameraModel.presetId, 'mac-mbp16-m4-max-16c-128g');

        const written = writeFacecamDiskPack(
            profileId,
            { width: 1280, height: 720, fps: 30 },
            { idle: ['AAAA'], turn: ['BBBB'] },
            { facecamRoot: tmpRoot, preset, os: 'macos', preserveAction: true }
        );
        assert.equal(written.ok, true);
        const cfgAfterWrite = JSON.parse(fs.readFileSync(path.join(profileDir, 'config.json'), 'utf8'));
        assert.equal(cfgAfterWrite.packSource, 'diffusion', 'writeFacecamDiskPack must preserve packSource with opts.preset');
        assert.equal(cfgAfterWrite.recordingBatch, 'user-real-01', 'writeFacecamDiskPack must preserve recordingBatch');
        assert.equal(cfgAfterWrite.customKeepField, 'keep-me-42', 'writeFacecamDiskPack must preserve custom fields');
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('local verified packs/diffusion refuses remote pack overwrite, logs pack_source=local-diffusion, and prioritizes local pack in server.mjs', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cam-diff-protect-'));
    try {
        const profileId = 'camoufox-diff-protect';
        const profileDir = path.join(tmpRoot, profileId);
        const packLogPath = path.join(tmpRoot, 'pack.log');
        const { expectedIdle0B64, expectedTurn0B64 } = seedSyntheticLocalDiffusionPack(profileDir, {
            recordingBatch: 'user-real-01',
            tag: 'DIFF272'
        });

        // Even with NO config.json at all, readVerifiedLocalDiffusionPack validates and loads the local pack
        const verified = readVerifiedLocalDiffusionPack(profileDir, { loadFrames: true });
        assert.ok(verified, 'verified local diffusion pack must load without config.json');
        assert.equal(verified.idleCount, DIFFUSION_PACK_EXPECTED_IDLE);
        assert.equal(verified.actionNames.length, DIFFUSION_PACK_REQUIRED_ACTIONS.length);
        assert.equal(verified.flat.idle[0], expectedIdle0B64);

        // Simulate stale legacy 29.6MB pack sitting on disk + missing packSource in config.json
        fs.writeFileSync(path.join(profileDir, 'config.json'), JSON.stringify({ mode: 'pack' }, null, 2));
        fs.writeFileSync(path.join(profileDir, 'idle.json'), JSON.stringify(['LEGACY_OLD_IDLE']));
        fs.writeFileSync(path.join(profileDir, 'actions.json'), JSON.stringify({ turn: ['LEGACY_OLD_TURN'] }));

        const preset = {
            presetId: 'mac-mbp16-m4-max-16c-128g',
            deviceModel: 'MacBook Pro 16" (M4 Max, 2024)',
            os: 'macos'
        };
        // Attempting to write a remote/legacy pack MUST be refused and replaced by verified local diffusion pack
        const res = writeFacecamDiskPack(
            profileId,
            { width: 1280, height: 720, fps: 30 },
            { idle: ['REMOTE_LEGACY_FRAME'], turn: ['REMOTE_LEGACY_TURN'] },
            { facecamRoot: tmpRoot, preset, os: 'macos', preserveAction: true, packLogPath }
        );
        assert.equal(res.ok, true);
        assert.equal(res.rejectedRemoteOverwrite, true, 'must reject overwriting local verified diffusion pack');
        assert.equal(res.packSource, 'diffusion');
        assert.equal(res.idleCount, DIFFUSION_PACK_EXPECTED_IDLE);
        assert.equal(res.actionNames.length, DIFFUSION_PACK_REQUIRED_ACTIONS.length);

        const cfg = JSON.parse(fs.readFileSync(path.join(profileDir, 'config.json'), 'utf8'));
        assert.equal(cfg.packSource, 'diffusion', 'config.json must recover packSource=diffusion from local pack');
        assert.equal(cfg.recordingBatch, 'user-real-01');

        const idleDisk = JSON.parse(fs.readFileSync(path.join(profileDir, 'idle.json'), 'utf8'));
        const actionsDisk = JSON.parse(fs.readFileSync(path.join(profileDir, 'actions.json'), 'utf8'));
        assert.equal(idleDisk.length, DIFFUSION_PACK_EXPECTED_IDLE);
        assert.equal(idleDisk[0], expectedIdle0B64, 'idle.json must hold local diffusion frame, not remote legacy frame');
        assert.equal(actionsDisk.turn[0], expectedTurn0B64, 'actions.json must hold local diffusion frame, not remote legacy frame');

        const logText = fs.readFileSync(packLogPath, 'utf8');
        assert.ok(logText.includes('pack_source=local-diffusion'), `pack.log must record pack_source=local-diffusion, got: ${logText}`);

        // Verify server.mjs loadCameraPack prioritizes local packs/diffusion without gating on config.json.packSource
        const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs'), 'utf8');
        const fnStart = serverSrc.indexOf('const loadCameraPack = async');
        const fnEnd = serverSrc.indexOf('import {\n    FACECAM_ROOT', fnStart);
        const fnBody = serverSrc.slice(fnStart, fnEnd > fnStart ? fnEnd : fnStart + 4200);
        const diffIdx = fnBody.indexOf('readVerifiedLocalDiffusionPack');
        const remoteIdx = fnBody.indexOf('resolveCameraPackNodes()');
        assert.ok(diffIdx > 0 && remoteIdx > diffIdx, 'loadCameraPack must check local diffusion pack before remote nodes');
        assert.ok(!fnBody.includes("cfgDoc?.packSource === 'diffusion'"), 'loadCameraPack must not gate local diffusion pack on config.json.packSource');
        assert.ok(fnBody.includes("packSource: 'local-diffusion'"), 'loadCameraPack must log pack_source=local-diffusion');
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('sync-studio-app preserves runtime sources.json profile bindings unless --reset-sources is passed', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cam-sync-sources-'));
    try {
        const srcPath = path.join(tmpRoot, 'repo-sources.json');
        const dstPath = path.join(tmpRoot, 'app-sources.json');
        const repoDoc = {
            default: null,
            profiles: {
                acc001: { mode: 'image', fps: 25, width: 1280, height: 720 }
            }
        };
        const runtimeDoc = {
            default: null,
            profiles: {
                acc001: { mode: 'image', fps: 25, width: 1280, height: 720 },
                'jlzefspaft815@gmail.com': { mode: 'pack', packSource: 'diffusion', width: 1280, height: 720, fps: 30 }
            }
        };
        fs.writeFileSync(srcPath, JSON.stringify(repoDoc, null, 2));
        fs.writeFileSync(dstPath, JSON.stringify(runtimeDoc, null, 2));

        // 1. Default sync MUST preserve runtime-added & modified bindings
        const merged = mergeCameraSourcesDoc(repoDoc, runtimeDoc, { resetSources: false });
        assert.ok('jlzefspaft815@gmail.com' in merged.profiles, 'runtime profile must survive merge');
        assert.equal(merged.profiles['jlzefspaft815@gmail.com'].packSource, 'diffusion');

        const resPreserve = syncCameraSourcesFile(srcPath, dstPath, { resetSources: false });
        assert.equal(resPreserve.preserved, true);
        assert.deepEqual(resPreserve.lostProfiles, []);
        assert.deepEqual(resPreserve.mutatedProfiles, []);
        assert.deepEqual(resPreserve.beforeProfiles, ['acc001', 'jlzefspaft815@gmail.com']);
        assert.deepEqual(resPreserve.afterProfiles, ['acc001', 'jlzefspaft815@gmail.com']);

        // 2. Explicit --reset-sources overwrites with repo template
        const resReset = syncCameraSourcesFile(srcPath, dstPath, { resetSources: true });
        assert.equal(resReset.resetSources, true);
        assert.deepEqual(resReset.afterProfiles, ['acc001']);
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('camera remains strictly disabled when not enabled and server.mjs selfcheck/proxy telemetry stay leak-free', async () => {
    const snippetSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'camoufox-cfg-snippet.js'), 'utf8');
    const bootstrapSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'bootstrap.sys.mjs'), 'utf8');
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'kernel', 'child.sys.mjs'), 'utf8');
    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs'), 'utf8');

    // 1. camoufox-cfg-snippet.js must NOT globally flip canvas.capturestream.enabled on boot
    assert.ok(!snippetSrc.includes('defaultPref("canvas.capturestream.enabled", true)'), 'must not unconditionally enable canvas.capturestream');
    assert.ok(snippetSrc.includes('isCameraDisabledByConfig'), 'camoufox-cfg-snippet.js must gate actor registration on camera config');
    assert.ok(snippetSrc.includes('probe.boot = "disabled"'), 'camoufox-cfg-snippet.js must record disabled state and exit early');

    // 2. bootstrap.sys.mjs & child.sys.mjs must refuse activation when mode=off / disabled
    assert.ok(bootstrapSrc.includes('isCameraDisabledByConfig'), 'bootstrap.sys.mjs must gate polling and disk fallback');
    assert.ok(childSrc.includes('getStringPrefSafe("camoufox.camera.mode", "").trim().toLowerCase() === "off"'), 'child.sys.mjs must block install when mode=off');

    // Behavioral check on bootstrap.sys.mjs: even if /tmp/facecam/default exists, mode=off stays disabled
    const prevServices = globalThis.Services;
    const prevCc = globalThis.Cc;
    const prevCi = globalThis.Ci;
    const prevParent = globalThis.JSWindowActorParent;
    try {
        globalThis.JSWindowActorParent = class {};
        globalThis.Cc = {};
        globalThis.Ci = {};
        globalThis.Services = {
            prefs: {
                PREF_INVALID: 0,
                getBoolPref: (k, d) => (k === 'camoufox.camera.enabled' ? false : d),
                getStringPref: (k, d) => (k === 'camoufox.camera.mode' ? 'off' : d),
                getPrefType: () => 0,
                setBoolPref: () => {},
                setStringPref: () => {},
                setIntPref: () => {}
            },
            env: {
                exists: () => false,
                get: () => ''
            },
            obs: { addObserver: () => {} },
            dirsvc: { get: () => null }
        };
        const bootMod = await import(`../camera/kernel/bootstrap.sys.mjs?disabled-check=${Date.now()}`);
        const res = bootMod.initFacecamParent();
        assert.equal(res.enabled, false);
        assert.equal(res.mode, 'off');
        assert.equal(res.dir, null);
    } finally {
        globalThis.Services = prevServices;
        globalThis.Cc = prevCc;
        globalThis.Ci = prevCi;
        globalThis.JSWindowActorParent = prevParent;
    }

    // 3. server.mjs gates canvas.capturestream.enabled + !canUsePlaywrightContext telemetry + selfcheck + proxy redaction
    assert.ok(serverSrc.includes("if (!canUsePlaywrightContext && resolvedCameraOptions)"), 'server.mjs must not emit camera_launch_inject when camera is off');
    assert.ok(serverSrc.includes("'camoufox.camera.mode': 'off'"), 'server.mjs must explicitly set camoufox.camera.mode=off when camera is disabled');
    assert.ok(serverSrc.includes('session.lastVerifiedEnv'), 'periodic self-check must reuse lastVerifiedEnv when probe and fallback pages are closed');
    assert.ok(serverSrc.includes('isValidKernelHex64'), 'deviceSettingsMatch must align with kernel 64-char hex deviceId');
    assert.ok(serverSrc.includes('expectedCapMaxW = Math.min(1280'), 'capabilitiesMatchModel must align with kernel 720p@30 cap');
    assert.ok(serverSrc.includes('sanitizeProxyForTelemetry(proxy)'), 'server.mjs must redact proxy credentials before desktop telemetry upload');
});
