import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const FACECAM_ROOT = '/tmp/facecam';

export const getFacecamDir = (profileId, facecamRoot = FACECAM_ROOT) => {
    const safe = String(profileId || 'default').trim().replace(/[^a-zA-Z0-9._@-]/g, '_') || 'default';
    return path.join(facecamRoot, safe);
};

export const writeFileAtomicSync = (filePath, content) => {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmp = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}.tmp`;
    fs.writeFileSync(tmp, content, 'utf8');
    fs.renameSync(tmp, filePath);
};

/**
 * Derive deterministic 44-character base64 deviceId & groupId (ending with '=')
 * from the profile key so the same profile always exposes stable IDs while
 * distinct profiles never collide.
 */
export const deriveCameraIds = (profileKey) => {
    const key = String(profileKey || 'default');
    const b64 = (buf) => buf.toString('base64').replace(/\+/g, 'A').replace(/\//g, 'B').slice(0, 43) + '=';
    const hDev = crypto.createHash('sha256').update(key).digest();
    const hGrp = crypto.createHash('sha256').update(`${key}:grp`).digest();
    return {
        deviceId: b64(hDev.subarray(0, 32)),
        groupId: b64(hGrp.subarray(0, 32))
    };
};

const normalizeOsName = (raw) => {
    const s = String(raw || '').trim().toLowerCase();
    if (!s) return 'unknown';
    if (s.includes('mac') || s.includes('darwin') || s.includes('osx')) return 'macos';
    if (s.includes('win')) return 'windows';
    if (s.includes('lin') || s.includes('ubuntu') || s.includes('fedora')) return 'linux';
    return s;
};

const parsePresetInput = (preset, opts = {}) => {
    let presetId = null;
    let deviceModel = null;
    let notes = '';
    let labelHint = '';
    let presetOs = '';

    if (typeof preset === 'string') {
        const trimmed = preset.trim();
        if (trimmed) presetId = trimmed;
    } else if (preset && typeof preset === 'object') {
        const rawId = preset.presetId || preset.id || preset.preset || preset.name || '';
        const trimmedId = String(rawId).trim();
        if (trimmedId) presetId = trimmedId;
        const rawModel = preset.deviceModel || preset.model || '';
        const trimmedModel = String(rawModel).trim();
        if (trimmedModel) deviceModel = trimmedModel;
        notes = String(preset.notes || '').trim();
        labelHint = String(preset.label || '').trim();
        presetOs = preset.os || '';
    }

    const hasPreset = Boolean(presetId || deviceModel || notes || labelHint);
    const text = [presetId, deviceModel, notes, labelHint]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

    let os = normalizeOsName(presetOs || opts?.os || '');
    if (os === 'unknown' && hasPreset) {
        if (
            /(?:^|[\s_-])(mac|imac|macbook|mbp|mba)(?:$|[\s_-]|\d)/.test(text) ||
            text.startsWith('mac-')
        ) {
            os = 'macos';
        } else if (
            text.startsWith('lin-') ||
            /\b(linux|ubuntu|fedora|system76|framework)\b/.test(text)
        ) {
            os = 'linux';
        } else if (
            text.startsWith('win-') ||
            /\b(windows|surface|razer|zephyrus|zenbook|rog|dell|xps|latitude|thinkpad|lenovo|hp|asus|acer)\b/.test(text)
        ) {
            os = 'windows';
        }
    }

    return { hasPreset, presetId, deviceModel, text, os };
};

const classifyPresetFamily = (parsed) => {
    const { hasPreset, text, os } = parsed;
    if (!hasPreset) {
        if (os === 'macos') return 'macos-generic';
        if (os === 'windows') return 'windows-generic';
        if (os === 'linux') return 'linux-generic';
        return 'unknown-generic';
    }

    // 1. macOS / Apple hardware (most specific -> generic)
    const isAppleText =
        text.startsWith('mac-') ||
        /\b(mac|imac|macbook)\b/.test(text) ||
        /(?:^|[\s_-])(mbp|mba)\d*/.test(text);
    if (os === 'macos' || (os === 'unknown' && isAppleText)) {
        if (/\bmac[\s_-]studio\b/.test(text) || /\bmac[\s_-]pro\b/.test(text)) {
            return 'macos-headless';
        }
        if (/\bmac[\s_-]mini\b/.test(text)) {
            return 'macos-mini';
        }
        if (
            text.includes('mba13-m1') ||
            text.includes('mac-mba-m1') ||
            (text.includes('mba') && /\bm1\b/.test(text)) ||
            (text.includes('macbook air') && /\bm1\b/.test(text)) ||
            text.includes('mbp13-intel') ||
            text.includes('mbp16-intel') ||
            (text.includes('macbook pro') && text.includes('intel'))
        ) {
            return 'macos-laptop-720p';
        }
        if (
            text.includes('mbp16') ||
            text.includes('mbp14') ||
            text.includes('macbook') ||
            text.includes('mba') ||
            text.includes('mbp') ||
            text.includes('imac')
        ) {
            return 'macos-1080p';
        }
        return 'macos-generic';
    }

    // 2. Linux hardware (evaluated BEFORE Windows OEM keywords so lin-thinkpad-* stays Linux)
    if (os === 'linux' || text.startsWith('lin-') || /\b(linux|framework|system76)\b/.test(text)) {
        if (text.includes('workstation') || text.includes('desktop')) {
            return 'linux-desktop';
        }
        return 'linux-laptop';
    }

    // 3. Windows hardware (most specific -> generic)
    const isWindowsText =
        text.startsWith('win-') ||
        /\b(windows|surface|thinkpad|dell|xps|latitude|hp|lenovo|asus|acer|razer|rog|zephyrus|zenbook|snapdragon|lunar-lake)\b/.test(text);
    if (os === 'windows' || (os === 'unknown' && isWindowsText)) {
        if (text.includes('surface')) {
            return 'windows-surface';
        }
        if (text.includes('desktop') || text.includes('workstation')) {
            return 'windows-desktop';
        }
        if (/\b(thinkpad|dell|xps|latitude|hp|lenovo|asus|acer|razer|rog|zephyrus|zenbook)\b/.test(text)) {
            return 'windows-laptop';
        }
        return 'windows-generic';
    }

    return 'unknown-generic';
};

/**
 * Return the allowed camera label candidate set for a given hardware preset/OS.
 */
export const getCameraLabelCandidatesForPreset = (preset, opts = {}) => {
    const kycExternalWebcam = Boolean(opts?.kycExternalWebcam);
    const parsed = parsePresetInput(preset, opts);
    const family = classifyPresetFamily(parsed);

    switch (family) {
        case 'macos-headless':
            return kycExternalWebcam ? ['HD Pro Webcam C920'] : [''];
        case 'macos-mini':
            return ['HD Pro Webcam C920'];
        case 'macos-laptop-720p':
        case 'macos-1080p':
        case 'macos-generic':
            return ['FaceTime HD Camera'];
        case 'linux-desktop':
            return ['HD Pro Webcam C920'];
        case 'linux-laptop':
        case 'linux-generic':
            return ['Integrated_Webcam_HD', 'USB2.0 HD UVC WebCam'];
        case 'windows-surface':
            return ['Surface Camera Front'];
        case 'windows-desktop':
            return ['HD Pro Webcam C920'];
        case 'windows-laptop':
        case 'windows-generic':
            return ['Integrated Camera', 'USB2.0 HD UVC WebCam'];
        default:
            return ['USB Camera'];
    }
};

/**
 * Self-check a resolved camera model against the allowed candidate set for its preset.
 */
export const validateCameraModelForPreset = (preset, model, opts = {}) => {
    const parsed = parsePresetInput(preset, opts);
    const expectedCandidates = getCameraLabelCandidatesForPreset(preset, opts);
    const actualLabel = typeof model?.label === 'string' ? model.label : '';
    const expectsHeadlessZero = expectedCandidates.length === 1 && expectedCandidates[0] === '';
    const count = Number(model?.videoInputCount);
    const labelOk = expectedCandidates.includes(actualLabel);
    const countOk = expectsHeadlessZero ? count === 0 : (Number.isInteger(count) && count >= 1);
    const valid = Boolean(labelOk && countOk);

    if (valid) {
        return {
            valid: true,
            expectedCandidates,
            actualLabel,
            error: null
        };
    }

    const idDesc = parsed.presetId || parsed.deviceModel || parsed.os || 'unknown';
    const reason = !labelOk
        ? `label "${actualLabel}" not in allowed candidates [${expectedCandidates.map((c) => JSON.stringify(c)).join(', ')}]`
        : `videoInputCount=${count} violates headless/active expectation for [${expectedCandidates.map((c) => JSON.stringify(c)).join(', ')}]`;
    return {
        valid: false,
        expectedCandidates,
        actualLabel,
        error: `camera model mismatch for preset "${idDesc}": ${reason}`
    };
};

/**
 * Runtime self-check helper for launch/periodic checks to flag `cameraModelLabelMismatch`.
 */
export const checkCameraModelLabelMatch = (preset, cameraModel, opts = {}) => {
    const check = validateCameraModelForPreset(preset, cameraModel, opts);
    return {
        ok: check.valid,
        failureCode: check.valid ? null : 'cameraModelLabelMismatch',
        expectedLabels: check.expectedCandidates,
        actualLabel: check.actualLabel,
        reason: check.error
    };
};

/**
 * Map a resolved hardware preset (from launch-profile-builder / device-presets)
 * to a realistic camera hardware profile.
 *
 * Product decision for headless desktop Macs (Mac Studio / Mac Pro):
 * - In pure hardware mode (`kycExternalWebcam: false`, the default), they expose
 *   `videoInputCount: 0` (no built-in camera; `enumerateDevices` omits videoinput
 *   and `getUserMedia({video:true})` rejects with `NotFoundError`).
 * - When the user explicitly equips a virtual camera for KYC (`kycExternalWebcam: true`),
 *   they map to an external USB webcam (`HD Pro Webcam C920`, 1920x1080@30,
 *   `videoInputCount: 1`) so KYC video verification does not hard-fail.
 */
export const resolveCameraModelForPreset = (preset, opts = {}) => {
    const kycExternalWebcam = Boolean(opts?.kycExternalWebcam);
    const parsed = parsePresetInput(preset, opts);
    const { hasPreset, presetId, deviceModel, os } = parsed;
    const family = classifyPresetFamily(parsed);

    if (!hasPreset) {
        if (os === 'macos') {
            return {
                presetId: null,
                deviceModel: null,
                os: 'macos',
                label: 'FaceTime HD Camera',
                maxWidth: 1280,
                maxHeight: 720,
                maxFps: 30,
                videoInputCount: 1,
                source: 'fallback'
            };
        }
        if (os === 'windows') {
            return {
                presetId: null,
                deviceModel: null,
                os: 'windows',
                label: 'Integrated Camera',
                maxWidth: 1280,
                maxHeight: 720,
                maxFps: 30,
                videoInputCount: 1,
                source: 'fallback'
            };
        }
        if (os === 'linux') {
            return {
                presetId: null,
                deviceModel: null,
                os: 'linux',
                label: 'USB2.0 HD UVC WebCam',
                maxWidth: 1280,
                maxHeight: 720,
                maxFps: 30,
                videoInputCount: 1,
                source: 'fallback'
            };
        }
        return {
            presetId: null,
            deviceModel: null,
            os: os || 'unknown',
            label: 'USB Camera',
            maxWidth: 1280,
            maxHeight: 720,
            maxFps: 30,
            videoInputCount: 1,
            source: 'fallback'
        };
    }

    const make = (spec, forcedSource = 'preset') => {
        const model = {
            presetId,
            deviceModel,
            os,
            ...spec,
            source: forcedSource
        };
        const check = validateCameraModelForPreset(preset, model, opts);
        if (!check.valid) {
            model.source = 'fallback';
            model.validationError = check.error;
        }
        return model;
    };

    switch (family) {
        case 'macos-headless':
            if (kycExternalWebcam) {
                return make({
                    label: 'HD Pro Webcam C920',
                    maxWidth: 1920,
                    maxHeight: 1080,
                    maxFps: 30,
                    videoInputCount: 1
                });
            }
            return make({
                label: '',
                maxWidth: 0,
                maxHeight: 0,
                maxFps: 0,
                videoInputCount: 0
            });
        case 'macos-mini':
            return make({
                label: 'HD Pro Webcam C920',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        case 'macos-laptop-720p':
            return make({
                label: 'FaceTime HD Camera',
                maxWidth: 1280,
                maxHeight: 720,
                maxFps: 30,
                videoInputCount: 1
            });
        case 'macos-1080p':
            return make({
                label: 'FaceTime HD Camera',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        case 'macos-generic':
            return make({
                label: 'FaceTime HD Camera',
                maxWidth: 1280,
                maxHeight: 720,
                maxFps: 30,
                videoInputCount: 1
            });
        case 'windows-surface':
            return make({
                label: 'Surface Camera Front',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        case 'windows-desktop':
            return make({
                label: 'HD Pro Webcam C920',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        case 'windows-laptop':
            return make({
                label: 'Integrated Camera',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        case 'windows-generic':
            return make({
                label: 'USB2.0 HD UVC WebCam',
                maxWidth: 1280,
                maxHeight: 720,
                maxFps: 30,
                videoInputCount: 1
            });
        case 'linux-desktop':
            return make({
                label: 'HD Pro Webcam C920',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        case 'linux-laptop':
        case 'linux-generic':
            return make({
                label: 'Integrated_Webcam_HD',
                maxWidth: 1280,
                maxHeight: 720,
                maxFps: 30,
                videoInputCount: 1
            });
        default:
            return make(
                {
                    label: 'USB Camera',
                    maxWidth: 1280,
                    maxHeight: 720,
                    maxFps: 30,
                    videoInputCount: 1
                },
                'fallback'
            );
    }
};

const readExistingFacecamConfig = (dir) => {
    try {
        const cfgPath = path.join(dir, 'config.json');
        if (!fs.existsSync(cfgPath)) return null;
        const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
        return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
        return null;
    }
};

const resolveFacecamConfigState = (profileId, cameraOptions, opts = {}) => {
    const profileKey = profileId;
    const facecamRoot = opts.facecamRoot || FACECAM_ROOT;
    const dir = getFacecamDir(profileId, facecamRoot);
    const width = Number(cameraOptions?.width) > 0 ? Math.round(Number(cameraOptions.width)) : 640;
    const height = Number(cameraOptions?.height) > 0 ? Math.round(Number(cameraOptions.height)) : 480;
    const fps = Number(cameraOptions?.fps) > 0 ? Math.min(60, Math.round(Number(cameraOptions.fps))) : 30;

    // When opts.preset is omitted (e.g. background pack refresh), preserve the saved
    // cameraModel/preset from existing config.json instead of clobbering it with "USB Camera".
    const existingCfg = opts.preset ? null : readExistingFacecamConfig(dir);
    const existingModel = existingCfg?.cameraModel && typeof existingCfg.cameraModel === 'object'
        ? existingCfg.cameraModel
        : null;
    const effectivePreset = opts.preset
        || (existingModel && (existingModel.presetId || existingModel.deviceModel) ? existingModel : null);
    const effectiveOs = opts.os
        || (existingModel?.os && existingModel.os !== 'unknown' ? existingModel.os : undefined);

    const cameraModel = resolveCameraModelForPreset(effectivePreset, {
        os: effectiveOs,
        kycExternalWebcam: opts.kycExternalWebcam !== false
    });

    const explicitOptLabel = typeof cameraOptions?.label === 'string' ? cameraOptions.label.trim() : '';
    const isGenericUnknownFallback = cameraModel.source === 'fallback' && cameraModel.os === 'unknown';
    const videoInputCount = Number.isInteger(cameraModel.videoInputCount) ? cameraModel.videoInputCount : 1;

    let label;
    if (videoInputCount === 0) {
        label = '';
    } else if (isGenericUnknownFallback && explicitOptLabel) {
        label = explicitOptLabel;
    } else {
        label = cameraModel.label || explicitOptLabel || 'FaceTime HD Camera';
    }

    const existingMaxW = Number(existingCfg?.maxWidth) > 0 ? Math.round(Number(existingCfg.maxWidth)) : 0;
    const existingMaxH = Number(existingCfg?.maxHeight) > 0 ? Math.round(Number(existingCfg.maxHeight)) : 0;
    const existingMaxFps = Number(existingCfg?.maxFps) > 0 ? Math.round(Number(existingCfg.maxFps)) : 0;

    const maxWidth = videoInputCount === 0
        ? 0
        : (isGenericUnknownFallback && existingMaxW > 0 ? existingMaxW : (cameraModel.maxWidth || 1280));
    const maxHeight = videoInputCount === 0
        ? 0
        : (isGenericUnknownFallback && existingMaxH > 0 ? existingMaxH : (cameraModel.maxHeight || 720));
    const maxFps = videoInputCount === 0
        ? 0
        : (isGenericUnknownFallback && existingMaxFps > 0 ? existingMaxFps : (cameraModel.maxFps || 30));

    const hasPresetOrOs = Boolean(effectivePreset || effectiveOs);
    const cameraModelValidation = hasPresetOrOs
        ? checkCameraModelLabelMatch(
            effectivePreset || null,
            { label, videoInputCount },
            { os: effectiveOs, kycExternalWebcam: opts.kycExternalWebcam !== false }
        )
        : {
            ok: true,
            failureCode: null,
            expectedLabels: getCameraLabelCandidatesForPreset(null, { os: effectiveOs }),
            actualLabel: label,
            reason: null
        };
    if (!cameraModelValidation.ok) {
        cameraModel.source = 'fallback';
        cameraModel.validationError = cameraModelValidation.reason;
    }
    const cameraModelLabelMismatch = !cameraModelValidation.ok;
    const cameraModelExpectedLabels = cameraModelValidation.expectedLabels;
    const cameraModelError = cameraModel.validationError || cameraModelValidation.reason || null;
    const ids = deriveCameraIds(profileKey);
    const rawMode = String(cameraOptions?.mode || existingCfg?.mode || 'pack').trim().toLowerCase();
    const mode = rawMode === 'live' ? 'live' : 'pack';
    const rawCap = String(cameraOptions?.liveCapture || existingCfg?.liveCapture || 'daemon').trim().toLowerCase();
    const liveCapture = rawCap === 'browser' ? 'browser' : 'daemon';
    const rawLiveUrl = String(cameraOptions?.liveUrl || existingCfg?.liveUrl || 'http://127.0.0.1:18765/stream.bin').trim();
    const liveUrl = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//i.test(rawLiveUrl)
        ? rawLiveUrl
        : 'http://127.0.0.1:18765/stream.bin';
    const rawSwapUrl = String(
        cameraOptions?.swapUrl || existingCfg?.swapUrl || liveUrl.replace(/\/stream\.bin(?:\?.*)?$/i, '/swap')
    ).trim();
    const swapUrl = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//i.test(rawSwapUrl)
        ? rawSwapUrl
        : 'http://127.0.0.1:18765/swap';
    const rawPackSource = String(cameraOptions?.packSource || existingCfg?.packSource || '').trim().toLowerCase();
    const packSource = rawPackSource === 'diffusion' || rawPackSource === 'legacy' ? rawPackSource : null;
    const configDoc = {
        mode,
        liveCapture,
        liveUrl,
        swapUrl,
        ...(packSource ? { packSource } : {}),
        width,
        height,
        fps,
        label,
        deviceId: ids.deviceId,
        groupId: ids.groupId,
        maxWidth,
        maxHeight,
        maxFps,
        videoInputCount,
        cameraModel,
        cameraModelError,
        cameraModelLabelMismatch,
        cameraModelExpectedLabels,
        cameraModelValidation
    };
    return {
        dir,
        mode,
        liveCapture,
        liveUrl,
        swapUrl,
        packSource,
        width,
        height,
        fps,
        label,
        deviceId: ids.deviceId,
        groupId: ids.groupId,
        maxWidth,
        maxHeight,
        maxFps,
        videoInputCount,
        cameraModel,
        cameraModelError,
        cameraModelLabelMismatch,
        cameraModelExpectedLabels,
        cameraModelValidation,
        configDoc
    };
};

export const prepareFacecamDiskConfig = (profileId, cameraOptions, opts = {}) => {
    const resolved = resolveFacecamConfigState(profileId, cameraOptions, opts);
    fs.mkdirSync(resolved.dir, { recursive: true });
    writeFileAtomicSync(path.join(resolved.dir, 'config.json'), JSON.stringify(resolved.configDoc, null, 2));
    writeFileAtomicSync(path.join(resolved.dir, 'action'), '');

    let hasDiskPack = false;
    try {
        const idleStat = fs.statSync(path.join(resolved.dir, 'idle.json'));
        const actionsStat = fs.statSync(path.join(resolved.dir, 'actions.json'));
        hasDiskPack = idleStat.isFile() && idleStat.size > 2 && actionsStat.isFile() && actionsStat.size > 2;
    } catch {
        hasDiskPack = false;
    }

    const { configDoc: _unusedConfigDoc, ...publicMeta } = resolved;
    return {
        ok: resolved.mode === 'live' ? true : hasDiskPack,
        hasDiskPack,
        ...publicMeta
    };
};

export const writeFacecamDiskPack = (profileId, cameraOptions, pack, opts = {}) => {
    const resolved = resolveFacecamConfigState(profileId, cameraOptions, opts);
    const {
        dir,
        width,
        height,
        fps,
        label,
        deviceId,
        groupId,
        maxWidth,
        maxHeight,
        maxFps,
        videoInputCount,
        cameraModel,
        cameraModelError,
        cameraModelLabelMismatch,
        cameraModelExpectedLabels,
        cameraModelValidation,
        configDoc
    } = resolved;

    let idle = [];
    const actions = {};
    if (pack && typeof pack === 'object' && Array.isArray(pack.idle) && pack.idle.length > 0) {
        idle = pack.idle.filter((x) => typeof x === 'string' && x.length > 0);
        for (const [k, v] of Object.entries(pack)) {
            if (k === 'idle' || !Array.isArray(v)) continue;
            const clean = v.filter((x) => typeof x === 'string' && x.length > 0);
            if (clean.length > 0) actions[k] = clean;
        }
    }
    if (idle.length === 0 && typeof cameraOptions?.image === 'string') {
        const stripped = cameraOptions.image.replace(/^data:image\/[^;]+;base64,/i, '').trim();
        if (stripped) idle = [stripped];
    }
    if (idle.length === 0) {
        return {
            ok: false,
            dir,
            idleCount: 0,
            actionNames: [],
            width,
            height,
            fps,
            label,
            maxWidth,
            maxHeight,
            maxFps,
            videoInputCount,
            cameraModel,
            cameraModelError,
            cameraModelLabelMismatch,
            cameraModelExpectedLabels,
            cameraModelValidation
        };
    }
    fs.mkdirSync(dir, { recursive: true });
    writeFileAtomicSync(path.join(dir, 'config.json'), JSON.stringify(configDoc, null, 2));
    writeFileAtomicSync(path.join(dir, 'idle.json'), JSON.stringify(idle));
    writeFileAtomicSync(path.join(dir, 'actions.json'), JSON.stringify(actions));
    const actionPath = path.join(dir, 'action');
    if (!opts.preserveAction || !fs.existsSync(actionPath)) {
        writeFileAtomicSync(actionPath, '');
    }
    return {
        ok: true,
        dir,
        idleCount: idle.length,
        actionNames: Object.keys(actions),
        width,
        height,
        fps,
        label,
        deviceId,
        groupId,
        maxWidth,
        maxHeight,
        maxFps,
        videoInputCount,
        cameraModel,
        cameraModelError,
        cameraModelLabelMismatch,
        cameraModelExpectedLabels,
        cameraModelValidation
    };
};

export const writeFacecamAction = (profileId, action, ms = 1500, opts = {}) => {
    const dir = getFacecamDir(profileId, opts.facecamRoot || FACECAM_ROOT);
    const actionPath = path.join(dir, 'action');
    if (!fs.existsSync(dir)) return { ok: false, path: actionPath };
    const payload = action === 'reset'
        ? ''
        : JSON.stringify({ action: String(action), ms: Number(ms) > 0 ? Number(ms) : 1500, ts: Date.now() });
    writeFileAtomicSync(actionPath, payload);
    return { ok: true, path: actionPath };
};
