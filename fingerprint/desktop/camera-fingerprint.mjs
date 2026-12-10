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
    const hasPreset = Boolean(
        preset && typeof preset === 'object' && (preset.presetId || preset.deviceModel || preset.notes)
    );
    const presetId = hasPreset ? String(preset.presetId || '').trim() || null : null;
    const deviceModel = hasPreset ? String(preset.deviceModel || '').trim() || null : null;
    const os = normalizeOsName(preset?.os || opts?.os || '');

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

    const text = [presetId, deviceModel, preset?.notes, preset?.label]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

    const make = (spec) => ({
        presetId,
        deviceModel,
        os: os === 'unknown' ? (text.includes('mac') ? 'macos' : text.includes('win') ? 'windows' : text.includes('lin') ? 'linux' : 'unknown') : os,
        ...spec,
        source: 'preset'
    });

    // ---- macOS presets ----
    if (os === 'macos' || text.includes('mac') || text.includes('imac')) {
        // Mac Studio / Mac Pro: no built-in webcam
        if (text.includes('mac-studio') || text.includes('mac studio') || text.includes('mac-pro') || text.includes('mac pro')) {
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
        }
        // Mac mini: external monitor / USB webcam
        if (text.includes('mac-mini') || text.includes('mac mini')) {
            return make({
                label: 'HD Pro Webcam C920',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        }
        // MacBook Air M1 (2020) and Intel MacBook Pro (2018-2020): 720p FaceTime HD Camera
        if (
            text.includes('mba13-m1') ||
            (text.includes('macbook air') && text.includes('m1')) ||
            (text.includes('macbook pro') && text.includes('intel')) ||
            text.includes('mbp13-intel') ||
            text.includes('mbp16-intel')
        ) {
            return make({
                label: 'FaceTime HD Camera',
                maxWidth: 1280,
                maxHeight: 720,
                maxFps: 30,
                videoInputCount: 1
            });
        }
        // Newer Apple Silicon MacBook Air (M2/M3/M4), MacBook Pro 14"/16" (M1 Pro+), iMac 24"/27": 1080p FaceTime HD Camera
        if (text.includes('macbook') || text.includes('mba') || text.includes('mbp') || text.includes('imac')) {
            return make({
                label: 'FaceTime HD Camera',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        }
        return make({
            label: 'FaceTime HD Camera',
            maxWidth: 1280,
            maxHeight: 720,
            maxFps: 30,
            videoInputCount: 1
        });
    }

    // ---- Windows presets ----
    if (os === 'windows' || text.includes('win-') || text.includes('surface') || text.includes('thinkpad') || text.includes('xps')) {
        if (text.includes('surface')) {
            return make({
                label: 'Surface Camera Front',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        }
        if (text.includes('desktop') || text.includes('workstation')) {
            return make({
                label: 'HD Pro Webcam C920',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        }
        if (text.includes('thinkpad') || text.includes('dell') || text.includes('xps')) {
            return make({
                label: 'Integrated Camera',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        }
        return make({
            label: 'USB2.0 HD UVC WebCam',
            maxWidth: 1280,
            maxHeight: 720,
            maxFps: 30,
            videoInputCount: 1
        });
    }

    // ---- Linux presets ----
    if (os === 'linux' || text.includes('lin-')) {
        if (text.includes('workstation') || text.includes('desktop')) {
            return make({
                label: 'HD Pro Webcam C920',
                maxWidth: 1920,
                maxHeight: 1080,
                maxFps: 30,
                videoInputCount: 1
            });
        }
        return make({
            label: 'Integrated_Webcam_HD',
            maxWidth: 1280,
            maxHeight: 720,
            maxFps: 30,
            videoInputCount: 1
        });
    }

    return make({
        label: 'USB Camera',
        maxWidth: 1280,
        maxHeight: 720,
        maxFps: 30,
        videoInputCount: 1
    });
};

export const writeFacecamDiskPack = (profileId, cameraOptions, pack, opts = {}) => {
    const profileKey = profileId;
    const facecamRoot = opts.facecamRoot || FACECAM_ROOT;
    const dir = getFacecamDir(profileId, facecamRoot);
    const width = Number(cameraOptions?.width) > 0 ? Math.round(Number(cameraOptions.width)) : 640;
    const height = Number(cameraOptions?.height) > 0 ? Math.round(Number(cameraOptions.height)) : 480;
    const fps = Number(cameraOptions?.fps) > 0 ? Math.min(60, Math.round(Number(cameraOptions.fps))) : 30;

    const cameraModel = resolveCameraModelForPreset(opts.preset || null, {
        os: opts.os,
        kycExternalWebcam: opts.kycExternalWebcam !== false
    });
    const label = cameraModel.label || String(cameraOptions?.label || 'FaceTime HD Camera');
    const maxWidth = cameraModel.maxWidth || 1280;
    const maxHeight = cameraModel.maxHeight || 720;
    const maxFps = cameraModel.maxFps || 30;
    const videoInputCount = Number.isInteger(cameraModel.videoInputCount) ? cameraModel.videoInputCount : 1;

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
            cameraModel
        };
    }
    fs.mkdirSync(dir, { recursive: true });
    const ids = deriveCameraIds(profileKey);
    const configDoc = {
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
        cameraModel
    };
    writeFileAtomicSync(path.join(dir, 'config.json'), JSON.stringify(configDoc, null, 2));
    writeFileAtomicSync(path.join(dir, 'idle.json'), JSON.stringify(idle));
    writeFileAtomicSync(path.join(dir, 'actions.json'), JSON.stringify(actions));
    writeFileAtomicSync(path.join(dir, 'action'), '');
    return {
        ok: true,
        dir,
        idleCount: idle.length,
        actionNames: Object.keys(actions),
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
        cameraModel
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
