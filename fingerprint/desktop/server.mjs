// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Studio Local HTTP Server & RPC Bridge
// Connects the adapted Fury + Donut-inspired Web/Desktop UI to Camoufox Profile Suite.

import crypto from 'node:crypto';
import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
// 摄像头模块唯一口径是 <部署根>/shared/camera-inject/（热更新补丁、云端 tarball、App 包都只打包到那里），
// 因此候选顺序把它排第一；后面的 camera/inject 变体只用于兼容老版本安装布局（开发仓库 / 旧 tarball /
// dev-synced App 的 legacy 目录）。全部失败时降级为 null，不影响服务启动。
// 注意：store.mjs 的 sources.json 读的是「被加载模块所在目录」，所以顺序必须稳定，
// 否则同一台机器上会出现两份互不可见的 sources.json。
const cameraPackCache = new Map();   // profile -> { at, pack }
const cameraLaunchState = new Map();   // profileId -> { injected, mode, at, error }
const cameraIdentityJobs = new Map();  // profileId -> { state, jobId, ... }
const DEFAULT_CAMERA_LIVE_FEED_URL = process.env.CAMERA_FEED_URL || 'http://192.168.3.10:29291/frame.jpg';
const CAMERA_IDENTITY_REMOTE_HOST = process.env.CAMERA_IDENTITY_HOST || 'spark-f9b3';
const CAMERA_DIFFUSION_REMOTE_ROOT = process.env.CAMERA_DIFFUSION_ROOT || '~/faceswap-diffusion';
const CAMERA_DIFFUSION_REMOTE_PYTHON = process.env.CAMERA_DIFFUSION_PYTHON || '~/faceswap-diffusion/.venv/bin/python';
const CAMERA_RECORDINGS_ROOT = process.env.CAMERA_RECORDINGS_ROOT || path.join(os.homedir(), 'faceswap', 'recordings');
const CAMERA_IDENTITY_SSH_OPTS = [
    '-o', 'BatchMode=yes',
    '-o', 'ServerAliveInterval=15',
    '-o', 'ServerAliveCountMax=6',
    '-o', 'TCPKeepAlive=yes',
    '-o', 'ConnectTimeout=10',
    '-o', 'ControlMaster=no',
    '-o', 'ControlPath=none'
];
const CAMERA_CLUSTER_NODES = ['spark-f2a2', 'spark-f9b3', 'spark-05e6', 'spark-f0e0'];
const CAMERA_PACK_REQUIRED_ACTIONS = ['blink', 'down', 'left', 'mouth', 'nod', 'right', 'turn', 'up'];
const CAMERA_PACK_EXPECTED_IDLE = 16;
const CAMERA_PACK_EXPECTED_ACTION_FRAMES = 32;
const CAMERA_IDENTITY_POLL_MAX_MS = 10 * 60 * 1000;
const CAMERA_IDENTITY_POLL_INTERVAL_MS = 2000;
const sharp = (() => { try { return require('sharp'); } catch { return null; } })();
const DEFAULT_CAMERA_PACK_NODES = [
    'http://192.168.3.10:8089',
    'http://192.168.3.11:8089',
    'http://192.168.3.12:8089',
    'http://192.168.3.13:8089',
    'http://192.168.3.10:29291'
];
const CAMERA_PACK_TIMEOUT_MS = Math.max(1000, Number(process.env.CAMERA_PACK_TIMEOUT_MS || 90000) || 90000);
const appendCameraPackLog = (entry) => {
    try {
        fs.mkdirSync('/tmp/facecam', { recursive: true });
        const line = `${new Date().toISOString()} profile=${entry.profile || '-'} node=${entry.node || '-'}${entry.packSource ? ` pack_source=${entry.packSource}` : ''} status=${entry.status ?? '-'} bytes=${entry.bytes ?? 0} ms=${entry.ms ?? 0} idle=${entry.idle ?? 0} actions=${entry.actions ?? 0} ok=${Boolean(entry.ok)}${entry.error ? ` err=${String(entry.error).replace(/\s+/g, ' ').slice(0, 160)}` : ''}\n`;
        fs.appendFileSync('/tmp/facecam/pack.log', line);
    } catch { /* ignore */ }
};
const writeCameraPackError = (doc) => {
    try {
        fs.mkdirSync('/tmp/facecam', { recursive: true });
        writeFileAtomicSync('/tmp/facecam/pack-error.json', JSON.stringify(doc, null, 2));
    } catch { /* ignore */ }
};
const normalizeCameraPack = (rawPack) => {
    if (!rawPack || typeof rawPack !== 'object') return { flat: {}, idleCount: 0, actionNames: [] };
    const idle = Array.isArray(rawPack.idle) ? rawPack.idle.filter((x) => typeof x === 'string' && x.length > 0) : [];
    const flat = idle.length > 0 ? { idle } : {};
    const actionNames = [];
    const addActionsFrom = (obj) => {
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
        for (const [k, v] of Object.entries(obj)) {
            if (k === 'idle' || k === 'actions' || !Array.isArray(v)) continue;
            const clean = v.filter((x) => typeof x === 'string' && x.length > 0);
            if (clean.length > 0) {
                flat[k] = clean;
                if (!actionNames.includes(k)) actionNames.push(k);
            }
        }
    };
    addActionsFrom(rawPack);
    if (rawPack.actions && typeof rawPack.actions === 'object') addActionsFrom(rawPack.actions);
    return { flat, idleCount: idle.length, actionNames };
};

// --- BEGIN CAMERA_PACK_VERIFY_HELPERS ---
const parseJpegDimensions = (buf) => {
    if (!Buffer.isBuffer(buf) || buf.length < 4) return null;
    if (buf[0] !== 0xff || buf[1] !== 0xd8) return null;
    // Check EOI marker near end (allow trailing zero padding if any)
    let hasEoi = false;
    for (let k = buf.length - 2; k >= Math.max(2, buf.length - 16); k -= 1) {
        if (buf[k] === 0xff && buf[k + 1] === 0xd9) {
            hasEoi = true;
            break;
        }
    }
    if (!hasEoi) return null;
    let offset = 2;
    while (offset + 4 <= buf.length) {
        if (buf[offset] !== 0xff) {
            offset += 1;
            continue;
        }
        while (offset < buf.length && buf[offset] === 0xff) offset += 1;
        if (offset >= buf.length) break;
        const marker = buf[offset];
        offset += 1;
        if (marker === 0xd9 || marker === 0xda) break; // EOI / SOS
        if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue; // standalone
        if (offset + 2 > buf.length) break;
        const segLen = buf.readUInt16BE(offset);
        if (segLen < 2 || offset + segLen > buf.length) break;
        const isSof = (marker >= 0xc0 && marker <= 0xcf) && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
        if (isSof && segLen >= 7) {
            const height = buf.readUInt16BE(offset + 3);
            const width = buf.readUInt16BE(offset + 5);
            if (width > 0 && height > 0) return { width, height };
            return null;
        }
        offset += segLen;
    }
    return null;
};

const readHeaderCaseInsensitive = (headers, name) => {
    if (!headers) return null;
    if (typeof headers.get === 'function') {
        return headers.get(name) ?? headers.get(name.toLowerCase()) ?? null;
    }
    const target = String(name).toLowerCase();
    for (const [k, v] of Object.entries(headers)) {
        if (String(k).toLowerCase() === target) return v == null ? null : String(v);
    }
    return null;
};

const verifyCameraPackPayload = (rawInput, headers = null, expectedDims = null) => {
    const rawBuf = Buffer.isBuffer(rawInput) ? rawInput : Buffer.from(rawInput || '');
    if (rawBuf.length === 0) {
        return { ok: false, code: 'pack_verify_failed', reason: 'empty_body', message: '素材包响应体为空' };
    }
    const actualSha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');
    const expectedSha256Raw = readHeaderCaseInsensitive(headers, 'x-pack-sha256');
    const expectedSha256 = expectedSha256Raw ? expectedSha256Raw.trim().toLowerCase() : null;
    if (expectedSha256 && expectedSha256 !== actualSha256) {
        return {
            ok: false,
            code: 'pack_verify_failed',
            reason: 'sha256_mismatch',
            expectedSha256,
            actualSha256,
            message: `素材包 SHA-256 校验失败（期望 ${expectedSha256.slice(0, 16)}，实算 ${actualSha256.slice(0, 16)}）`
        };
    }

    let rawPack;
    try {
        rawPack = JSON.parse(rawBuf.toString('utf8'));
    } catch (err) {
        return {
            ok: false,
            code: 'pack_verify_failed',
            reason: 'invalid_json',
            actualSha256,
            message: `素材包 JSON 解析失败：${err?.message || 'invalid json'}`
        };
    }

    const { flat: pack, idleCount, actionNames } = normalizeCameraPack(rawPack);
    if (idleCount !== CAMERA_PACK_EXPECTED_IDLE) {
        return {
            ok: false,
            code: 'pack_verify_failed',
            reason: 'idle_frame_count_mismatch',
            idleCount,
            expectedIdle: CAMERA_PACK_EXPECTED_IDLE,
            message: `idle 帧数不符（实际 ${idleCount}，要求 ${CAMERA_PACK_EXPECTED_IDLE}）`
        };
    }
    const missingActions = CAMERA_PACK_REQUIRED_ACTIONS.filter((a) => !Array.isArray(pack[a]));
    if (missingActions.length > 0 || actionNames.length !== CAMERA_PACK_REQUIRED_ACTIONS.length) {
        return {
            ok: false,
            code: 'pack_verify_failed',
            reason: 'action_count_mismatch',
            actionCount: actionNames.length,
            missingActions,
            message: `动作数量不符（实际 ${actionNames.length} 个，缺失: ${missingActions.join(',') || '无'}，要求 8 个动作）`
        };
    }
    for (const act of CAMERA_PACK_REQUIRED_ACTIONS) {
        if (pack[act].length !== CAMERA_PACK_EXPECTED_ACTION_FRAMES) {
            return {
                ok: false,
                code: 'pack_verify_failed',
                reason: 'action_frame_count_mismatch',
                action: act,
                frameCount: pack[act].length,
                expectedFrames: CAMERA_PACK_EXPECTED_ACTION_FRAMES,
                message: `动作 ${act} 帧数不符（实际 ${pack[act].length}，要求 ${CAMERA_PACK_EXPECTED_ACTION_FRAMES}）`
            };
        }
    }

    const framesHeader = readHeaderCaseInsensitive(headers, 'x-pack-frames');
    if (framesHeader) {
        const declared = Object.fromEntries(
            framesHeader.split(',').map((p) => p.trim().split(':')).filter((kv) => kv.length === 2).map(([k, v]) => [k.trim(), Number(v)])
        );
        if (declared.idle !== idleCount) {
            return {
                ok: false,
                code: 'pack_verify_failed',
                reason: 'frames_header_mismatch',
                message: `X-Pack-Frames 声明 idle=${declared.idle} 与实际 ${idleCount} 不一致`
            };
        }
        for (const act of CAMERA_PACK_REQUIRED_ACTIONS) {
            if (declared[act] !== pack[act].length) {
                return {
                    ok: false,
                    code: 'pack_verify_failed',
                    reason: 'frames_header_mismatch',
                    message: `X-Pack-Frames 声明 ${act}=${declared[act]} 与实际 ${pack[act].length} 不一致`
                };
            }
        }
    }

    let firstDims = null;
    const allKeys = ['idle', ...CAMERA_PACK_REQUIRED_ACTIONS];
    for (const key of allKeys) {
        const framesArr = pack[key];
        for (let i = 0; i < framesArr.length; i += 1) {
            const b64 = framesArr[i];
            if (typeof b64 !== 'string' || b64.length < 32 || !/^[A-Za-z0-9+/=\r\n]+$/.test(b64)) {
                return {
                    ok: false,
                    code: 'pack_verify_failed',
                    reason: 'invalid_base64',
                    action: key,
                    frameIndex: i,
                    message: `帧 ${key}[${i}] base64 非法`
                };
            }
            const imgBuf = Buffer.from(b64, 'base64');
            const dims = parseJpegDimensions(imgBuf);
            if (!dims) {
                return {
                    ok: false,
                    code: 'pack_verify_failed',
                    reason: 'jpeg_decode_failed',
                    action: key,
                    frameIndex: i,
                    message: `帧 ${key}[${i}] JPEG 解码失败`
                };
            }
            if (!firstDims) firstDims = dims;
            if (expectedDims && expectedDims.width > 0 && expectedDims.height > 0) {
                if (dims.width !== expectedDims.width || dims.height !== expectedDims.height) {
                    return {
                        ok: false,
                        code: 'pack_verify_failed',
                        reason: 'frame_dimension_mismatch',
                        action: key,
                        frameIndex: i,
                        actualDims: dims,
                        expectedDims,
                        message: `帧 ${key}[${i}] 尺寸 ${dims.width}x${dims.height} 与期望 ${expectedDims.width}x${expectedDims.height} 不符`
                    };
                }
            } else if (dims.width !== firstDims.width || dims.height !== firstDims.height) {
                return {
                    ok: false,
                    code: 'pack_verify_failed',
                    reason: 'frame_dimension_inconsistent',
                    action: key,
                    frameIndex: i,
                    actualDims: dims,
                    expectedDims: firstDims,
                    message: `帧 ${key}[${i}] 尺寸 ${dims.width}x${dims.height} 与首帧 ${firstDims.width}x${firstDims.height} 不一致`
                };
            }
        }
    }

    return {
        ok: true,
        sha256: actualSha256,
        expectedSha256,
        framesHeader: framesHeader || null,
        pack,
        idleCount,
        actionNames,
        dims: firstDims
    };
};

const verifyFourNodeManifests = (manifestsByNode, requiredNodes = CAMERA_CLUSTER_NODES) => {
    const missingNodes = [];
    const present = [];
    for (const node of requiredNodes) {
        const m = manifestsByNode?.[node];
        if (!m || typeof m !== 'object' || !m.files || typeof m.files !== 'object' || Object.keys(m.files).length === 0) {
            missingNodes.push(node);
        } else {
            present.push(node);
        }
    }
    if (missingNodes.length > 0) {
        return {
            ok: false,
            missingNodes,
            mismatches: [],
            message: `节点缺少有效 manifest.json：${missingNodes.join(', ')}`
        };
    }
    const refNode = present.includes('spark-f9b3') ? 'spark-f9b3' : present[0];
    const refFiles = manifestsByNode[refNode].files;
    const refPaths = Object.keys(refFiles).sort();
    const mismatches = [];

    for (const node of present) {
        if (node === refNode) continue;
        const files = manifestsByNode[node].files;
        const paths = Object.keys(files).sort();
        const allPaths = new Set([...refPaths, ...paths]);
        for (const rel of allPaths) {
            const a = refFiles[rel]?.sha256 || null;
            const b = files[rel]?.sha256 || null;
            if (a !== b) {
                mismatches.push({ node, file: rel, expected: a, actual: b });
            }
        }
    }

    if (mismatches.length > 0) {
        const badNodes = [...new Set(mismatches.map((x) => x.node))];
        return {
            ok: false,
            refNode,
            fileCount: refPaths.length,
            missingNodes: [],
            mismatches,
            message: `四节点 manifest 哈希不一致（异常节点: ${badNodes.join(', ')}，差异文件数: ${mismatches.length}）`
        };
    }
    return {
        ok: true,
        refNode,
        nodes: present,
        fileCount: refPaths.length,
        mismatches: []
    };
};

const shouldRetrySshExit = (exitCode, attempt, maxRetries = 3) => exitCode === 255 && attempt < maxRetries;
// --- END CAMERA_PACK_VERIFY_HELPERS ---
const resolveCameraPackNodes = () => {
    const envNodes = String(process.env.CAMERA_FEED_NODES || '').split(',').map((s) => s.trim().replace(/\/+$/, '')).filter(Boolean);
    if (envNodes.length > 0) return envNodes;
    const envBase = String(process.env.CAMERA_FEED_BASE || '').trim().replace(/\/+$/, '');
    if (envBase) return [envBase];
    return DEFAULT_CAMERA_PACK_NODES;
};
const readLocalDiffusionPackDir = (dir) => {
    const res = readVerifiedLocalDiffusionPack(dir, { loadFrames: true });
    return res ? res.flat : null;
};
const loadCameraPack = async (profileName, profileId = null) => {
    // Always prioritize a verified local packs/diffusion/ pack regardless of config.json.packSource.
    for (const key of [profileId, profileName].filter(Boolean)) {
        try {
            const dir = getFacecamDir(key);
            const meta = readVerifiedLocalDiffusionPack(dir, { loadFrames: false });
            if (meta) {
                const cacheHit = [profileId, profileName]
                    .filter(Boolean)
                    .map((k) => cameraPackCache.get(k))
                    .find((c) => c && c.packSource === 'diffusion' && c.diffDir === meta.diffDir && Array.isArray(c.pack?.idle) && c.pack.idle.length > 0 && c.actionCount > 0 && Date.now() - c.at < 120000);
                if (cacheHit) {
                    appendCameraPackLog({
                        profile: profileName || profileId,
                        node: `local-diffusion:${meta.diffDir}`,
                        packSource: 'local-diffusion',
                        status: 200,
                        bytes: meta.bytes,
                        ms: 0,
                        idle: meta.idleCount,
                        actions: meta.actionNames.length,
                        ok: true
                    });
                    return cacheHit.pack;
                }
                const t0 = Date.now();
                const loaded = readVerifiedLocalDiffusionPack(dir, { loadFrames: true });
                if (loaded?.flat) {
                    const ms = Date.now() - t0;
                    appendCameraPackLog({
                        profile: profileName || profileId,
                        node: `local-diffusion:${loaded.diffDir}`,
                        packSource: 'local-diffusion',
                        status: 200,
                        bytes: loaded.bytes,
                        ms,
                        idle: loaded.idleCount,
                        actions: loaded.actionNames.length,
                        ok: true
                    });
                    emitCameraTelemetry('camera_pack_fetch', { bytes: loaded.bytes, ms, ok: true, err_code: null }, profileId || profileName);
                    const entry = {
                        at: Date.now(),
                        pack: loaded.flat,
                        actionCount: loaded.actionNames.length,
                        packSource: 'diffusion',
                        diffDir: loaded.diffDir
                    };
                    if (profileName) cameraPackCache.set(profileName, entry);
                    if (profileId) cameraPackCache.set(profileId, entry);
                    return loaded.flat;
                }
            }
        } catch { /* fallback to remote/disk */ }
    }
    const cached = cameraPackCache.get(profileName);
    if (cached && Array.isArray(cached.pack?.idle) && cached.pack.idle.length > 0 && cached.actionCount > 0 && Date.now() - cached.at < 120000) {
        return cached.pack;
    }
    const nodes = resolveCameraPackNodes();
    const attempts = [];
    const totalAttempts = Math.max(2, nodes.length);
    for (let attempt = 0; attempt < totalAttempts; attempt += 1) {
        const base = nodes[attempt % nodes.length];
        const t0 = Date.now();
        let status = 0, bytes = 0, idleCount = 0, actionCount = 0, errMsg = null;
        try {
            const timeoutMs = CAMERA_PACK_TIMEOUT_MS || 90000;
            const r = await fetch(`${base}/pack?w=1280&q=90&n=32`, { signal: AbortSignal.timeout(timeoutMs) });
            status = r.status;
            const rawBuf = Buffer.from(await r.arrayBuffer());
            bytes = rawBuf.length;
            if (r.ok) {
                const ver = verifyCameraPackPayload(rawBuf, r.headers, null);
                if (ver.ok) {
                    const pack = ver.pack;
                    idleCount = ver.idleCount;
                    actionCount = ver.actionNames.length;
                    if (Array.isArray(pack?.idle) && pack.idle.length > 0 && actionCount > 0) {
                        const ms = Date.now() - t0;
                        appendCameraPackLog({ profile: profileName, node: base, status, bytes, ms, idle: idleCount, actions: actionCount, ok: true });
                        emitCameraTelemetry('camera_pack_fetch', { bytes, ms, ok: true, err_code: null }, profileId || profileName);
                        Object.defineProperty(pack, '_verify', {
                            value: { sha256: ver.sha256, dims: ver.dims, framesHeader: ver.framesHeader },
                            enumerable: false
                        });
                        cameraPackCache.set(profileName, { at: Date.now(), pack, actionCount });
                        return pack;
                    }
                    errMsg = actionCount === 0 ? 'empty_actions' : 'empty_idle';
                } else {
                    errMsg = `${ver.code}:${ver.reason}`;
                }
            } else {
                errMsg = `http_${status}`;
            }
        } catch (err) {
            errMsg = err?.name === 'TimeoutError' ? `timeout_${CAMERA_PACK_TIMEOUT_MS}ms` : (err?.message || String(err));
        }
        const ms = Date.now() - t0;
        attempts.push({ node: base, status, bytes, ms, idle: idleCount, actions: actionCount, error: errMsg });
        appendCameraPackLog({ profile: profileName, node: base, status, bytes, ms, idle: idleCount, actions: actionCount, ok: false, error: errMsg });
        emitCameraTelemetry('camera_pack_fetch', { bytes, ms, ok: false, err_code: normalizeErrCode(errMsg) }, profileId || profileName);
        if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 400));
    }
    // Disk fallback: only accept when BOTH idle.json AND actions.json have non-empty frames (returned flat)
    for (const key of [profileId, profileName].filter(Boolean)) {
        try {
            const diskT0 = Date.now();
            const dir = getFacecamDir(key);
            const idlePath = path.join(dir, 'idle.json');
            const actionsPath = path.join(dir, 'actions.json');
            if (fs.existsSync(idlePath) && fs.existsSync(actionsPath)) {
                const idleRaw = fs.readFileSync(idlePath, 'utf8');
                const actionsRaw = fs.readFileSync(actionsPath, 'utf8');
                const idle = JSON.parse(idleRaw);
                const parsedActions = JSON.parse(actionsRaw);
                const { flat, idleCount, actionNames } = normalizeCameraPack({ idle, actions: parsedActions });
                if (idleCount > 0 && actionNames.length > 0) {
                    const diskBytes = Buffer.byteLength(idleRaw, 'utf8') + Buffer.byteLength(actionsRaw, 'utf8');
                    const diskMs = Date.now() - diskT0;
                    appendCameraPackLog({ profile: profileName, node: `disk:${dir}`, status: 200, bytes: diskBytes, ms: diskMs, idle: idleCount, actions: actionNames.length, ok: true });
                    emitCameraTelemetry('camera_pack_fetch', { bytes: diskBytes, ms: diskMs, ok: true, err_code: null }, profileId || profileName);
                    Object.defineProperty(flat, '_fromDiskDir', { value: dir, enumerable: false });
                    return flat;
                }
            }
        } catch { /* ignore */ }
    }
    const packError = {
        at: new Date().toISOString(),
        profile: profileName || null,
        profileId: profileId || null,
        reason: attempts[attempts.length - 1]?.error || 'pack_load_failed',
        attempts
    };
    writeCameraPackError(packError);
    return { _packError: packError };
};
import {
    FACECAM_ROOT,
    getFacecamDir,
    writeFileAtomicSync,
    deriveCameraIds,
    resolveCameraModelForPreset,
    readVerifiedLocalDiffusionPack,
    prepareFacecamDiskConfig,
    writeFacecamDiskPack,
    writeFacecamAction
} from './camera-fingerprint.mjs';
const cameraInject = await (async () => {
    for (const spec of [
        '../shared/camera-inject/camoufox-camera.mjs',
        '../../camera/inject/camoufox-camera.mjs',
        '../camera/inject/camoufox-camera.mjs',
        './camera/inject/camoufox-camera.mjs'
    ]) {
        try {
            return await import(new URL(spec, import.meta.url).href);
        } catch {
            /* 尝试下一个候选路径 */
        }
    }
    return null;
})();

const cameraStore = await (async () => {
    for (const spec of [
        '../shared/camera-inject/store.mjs',
        '../camera/inject/store.mjs',
        './camera/inject/store.mjs',
        '../../camera/inject/store.mjs'
    ]) {
        try {
            return await import(new URL(spec, import.meta.url).href);
        } catch {
            /* 尝试下一个候选路径 */
        }
    }
    return null;
})();
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import zlib from 'node:zlib';
import { createRequire } from 'node:module';
import { DatabaseSync } from 'node:sqlite';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { pipeline } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

import {
    USABLE_DEVICE_PRESET_CATALOG,
    listUsableDevicePresets,
    resolveDeterministicDeviceProfile,
    sanitizeAdsPowerProfileToCoherentPreset,
    expandCompatibleLanguages,
    buildAcceptLanguageHeader,
    resolveCountryGeoProfile,
    selectCoherentSpeechVoices,
    createCoherentMediaDevices,
    evaluatePortScanRequest,
    evaluateInternalSchemeAccess,
    isLocalOrPrivateTarget,
    CanvasWebglConsistencyLedger,
    resolveGeoCoordinatesWithDeterministicJitter,
    OS_FONT_CATALOG
} from '../src/camoufox/device-presets.js';
import { validateHardwareModelSpec } from '../src/camoufox/hardware-models.js';
import {
    SDK_LAUNCHER_CONSTANTS,
    BROWSER_CHROME_HEIGHT,
    getInstalledCamoufoxMajorVersion,
    normalizeShortOs,
    resolveCanonicalWebglDonor,
    resolveEffectiveHardwareSpec,
    resolveDefaultCanvasNoise,
    buildCoherentBfpGeometry,
    selectHostAffinityPresetPool,
    validateFinalCamouConfig,
    assertCoherentCamouConfig
} from '../src/camoufox/launch-profile-builder.js';
import {
    collectBrowserFingerprint,
    evaluatePlatformCoherence,
    evaluateWireToDomCoherence
} from '../src/camoufox/coherence-auditor.js';
import {
    createProfile as createCamoufoxProfile,
    startProfile as startCamoufoxProfile,
    stopProfile as stopCamoufoxProfile,
    deleteProfile as deleteCamoufoxProfile,
    listProfiles as listCamoufoxProfiles,
    getActiveProfileIds,
    ensureProfileStorage
} from '../src/camoufox/client.js';
import {
    locateProfile,
    resolveProfilesRoot,
    readProfileMetadata,
    writeProfileMetadata,
    prepareNativeLogs,
    acquireProfileLease,
    acquireProfileTrafficDeletionLease,
    PRIVATE_NATIVE_LOG,
    releaseProfileLease
} from '../src/camoufox/profile-storage.js';
import {
    CamoufoxTrafficRecorder,
    STATIC_SDK_OR_ASSET_URL_RE,
    buildNativeLogEnvironment,
    verifyTrafficIntegrity
} from '../src/camoufox/traffic-recorder.js';
import { installPersistentHostGpuCache } from '../src/camoufox/host-gpu-cache.js';
import {
    isCamoufoxModuleResolvable,
    isPackageEntryResolvable
} from '../src/camoufox/sdk-resolution.js';
import {
    listCaptureDirectory,
    readCaptureFile,
    readCapturePayload
} from '../src/camoufox/capture-io.js';
import { parseProxyAddress } from '../src/utils/proxy-protocol.js';
import {
    ensureStateDirectory,
    getDefaultProfilesDirectory as getRawDefaultProfilesDirectory,
    getStateDirectory
} from '../src/utils/state-paths.js';

function getCanonicalProfilesDirectory() {
    const raw = getRawDefaultProfilesDirectory();
    try {
        return resolveProfilesRoot(raw, true);
    } catch {
        return raw;
    }
}

/**
 * phone-edge 客户端的凭据来源：进程环境优先，其次 /etc/phone-edge/phone-edge.env（deb 安装后的位置）。
 * 只在需要时才读文件，凭据不会出现在返回值里。
 */
function loadEdgeEnvFile(filePath) {
    const target = filePath || process.env.PHONE_EDGE_ENV_FILE || '/etc/phone-edge/phone-edge.env';
    const out = {};
    try {
        const raw = fs.readFileSync(target, 'utf8');
        for (const line of raw.split('\n')) {
            const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/.exec(line);
            if (m) out[m[1]] = m[2];
        }
    } catch {
        // 没有文件就只用进程环境
    }
    return out;
}

function buildEdgeClient(params = {}) {
    const fileEnv = loadEdgeEnvFile(params.envFile);
    const env = { ...fileEnv, ...process.env };
    return createEdgeClient({
        baseUrl: params.baseUrl || env.PHONE_EDGE_BASE || undefined,
        username: params.username || env.EDGE_USERNAME || '',
        password: params.password || env.EDGE_PASSWORD || '',
        shellKey: params.shellKey || env.PHONE_SHELL_KEY || '',
        timeoutMs: Number(params.timeoutMs) || 30000
    });
}

function getDefaultProfilesDirectory() {
    return getCanonicalProfilesDirectory();
}
import {
    ensurePrivateDirectory,
    readPrivateFile,
    writePrivateFile
} from '../src/utils/private-storage.js';
import {
    listTrafficProfiles,
    queryProfileTraffic
} from '../scripts/query-traffic-attribution.js';
import {
    DEFAULT_NETWORK_CONFIG,
    DNS_DISGUISE_PRESETS,
    detectNetdAvailability,
    normalizeNetworkConfig,
    preflightProxyHandshake,
    startProfileNetworkEngine
} from './netd-bridge.mjs';
import { classifyPrivateOrLoopbackHost, startLocalProxyRelay } from './proxy-relay.mjs';

// 固定本地中继：浏览器始终连 127.0.0.1:<port>（无需认证），
// 隧道“假活”时只需 setUpstream 换上游，不重启浏览器。
const pinnedRelays = new Map();
import { createEdgeClient, extractVerificationCode, normalizeTunnelEgress } from './edge-client.mjs';
import {
    decodeKnockToken,
    extractCloudSessionCookieFromHeaders,
    normalizeCloudConfig,
    probeCloudHealth,
    proxyCloudHttpRequest,
    proxyCloudWebSocketUpgrade,
    requestCloudGatewayBinary,
    requestCloudGatewayJson,
    sendCloudKnockSequence
} from './cloud-bridge.mjs';
import {
    exportProfileSyncBundle,
    importProfileSyncBundle
} from './profile-sync.mjs';
import {
    SYNC_FRAME_CONTENT_TYPE,
    decodeSyncBinaryFrame,
    encodeSyncBinaryFrame
} from '../shared/zstd-duplex-dict.mjs';
import { createDesktopAppUpdater } from './app-updater.mjs';
import { createDesktopTelemetry } from './telemetry.mjs';
import { createCameraTelemetry, normalizeErrCode } from './camera-telemetry.mjs';

let _cameraTelemetryInstance = null;
function getCameraTelemetry() {
    if (_cameraTelemetryInstance) return _cameraTelemetryInstance;
    try {
        _cameraTelemetryInstance = createCameraTelemetry({
            onEvent: (sanitizedEv) => {
                try {
                    const t = typeof getAdminTelemetry === 'function' ? getAdminTelemetry() : null;
                    if (t && typeof t.capture === 'function') {
                        t.capture({
                            level: sanitizedEv.ok === false || sanitizedEv.event === 'camera_gum_error' ? 'warn' : 'info',
                            category: 'camera',
                            message: sanitizedEv.event,
                            context: sanitizedEv
                        });
                    }
                } catch { /* ignore */ }
            }
        });
    } catch {
        _cameraTelemetryInstance = null;
    }
    return _cameraTelemetryInstance;
}

function emitCameraTelemetry(event, fields = {}, profileKey = null) {
    queueMicrotask(() => {
        try {
            const tel = getCameraTelemetry();
            if (!tel) return;
            const resolvedKey = profileKey ? resolveIdentityProfileId(profileKey, profileKey) : null;
            tel.record(event, fields, { profileKey: resolvedKey });
        } catch { /* ignore */ }
    });
}

function resolveProfileCameraOptions(profile) {
    if (!cameraInject || typeof cameraInject.resolveCameraOptions !== 'function') return null;
    const keys = [profile?.name, profile?.id].filter((k) => typeof k === 'string' && k.trim());
    if (keys.length === 0) return cameraInject.resolveCameraOptions(undefined, undefined);
    return cameraInject.resolveCameraOptions(undefined, keys);
}

function sanitizeProxyForTelemetry(proxy) {
    if (!proxy || typeof proxy !== 'object') return null;
    const redactUrlCreds = (raw) => {
        if (typeof raw !== 'string' || !raw) return raw ?? null;
        return raw.replace(/([a-z][a-z0-9+.-]*:\/\/)([^/@\s]+)@/gi, '$1[redacted]@');
    };
    const out = { ...proxy };
    if ('username' in out && out.username) out.username = '[redacted]';
    if ('password' in out && out.password) out.password = '[redacted]';
    if ('server' in out) out.server = redactUrlCreds(out.server);
    if ('url' in out) out.url = redactUrlCreds(out.url);
    if ('rotate_url' in out) out.rotate_url = redactUrlCreds(out.rotate_url);
    if ('checker_url' in out) out.checker_url = redactUrlCreds(out.checker_url);
    return out;
}

// Single source of truth for the Google QR→SMS User-Agent / redirect rules.
// The very same file is loaded first by the bundled WebExtension
// (manifest.json -> background.scripts[0]), so the extension webRequest listener and the
// Playwright route guard below can never disagree about which requests to rewrite.
import './vendor/extensions/google-qr-sms-helper/qr-ua-rules.js';

const QR_UA_RULES = globalThis.CamoufoxQrUaRules || null;
let warnedMissingQrRules = false;

function warnMissingQrRulesOnce() {
    if (warnedMissingQrRules) return;
    warnedMissingQrRules = true;
    console.warn('[Camoufox Studio] vendor/extensions/google-qr-sms-helper/qr-ua-rules.js is missing: Google QR verification UA downgrade rules are disabled.');
}
import {
    addActiveDockStackItem,
    cleanActiveDockStack,
    ensureDockFanStackPinned,
    ensureHudPyObjcInstalledBackground,
    ensureProfileDockExecutable,
    getInternalProfileRuntimeRoot,
    removeActiveDockStackItem,
    resolvePyObjcPythonSync,
    spawnBrowserAccountHud,
    writeFirefoxUserChrome,
    writeProfileStartPage
} from './browser-branding.mjs';
import { createLocalCloudSyncManager } from './local-cloud-sync.mjs';
import { checkIpReputation, evaluateIpAdoption } from './ip-reputation.mjs';

const execFileAsync = promisify(execFile);
const activeLocalProcesses = new Map();
const profileRuntimeProxyAlerts = new Map();
const cloudSyncSessionCookies = new Map();

function recordProfileRuntimeProxyAlert(profile, errInfo) {
    const profileId = String(profile?.id || '').trim();
    if (!profileId || !errInfo) return;
    const prev = profileRuntimeProxyAlerts.get(profileId);
    const alert = {
        profileId,
        profileName: String(profile?.name || profileId),
        at: errInfo.at || new Date().toISOString(),
        protocol: errInfo.protocol || null,
        proxyEndpoint: errInfo.proxyEndpoint || null,
        reason: errInfo.reason || 'unreachable',
        code: errInfo.code || 'proxy_error',
        shortLabel: errInfo.shortLabel || '代理异常',
        humanMessage: errInfo.humanMessage || errInfo.rawError || '代理连接异常',
        rawError: errInfo.rawError || ''
    };
    profileRuntimeProxyAlerts.set(profileId, alert);
    const nowMs = Date.now();
    const prevAtMs = prev?._telemetryAtMs || 0;
    if (!CLOUD_MODE && (prev?.reason !== alert.reason || nowMs - prevAtMs >= 60_000)) {
        alert._telemetryAtMs = nowMs;
        try {
            const tel = getAdminTelemetry();
            tel.capture({
                level: 'warn',
                category: 'proxy-runtime-error',
                message: `[${alert.profileName}] ${alert.shortLabel}: ${alert.rawError || alert.humanMessage}`,
                context: {
                    profileId: alert.profileId,
                    profileName: alert.profileName,
                    protocol: alert.protocol,
                    proxyEndpoint: alert.proxyEndpoint,
                    reason: alert.reason,
                    code: alert.code,
                    rawError: alert.rawError
                }
            });
            void tel.flush?.().catch(() => {});
        } catch {}
    } else if (prev?._telemetryAtMs) {
        alert._telemetryAtMs = prev._telemetryAtMs;
    }
}

function getPublicProxyAlertsSnapshot() {
    const out = {};
    for (const [profileId, alert] of profileRuntimeProxyAlerts.entries()) {
        if (!activeLocalProcesses.has(profileId)) {
            profileRuntimeProxyAlerts.delete(profileId);
            continue;
        }
        const { _telemetryAtMs, ...pub } = alert;
        out[profileId] = pub;
    }
    return out;
}

async function verifyBoundProxyBeforeLaunch(profile, proxy, { timeoutMs = 4000 } = {}) {
    if (!proxy || proxy.kind === 'wireguard' || !proxy.host || !proxy.port) {
        return { ok: true, skipped: true };
    }
    const check = await preflightProxyHandshake(proxy, timeoutMs);
    if (check.ok) return check;
    const proxyEndpoint = `${proxy.kind || 'socks5'}://${proxy.host}:${proxy.port}`;
    if (!CLOUD_MODE) {
        try {
            const tel = getAdminTelemetry();
            tel.capture({
                level: 'warn',
                category: 'proxy-preflight',
                message: `${check.shortLabel} ${proxyEndpoint} (${check.rawError || check.code}, ${check.ms}ms)`,
                context: {
                    profileId: profile?.id || null,
                    profileName: profile?.name || profile?.id || null,
                    proxyId: proxy.id || null,
                    proxyEndpoint,
                    reason: check.reason || null,
                    code: check.code || null,
                    rawError: check.rawError || null,
                    ms: check.ms
                }
            });
            void tel.flush?.().catch(() => {});
        } catch {}
    }
    const httpStatus = (check.reason === 'auth_failed' || check.reason === 'auth_required') ? 409 : 502;
    throw new RpcError(httpStatus, `❌ ${check.humanMessage}`, check.code || 'proxy_unreachable_local');
}

function normalizeCloudServerKey(serverUrl) {
    return String(serverUrl || '').trim().replace(/\/+$/, '');
}

function getCloudSyncSessionCookie(serverUrl) {
    const key = normalizeCloudServerKey(serverUrl);
    if (!key) return '';
    return cloudSyncSessionCookies.get(key) || '';
}

function setCloudSyncSessionCookie(serverUrl, cookiePair) {
    const key = normalizeCloudServerKey(serverUrl);
    if (!key) return;
    const trimmed = String(cookiePair || '').trim();
    if (!trimmed) {
        cloudSyncSessionCookies.delete(key);
    } else {
        cloudSyncSessionCookies.set(key, trimmed);
    }
}

function resolveProfileDataDir(profile, { forExport = false } = {}) {
    const profilesDir = getDefaultProfilesDirectory();
    const profileId = String(profile?.id || '').trim();
    const profileRoot = resolveSafeProfilePath(profilesDir, profileId);
    const safeId = profileId.replace(/[^a-zA-Z0-9._-]/g, '_');
    const cacheNamespace = String(process.env.CAMOUFOX_EDITION || '').trim().toLowerCase() === 'client'
        ? 'CamoufoxCloudClient'
        : 'CamoufoxStudio';
    const runtimeRoot = process.platform === 'darwin'
        ? path.join(os.homedir(), 'Library', 'Caches', cacheNamespace, 'profiles', safeId)
        : profileRoot;
    const runtimeBrowserData = path.join(runtimeRoot, 'browser-data');
    if (forExport && process.platform === 'darwin' && !fs.existsSync(runtimeBrowserData)) {
        const legacyBrowserData = path.join(profileRoot, 'browser-data');
        if (fs.existsSync(legacyBrowserData)) {
            return legacyBrowserData;
        }
    }
    return runtimeBrowserData;
}

async function isProfileRunningForSync(profileId) {
    const id = String(profileId || '').trim();
    if (!id) return false;
    if (activeLocalProcesses.has(id)) return true;
    try {
        if (getActiveProfileIds().includes(id)) return true;
    } catch {
        // ignore
    }
    try {
        const liveMap = await refreshRunningProfilePidsAsync(true);
        if (liveMap.has(id)) return true;
    } catch {
        // ignore
    }
    return false;
}

async function requestCloudSyncGatewayBinary(cfg, reqOpts = {}) {
    const requestOnce = () => requestCloudGatewayBinary(cfg.serverUrl, {
        ...reqOpts,
        tlsFingerprintSha256: cfg.tlsFingerprintSha256
    });
    try {
        return await requestOnce();
    } catch (firstErr) {
        const parsed = decodeKnockToken(cfg.knockToken);
        if (!parsed) throw firstErr;
        try {
            await sendCloudKnockSequence({
                host: parsed.host,
                ports: parsed.ports,
                secret: parsed.secret,
                delayMs: 120
            });
            await new Promise((r) => setTimeout(r, 180));
        } catch {
            throw firstErr;
        }
        return await requestOnce();
    }
}

async function requestCloudSyncGatewayJson(cfg, reqOpts = {}) {
    const requestOnce = () => requestCloudGatewayJson(cfg.serverUrl, {
        ...reqOpts,
        tlsFingerprintSha256: cfg.tlsFingerprintSha256
    });
    try {
        return await requestOnce();
    } catch (firstErr) {
        const parsed = decodeKnockToken(cfg.knockToken);
        if (!parsed) throw firstErr;
        try {
            await sendCloudKnockSequence({
                host: parsed.host,
                ports: parsed.ports,
                secret: parsed.secret,
                delayMs: 120
            });
            await new Promise((r) => setTimeout(r, 180));
        } catch {
            throw firstErr;
        }
        return await requestOnce();
    }
}

function getSyncDuplexManager() {
    try {
        return getAdminTelemetry()?.getDuplexManager?.() || null;
    } catch {
        return null;
    }
}

function buildSyncZstdAcceptHeaders(duplex) {
    const headers = { 'Accept-Encoding': 'zstd-dict, zstd' };
    try {
        const activeRx = duplex?.getActiveRxDict?.();
        if (activeRx?.sha256) {
            headers['X-Zstd-Accept-Dict-Sha256'] = activeRx.sha256;
        }
    } catch {}
    return headers;
}

function maybeSyncServerDictFromSyncHeaders(resHeaders, duplex) {
    try {
        const serverSha = String(resHeaders?.['x-zstd-server-dict-sha256'] || '').trim().toLowerCase();
        if (!serverSha || (duplex && duplex.getDict(serverSha))) return;
        const telemetry = getAdminTelemetry();
        if (telemetry && typeof telemetry.syncServerDict === 'function') {
            void telemetry.syncServerDict(serverSha).catch(() => {});
        }
    } catch {}
}

async function pushClientTxDictForSync(cfg, dictEntry, duplex) {
    if (!dictEntry || !dictEntry.dict) return false;
    let wireBody = dictEntry.dict;
    const headers = {
        'X-Zstd-Dict-Sha256': dictEntry.sha256,
        'X-Zstd-Dict-Gen': String(dictEntry.gen || 1),
        'X-Zstd-Dict-Trainer': String(dictEntry.trainer || 'xfrpc-auto-dict'),
        ...buildSyncZstdAcceptHeaders(duplex)
    };
    try {
        const compressed = zlib.zstdCompressSync(dictEntry.dict);
        if (compressed.length < dictEntry.dict.length) {
            wireBody = compressed;
            headers['Content-Encoding'] = 'zstd';
        }
    } catch {}
    try {
        const res = await requestCloudSyncGatewayBinary(cfg, {
            path: '/api/telemetry/dict',
            method: 'POST',
            contentType: 'application/octet-stream',
            accept: 'application/json',
            headers,
            body: wireBody,
            duplex,
            timeoutMs: 15_000
        });
        return res.status >= 200 && res.status < 300;
    } catch {
        return false;
    }
}

function computeSyncSavedPct(rawBytes, wireBytes) {
    const raw = Number(rawBytes);
    const wire = Number(wireBytes);
    if (!Number.isFinite(raw) || raw <= 0 || !Number.isFinite(wire) || wire < 0) return 0;
    return Math.max(0, Math.min(99, Math.round((1 - wire / raw) * 100)));
}
const inFlightLaunches = new Map();
const IN_FLIGHT_LAUNCH_TIMEOUT_MS = 45_000;
const launchBundleCache = new Map();
const MAX_LAUNCH_BUNDLE_CACHE = 128;

// Prevent any stray proxy/browser socket error (EPIPE/ECONNRESET) from killing the local UI bridge
process.on('uncaughtException', (err) => {
    try {
        const logDir = path.join(ensureStateDirectory(), 'logs');
        ensurePrivateDirectory(logDir, { requireOwner: true });
        fs.appendFileSync(
            path.join(logDir, 'bridge-errors.log'),
            `[${new Date().toISOString()}] uncaughtException: ${err?.stack || err}\n`,
            { mode: 0o600 }
        );
    } catch {
        // never throw from error logger
    }
});
process.on('unhandledRejection', (reason) => {
    try {
        const logDir = path.join(ensureStateDirectory(), 'logs');
        ensurePrivateDirectory(logDir, { requireOwner: true });
        fs.appendFileSync(
            path.join(logDir, 'bridge-errors.log'),
            `[${new Date().toISOString()}] unhandledRejection: ${reason?.stack || reason}\n`,
            { mode: 0o600 }
        );
    } catch {
        // never throw from error logger
    }
});

function getCamoufoxCacheRoot() {
    if (process.platform === 'win32') {
        const localAppData = process.env.LOCALAPPDATA;
        const base = localAppData && path.isAbsolute(localAppData)
            ? localAppData
            : path.join(os.homedir(), 'AppData', 'Local');
        return path.join(base, 'camoufox', 'camoufox', 'Cache');
    }
    if (process.platform === 'darwin') {
        return path.join(os.homedir(), 'Library', 'Caches', 'camoufox');
    }
    const xdg = String(process.env.XDG_CACHE_HOME || '').trim();
    return path.join(xdg || path.join(os.homedir(), '.cache'), 'camoufox');
}

function camoufoxExecutableInDir(installDir) {
    if (!installDir) return null;
    if (process.platform === 'darwin') {
        return path.join(installDir, 'Camoufox.app', 'Contents', 'MacOS', 'camoufox');
    }
    if (process.platform === 'win32') {
        return path.join(installDir, 'camoufox.exe');
    }
    return path.join(installDir, 'camoufox-bin');
}

function readBrowserApplicationVersion(executablePath) {
    if (!executablePath) return null;
    try {
        const dir = path.dirname(executablePath);
        const iniCandidates = [
            path.basename(dir) === 'MacOS'
                ? path.join(path.dirname(dir), 'Resources', 'application.ini')
                : path.join(dir, 'application.ini'),
            path.join(dir, 'application.ini')
        ];
        for (const ini of iniCandidates) {
            if (!fs.existsSync(ini)) continue;
            const raw = fs.readFileSync(ini, 'utf8');
            const m = raw.match(/^Version=([^\r\n]+)/m);
            if (m && m[1]) return m[1].trim();
        }
    } catch {
        // ignore
    }
    return null;
}

function hasCamoufoxPatchBundle(execPath) {
    if (!execPath || !fs.existsSync(execPath)) return false;
    const candidates = [
        path.dirname(execPath),
        path.resolve(path.dirname(execPath), '..', 'Resources')
    ];
    return candidates.some(
        (dir) => fs.existsSync(path.join(dir, 'properties.json')) && fs.existsSync(path.join(dir, 'camoufox.cfg'))
    );
}

function getBundledCamoufoxRoot() {
    const suiteRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const candidate = path.join(suiteRoot, 'runtime', 'camoufox');
    return fs.existsSync(candidate) ? candidate : null;
}

const pendingFontsHydrationByDir = new Map();

function hasInstalledCamoufoxFonts(browserDir) {
    const fontsDir = path.join(browserDir, 'fonts');
    if (!fs.existsSync(fontsDir)) return false;
    if (fs.existsSync(path.join(fontsDir, '.hydrated'))) return true;
    try {
        let count = 0;
        for (const ent of fs.readdirSync(fontsDir, { withFileTypes: true })) {
            if (ent.isFile() && /\.(ttf|otf|ttc|woff2?)$/i.test(ent.name)) {
                count += 1;
                if (count >= 10) return true;
            }
        }
    } catch {}
    return false;
}

async function downloadFileToPath(urlString, dstPath, { expectedSha256 = '' } = {}) {
    const res = await fetch(urlString, { redirect: 'follow' });
    if (!res.ok || !res.body) {
        throw new Error(`HTTP ${res.status} ${res.statusText} for ${urlString}`);
    }
    const tmpPath = `${dstPath}.part-${process.pid}-${Date.now()}`;
    const hasher = expectedSha256 ? crypto.createHash('sha256') : null;
    const out = fs.createWriteStream(tmpPath);
    try {
        for await (const chunk of res.body) {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            if (hasher) hasher.update(buf);
            if (!out.write(buf)) {
                await new Promise((resolve) => out.once('drain', resolve));
            }
        }
        await new Promise((resolve, reject) => {
            out.on('finish', resolve);
            out.on('error', reject);
            out.end();
        });
        if (hasher) {
            const actual = hasher.digest('hex').toLowerCase();
            const expected = String(expectedSha256).trim().toLowerCase();
            if (actual !== expected) {
                throw new Error(`SHA-256 mismatch for ${urlString}: expected ${expected}, got ${actual}`);
            }
        }
        fs.renameSync(tmpPath, dstPath);
    } catch (err) {
        try { out.destroy(); } catch {}
        try { fs.rmSync(tmpPath, { force: true }); } catch {}
        throw err;
    }
}

async function extractFontsOnlyFromZip(zipPath, browserDir) {
    const { default: AdmZip } = await import('adm-zip');
    const zip = new AdmZip(zipPath);
    const fontsRoot = path.resolve(browserDir, 'fonts');
    fs.mkdirSync(fontsRoot, { recursive: true });
    let files = 0;
    let bytes = 0;
    for (const entry of zip.getEntries()) {
        if (entry.isDirectory) continue;
        const norm = String(entry.entryName || '').replace(/\\/g, '/').replace(/^\.\/+/, '');
        if (!norm.startsWith('fonts/')) continue;
        const rel = norm.slice('fonts/'.length);
        if (!rel || rel.includes('..') || rel.startsWith('/')) continue;
        const dst = path.resolve(fontsRoot, ...rel.split('/'));
        if (!dst.startsWith(fontsRoot + path.sep)) continue;
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        const data = entry.getData();
        fs.writeFileSync(dst, data);
        files += 1;
        bytes += data.length;
    }
    return { files, bytes };
}

async function ensureBundledFontsHydrated(targetExecutableOrDir = null, { awaitRemoteDownload = false } = {}) {
    if (String(process.env.CAMOUFOX_DISABLE_AUTO_FONTS || '').trim() === '1') return;
    const candidateDirs = new Set();
    if (targetExecutableOrDir) {
        const p = path.resolve(targetExecutableOrDir);
        const dir = fs.existsSync(p) && fs.statSync(p).isDirectory() ? p : path.dirname(p);
        candidateDirs.add(dir);
    }
    const bundledRoot = getBundledCamoufoxRoot();
    if (bundledRoot) {
        try {
            const cfgFile = path.join(bundledRoot, 'config.json');
            if (fs.existsSync(cfgFile)) {
                const cfg = JSON.parse(fs.readFileSync(cfgFile, 'utf8'));
                if (cfg?.active_version) {
                    candidateDirs.add(path.join(bundledRoot, cfg.active_version));
                }
            }
        } catch {}
    }

    for (const browserDir of candidateDirs) {
        if (hasInstalledCamoufoxFonts(browserDir)) continue;

        const archivePath = path.join(browserDir, 'fonts.tar.zst');
        const manifestPath = path.join(browserDir, 'fonts-manifest.json');
        const hasLocalArchive = fs.existsSync(archivePath);
        const hasManifest = fs.existsSync(manifestPath);
        if (!hasLocalArchive && !hasManifest) continue;

        let entry = pendingFontsHydrationByDir.get(browserDir);
        if (!entry) {
            const isRemote = !hasLocalArchive;
            const promise = (async () => {
                const startedAt = Date.now();
                const stampPath = path.join(browserDir, 'fonts', '.hydrated');
                let res;
                if (hasLocalArchive) {
                    const { extractTarZst } = await import('../src/utils/tar-zst.mjs');
                    console.log(`[Camoufox Studio] Hydrating local bundled fonts (${archivePath})...`);
                    res = await extractTarZst(archivePath, browserDir, { allowedTopPrefix: 'fonts' });
                    try { fs.rmSync(archivePath, { force: true }); } catch {}
                } else {
                    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
                    const customUrl = String(process.env.CAMOUFOX_FONTS_URL || manifest.fontsArchiveUrl || '').trim();
                    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-fonts-dl-'));
                    try {
                        if (customUrl) {
                            const { extractTarZst } = await import('../src/utils/tar-zst.mjs');
                            const dlZst = path.join(tmpDir, 'fonts.tar.zst');
                            console.log(`[Camoufox Studio] Missing Camoufox fonts detected; downloading ${customUrl}...`);
                            await downloadFileToPath(customUrl, dlZst, {
                                expectedSha256: manifest.fontsArchiveSha256 || ''
                            });
                            res = await extractTarZst(dlZst, browserDir, { allowedTopPrefix: 'fonts' });
                        } else if (manifest.downloadUrl) {
                            const dlZip = path.join(tmpDir, 'camoufox-fonts-src.zip');
                            console.log(`[Camoufox Studio] Missing Camoufox fonts detected; downloading from ${manifest.downloadUrl}...`);
                            await downloadFileToPath(manifest.downloadUrl, dlZip, {
                                expectedSha256: manifest.sha256 || ''
                            });
                            res = await extractFontsOnlyFromZip(dlZip, browserDir);
                        } else {
                            return null;
                        }
                    } finally {
                        try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
                    }
                }
                if (res && res.files > 0) {
                    fs.mkdirSync(path.join(browserDir, 'fonts'), { recursive: true });
                    fs.writeFileSync(stampPath, JSON.stringify({
                        hydratedAt: new Date().toISOString(),
                        files: res.files,
                        bytes: res.bytes
                    }) + '\n');
                    console.log(`[Camoufox Studio] Installed ${res.files} Camoufox fonts (${(res.bytes / 1048576).toFixed(0)} MB) in ${((Date.now() - startedAt) / 1000).toFixed(1)}s`);
                }
                return res;
            })().catch((err) => {
                pendingFontsHydrationByDir.delete(browserDir);
                console.warn(`[Camoufox Studio] Auto font hydration warning: ${err?.message || err}`);
                return null;
            });
            entry = { promise, isRemote };
            pendingFontsHydrationByDir.set(browserDir, entry);
        }

        // Always await fast local extraction; for remote background downloads, don't block browser launch unless requested.
        if (!entry.isRemote || awaitRemoteDownload) {
            await entry.promise;
        }
    }
}

function atomicCopyFileSync(src, dst) {
    const tmp = `${dst}.tmp.${process.pid}.${Date.now()}`;
    try {
        fs.copyFileSync(src, tmp);
        fs.renameSync(tmp, dst);
    } catch (err) {
        try { fs.rmSync(tmp, { force: true }); } catch {}
        throw err;
    }
}

function hydrateBundledCamoufoxAssets({
    syncMmdb = false,
    bundledRoot: bundledRootOverride = undefined,
    cacheRoot: cacheRootOverride = undefined
} = {}) {
    const bundledRoot = bundledRootOverride !== undefined ? bundledRootOverride : getBundledCamoufoxRoot();
    if (!bundledRoot) return { hydrated: false };
    const cacheRoot = cacheRootOverride || getCamoufoxCacheRoot();
    let hydratedAny = false;
    try {
        fs.mkdirSync(cacheRoot, { recursive: true });
        // 1. Seed fpgen model (compressed .zst files + .pinned-model stamp) atomically.
        // Compare bundled .pinned-model content against cached stamp and verify every bundled .zst exists;
        // write .pinned-model LAST via .tmp + renameSync so interrupted copies never leave a half-seeded cache.
        const srcFpgen = path.join(bundledRoot, 'fpgen');
        const dstFpgen = path.join(cacheRoot, 'fpgen');
        if (fs.existsSync(srcFpgen)) {
            const entries = fs.readdirSync(srcFpgen, { withFileTypes: true }).filter((e) => e.isFile());
            const srcPinPath = path.join(srcFpgen, '.pinned-model');
            const dstPinPath = path.join(dstFpgen, '.pinned-model');
            const srcPinContent = fs.existsSync(srcPinPath) ? fs.readFileSync(srcPinPath, 'utf8').trim() : null;
            const dstPinContent = fs.existsSync(dstPinPath) ? fs.readFileSync(dstPinPath, 'utf8').trim() : null;
            const zstFiles = entries.filter((e) => e.name.endsWith('.zst')).map((e) => e.name);
            const allZstPresent = zstFiles.every((name) => {
                const p = path.join(dstFpgen, name);
                try {
                    return fs.existsSync(p) && fs.statSync(p).size > 0;
                } catch {
                    return false;
                }
            });
            const pinMatches = srcPinContent === null ? fs.existsSync(dstPinPath) : (dstPinContent === srcPinContent);
            const needsFpgenHydration = !pinMatches || !allZstPresent;
            if (needsFpgenHydration) {
                fs.mkdirSync(dstFpgen, { recursive: true });
                const nonPinEntries = entries.filter((e) => e.name !== '.pinned-model');
                for (const entry of nonPinEntries) {
                    const s = path.join(srcFpgen, entry.name);
                    const d = path.join(dstFpgen, entry.name);
                    let needCopy = !pinMatches || !fs.existsSync(d);
                    if (!needCopy) {
                        try {
                            needCopy = fs.statSync(d).size !== fs.statSync(s).size;
                        } catch {
                            needCopy = true;
                        }
                    }
                    if (needCopy) {
                        atomicCopyFileSync(s, d);
                        hydratedAny = true;
                    }
                }
                if (fs.existsSync(srcPinPath)) {
                    atomicCopyFileSync(srcPinPath, dstPinPath);
                    hydratedAny = true;
                }
            }
        }
        // 2. Seed GeoIP config.yml immediately, and copy large .mmdb files via .tmp + renameSync
        // asynchronously via setImmediate (unless syncMmdb=true) so server.listen() startup is never blocked.
        const srcGeoip = path.join(bundledRoot, 'geoip');
        const dstGeoip = path.join(cacheRoot, 'geoip');
        if (fs.existsSync(srcGeoip)) {
            const srcCfg = path.join(srcGeoip, 'config.yml');
            const dstCfg = path.join(dstGeoip, 'config.yml');
            if (fs.existsSync(srcCfg) && !fs.existsSync(dstCfg)) {
                fs.mkdirSync(dstGeoip, { recursive: true });
                atomicCopyFileSync(srcCfg, dstCfg);
                hydratedAny = true;
            }
            const srcMmdbDir = path.join(srcGeoip, 'mmdb');
            const dstMmdbDir = path.join(dstGeoip, 'mmdb');
            if (fs.existsSync(srcMmdbDir)) {
                const copyMmdbFiles = () => {
                    try {
                        fs.mkdirSync(dstMmdbDir, { recursive: true });
                        for (const entry of fs.readdirSync(srcMmdbDir, { withFileTypes: true })) {
                            if (!entry.isFile() || !entry.name.endsWith('.mmdb')) continue;
                            const s = path.join(srcMmdbDir, entry.name);
                            const d = path.join(dstMmdbDir, entry.name);
                            let needCopy = !fs.existsSync(d);
                            if (!needCopy) {
                                try {
                                    needCopy = fs.statSync(d).size === 0;
                                } catch {
                                    needCopy = true;
                                }
                            }
                            if (needCopy) {
                                atomicCopyFileSync(s, d);
                                // Touch mtime so camoufox geolocation doesn't immediately try to redownload offline
                                const now = new Date();
                                try { fs.utimesSync(d, now, now); } catch {}
                                hydratedAny = true;
                            }
                        }
                    } catch (err) {
                        console.warn(`[Camoufox Studio] Bundled GeoIP mmdb hydration warning: ${err?.message || err}`);
                    }
                };
                if (syncMmdb) {
                    copyMmdbFiles();
                } else {
                    setImmediate(copyMmdbFiles);
                }
            }
        }
        // 3. Ensure .0.5_FLAG & config.json exist if user cache has no installed browser yet
        const bundledBrowsers = path.join(bundledRoot, 'browsers');
        if (fs.existsSync(bundledBrowsers)) {
            const flagFile = path.join(cacheRoot, '.0.5_FLAG');
            if (!fs.existsSync(flagFile)) {
                try { fs.writeFileSync(flagFile, ''); } catch {}
            }
        }
    } catch (err) {
        console.warn(`[Camoufox Studio] Bundled asset hydration warning: ${err?.message || err}`);
    }
    return { hydrated: hydratedAny, bundledRoot };
}

function discoverInstalledCamoufoxCandidates({
    bundledRoot: bundledRootOverride = undefined,
    cacheRoot: cacheRootOverride = undefined
} = {}) {
    const out = [];
    const seen = new Set();
    const pushIfValid = (execPath, label) => {
        if (!execPath) return;
        const resolved = path.resolve(execPath);
        if (seen.has(resolved)) return;
        if (hasCamoufoxPatchBundle(resolved)) {
            seen.add(resolved);
            out.push({ kind: 'camoufox', executable: resolved, label });
        }
    };
    const envBin = String(process.env.CAMOUFOX_BINARY || process.env.CAMOUFOX_EXECUTABLE_PATH || '').trim();
    if (envBin) {
        pushIfValid(path.resolve(envBin), 'Camoufox Binary (ENV)');
    }
    const scanRoot = (rootDir, suffix = '') => {
        if (!rootDir || !fs.existsSync(rootDir)) return;
        try {
            const cfgFile = path.join(rootDir, 'config.json');
            if (fs.existsSync(cfgFile)) {
                const cfg = JSON.parse(fs.readFileSync(cfgFile, 'utf8'));
                if (cfg?.active_version) {
                    const activeExec = camoufoxExecutableInDir(path.join(rootDir, cfg.active_version));
                    pushIfValid(activeExec, `Camoufox C++ (${path.basename(cfg.active_version)})${suffix}`);
                }
            }
        } catch {
            // ignore config read error
        }
        try {
            const browsersRoot = path.join(rootDir, 'browsers');
            if (fs.existsSync(browsersRoot)) {
                for (const repoEntry of fs.readdirSync(browsersRoot, { withFileTypes: true })) {
                    if (!repoEntry.isDirectory() || repoEntry.name.startsWith('.')) continue;
                    const repoDir = path.join(browsersRoot, repoEntry.name);
                    const versions = fs.readdirSync(repoDir, { withFileTypes: true })
                        .filter((d) => d.isDirectory())
                        .map((d) => d.name)
                        .sort()
                        .reverse();
                    for (const ver of versions) {
                        const execPath = camoufoxExecutableInDir(path.join(repoDir, ver));
                        pushIfValid(execPath, `Camoufox C++ (${ver})${suffix}`);
                    }
                }
            }
        } catch {
            // ignore scan error
        }
        const flatExec = camoufoxExecutableInDir(rootDir);
        pushIfValid(flatExec, `Camoufox C++ App${suffix}`);
    };
    const bundledRoot = bundledRootOverride !== undefined ? bundledRootOverride : getBundledCamoufoxRoot();
    if (bundledRoot) {
        // In packaged desktop mode, prefer the bundled pinned Camoufox.app over stale user-cache browsers.
        // ENV overrides (CAMOUFOX_BINARY / CAMOUFOX_EXECUTABLE_PATH) remain highest priority above.
        scanRoot(bundledRoot, ' [Bundled]');
    }
    scanRoot(cacheRootOverride || getCamoufoxCacheRoot(), '');
    return out;
}

const cachedLocalBrowsers = new Map();
const LOCAL_BROWSER_CACHE_TTL_MS = 10_000;

function detectLocalBrowser({
    allowStockFallback = process.env.CAMOUFOX_ALLOW_STOCK_FIREFOX === 'true',
    force = false
} = {}) {
    const cacheKey = allowStockFallback ? 'stock' : 'strict';
    const now = Date.now();
    const hit = cachedLocalBrowsers.get(cacheKey);
    if (!force && hit && (now - hit.at < LOCAL_BROWSER_CACHE_TTL_MS)) {
        return hit.value;
    }

    const candidates = [
        ...discoverInstalledCamoufoxCandidates(),
        ...(allowStockFallback
            ? [
                {
                    kind: 'firefox',
                    executable: '/Applications/Firefox.app/Contents/MacOS/firefox',
                    label: '⚠️ 原版 Firefox (降级模式 · 无 C++ 硬件隔离)'
                },
                {
                    kind: 'firefox',
                    executable: '/usr/bin/firefox',
                    label: '⚠️ 原版 Firefox (降级模式 · 无 C++ 硬件隔离)'
                },
                {
                    kind: 'chrome',
                    executable: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
                    label: '⚠️ Google Chrome (降级隔离窗口)'
                }
            ]
            : [])
    ];

    let found = null;
    for (const c of candidates) {
        try {
            if (fs.existsSync(c.executable) && fs.statSync(c.executable).isFile()) {
                const version = readBrowserApplicationVersion(c.executable);
                const fallbackMajor = (() => {
                    try {
                        return String(getInstalledCamoufoxMajorVersion(c.executable));
                    } catch {
                        return String(getInstalledCamoufoxMajorVersion());
                    }
                })();
                found = {
                    ...c,
                    version,
                    majorVersion: version ? String(version).split('.')[0] : fallbackMajor,
                    label: c.kind === 'camoufox' && version ? `Camoufox C++ v${version}` : c.label
                };
                break;
            }
        } catch {
            // continue
        }
    }
    cachedLocalBrowsers.set(cacheKey, { at: now, value: found });
    return found;
}

const baselineInstallState = {
    status: 'idle',
    error: null,
    startedAt: null,
    completedAt: null,
    executablePath: null
};
let pendingBaselineInstall = null;

function ensureCamoufoxEngineInstalledBackground() {
    const existing = detectLocalBrowser({ allowStockFallback: false });
    if (existing?.kind === 'camoufox') {
        baselineInstallState.status = 'ready';
        baselineInstallState.error = null;
        baselineInstallState.executablePath = existing.executable;
        return Promise.resolve(existing);
    }
    if (pendingBaselineInstall) return pendingBaselineInstall;
    baselineInstallState.status = 'installing';
    baselineInstallState.error = null;
    baselineInstallState.startedAt = new Date().toISOString();
    const emitDepTelemetry = (level, message, context = {}) => {
        if (CLOUD_MODE) return;
        try {
            getAdminTelemetry().capture({
                level,
                category: 'bootstrap-deps',
                message,
                context: { dependency: 'camoufox-engine', ...context }
            });
        } catch {}
    };
    emitDepTelemetry('info', 'Auto-downloading missing Camoufox browser engine & baseline assets');
    const baselineModPath = [
        '../scripts/ensure-camoufox-baseline.js',
        '../../ops/scripts/ensure-camoufox-baseline.js'
    ].find((rel) => fs.existsSync(path.resolve(__dirname, rel))) || '../scripts/ensure-camoufox-baseline.js';
    pendingBaselineInstall = import(baselineModPath)
        .then(({ ensureCamoufoxBaseline }) => ensureCamoufoxBaseline({ quiet: false, allowSkipInCi: false }))
        .then((res) => {
            cachedLocalBrowsers.clear();
            const detected = detectLocalBrowser({ allowStockFallback: false, force: true });
            if (detected?.kind === 'camoufox') {
                baselineInstallState.status = 'ready';
                baselineInstallState.executablePath = detected.executable;
                baselineInstallState.completedAt = new Date().toISOString();
                emitDepTelemetry('info', `Camoufox browser engine ready (${detected.version || 'unknown'})`, {
                    version: detected.version || null,
                    executable: detected.executable
                });
                return detected;
            }
            throw new Error(res?.skipped ? 'Camoufox 自动安装被环境变量跳过' : 'Camoufox 内核解压后未找到可执行程序');
        })
        .catch((err) => {
            baselineInstallState.status = 'failed';
            baselineInstallState.error = err?.message || String(err);
            emitDepTelemetry('error', `Camoufox browser engine auto-install failed: ${baselineInstallState.error}`, {
                error: baselineInstallState.error
            });
            throw err;
        })
        .finally(() => {
            pendingBaselineInstall = null;
        });
    return pendingBaselineInstall;
}

let cachedOsProfilePids = { at: 0, map: new Map() };
let inFlightPidRefresh = null;

function isPidAlive(pid) {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try {
        process.kill(pid, 0);
        return true;
    } catch {
        return false;
    }
}

function parsePsOutputToProfileMap(out) {
    const map = new Map();
    const customDataDirs = new Map();
    for (const [id, entry] of activeLocalProcesses.entries()) {
        if (entry?.browserDataDir) {
            customDataDirs.set(entry.browserDataDir, id);
        }
    }
    const cacheNamespace = String(process.env.CAMOUFOX_EDITION || '').trim().toLowerCase() === 'client'
        ? 'CamoufoxCloudClient'
        : 'CamoufoxStudio';
    const expectedProfilesDir = (() => {
        try {
            return path.resolve(getDefaultProfilesDirectory());
        } catch {
            return '';
        }
    })();
    const expectedCacheProfilesPrefix = process.platform === 'darwin'
        ? path.join(os.homedir(), 'Library', 'Caches', cacheNamespace, 'profiles') + '/'
        : '';
    for (const line of String(out || '').split(/\r?\n/)) {
        const m = line.match(/^\s*(\d+)\s+(.*)$/);
        if (!m) continue;
        const pid = Number.parseInt(m[1], 10);
        const args = m[2];
        if (/plugin-container|gpu-helper|crashhelper|media-plugin-helper|--type=/i.test(args)) {
            continue;
        }
        const pm = args.match(/(?:--?profile\s+|--user-data-dir=)([^\s"']+\/profiles\/([^/\s"']+)\/browser-data)/);
        if (pm && pm[1] && pm[2]) {
            const matchedDir = pm[1];
            const belongsToThisEdition = process.platform === 'darwin'
                ? (matchedDir.includes('/Library/Caches/')
                    ? (matchedDir.startsWith(expectedCacheProfilesPrefix) || matchedDir.includes(`/${cacheNamespace}/profiles/`))
                    : (!expectedProfilesDir || matchedDir.startsWith(`${expectedProfilesDir}/`)))
                : (!expectedProfilesDir || matchedDir.startsWith(`${expectedProfilesDir}/`));
            if (belongsToThisEdition) {
                map.set(pm[2], pid);
                continue;
            }
        }
        for (const [dataDir, profId] of customDataDirs.entries()) {
            if (args.includes(dataDir)) {
                map.set(profId, pid);
                break;
            }
        }
    }
    return map;
}

async function refreshRunningProfilePidsAsync(force = false) {
    const now = Date.now();
    if (!force && now - cachedOsProfilePids.at < 1500) {
        return cachedOsProfilePids.map;
    }
    if (process.platform !== 'darwin' && process.platform !== 'linux') {
        cachedOsProfilePids = { at: now, map: new Map() };
        return cachedOsProfilePids.map;
    }
    if (inFlightPidRefresh) return inFlightPidRefresh;
    const psArgs = process.platform === 'linux' ? ['-ww', '-axo', 'pid=,args='] : ['-axo', 'pid=,args='];
    inFlightPidRefresh = Promise.resolve()
        .then(() => execFileAsync('ps', psArgs, {
            encoding: 'utf8',
            timeout: 2000,
            maxBuffer: 4 * 1024 * 1024
        }))
        .then(({ stdout }) => {
            const map = parsePsOutputToProfileMap(stdout);
            cachedOsProfilePids = { at: Date.now(), map };
            return map;
        })
        .catch(() => cachedOsProfilePids.map)
        .finally(() => {
            inFlightPidRefresh = null;
        });
    return inFlightPidRefresh;
}

function scanRunningProfilePids(force = false) {
    const now = Date.now();
    if (!force && now - cachedOsProfilePids.at < 1500) {
        return cachedOsProfilePids.map;
    }
    let map = new Map();
    if (process.platform === 'darwin' || process.platform === 'linux') {
        try {
            const psArgs = process.platform === 'linux' ? ['-ww', '-axo', 'pid=,args='] : ['-axo', 'pid=,args='];
            const out = execFileSync('ps', psArgs, {
                encoding: 'utf8',
                timeout: 2000,
                maxBuffer: 4 * 1024 * 1024
            });
            map = parsePsOutputToProfileMap(out);
        } catch {
            // ignore ps error
        }
    }
    cachedOsProfilePids = { at: now, map };
    return map;
}

function getAllActiveProfileIds() {
    const ids = new Set(getActiveProfileIds());
    const liveMap = cachedOsProfilePids.at > 0 ? cachedOsProfilePids.map : scanRunningProfilePids();
    for (const id of liveMap.keys()) {
        ids.add(id);
    }
    const now = Date.now();
    for (const [id, entry] of activeLocalProcesses.entries()) {
        const recentlyStarted = entry?.launchedAtMs && (now - entry.launchedAtMs < 8000);
        const pwAlive = Boolean(entry?.pwContext);
        const alive = pwAlive || (entry?.child
            ? (!entry.child.killed && entry.child.exitCode === null)
            : (isPidAlive(entry?.pid) || recentlyStarted));
        if (alive || liveMap.has(id)) {
            ids.add(id);
        } else if (typeof entry?.cleanupSession === 'function') {
            entry.cleanupSession();
        } else {
            activeLocalProcesses.delete(id);
            removeActiveDockStackItem(id);
            try { entry?.relay?.close(); } catch { /* ignore */ }
        }
    }
    return ids;
}

const TIMEZONE_METRO_COORDINATES = Object.freeze({
    'America/Los_Angeles': { latitude: 34.0522, longitude: -118.2437 },
    'America/New_York': { latitude: 40.7128, longitude: -74.0060 },
    'America/Chicago': { latitude: 41.8781, longitude: -87.6298 },
    'America/Denver': { latitude: 39.7392, longitude: -104.9903 },
    'America/Phoenix': { latitude: 33.4484, longitude: -112.0740 },
    'America/Anchorage': { latitude: 61.2181, longitude: -149.9003 },
    'Pacific/Honolulu': { latitude: 21.3069, longitude: -157.8583 },
    'America/Toronto': { latitude: 43.6532, longitude: -79.3832 },
    'America/Vancouver': { latitude: 49.2827, longitude: -123.1207 },
    'America/Edmonton': { latitude: 53.5461, longitude: -113.4938 },
    'America/Halifax': { latitude: 44.6488, longitude: -63.5752 },
    'America/Sao_Paulo': { latitude: -23.5505, longitude: -46.6333 },
    'America/Mexico_City': { latitude: 19.4326, longitude: -99.1332 },
    'America/Argentina/Buenos_Aires': { latitude: -34.6037, longitude: -58.3816 },
    'America/Bogota': { latitude: 4.7110, longitude: -74.0721 },
    'America/Santiago': { latitude: -33.4489, longitude: -70.6693 },
    'America/Lima': { latitude: -12.0464, longitude: -77.0428 },
    'Asia/Tokyo': { latitude: 35.6762, longitude: 139.6503 },
    'Asia/Seoul': { latitude: 37.5665, longitude: 126.9780 },
    'Asia/Singapore': { latitude: 1.3521, longitude: 103.8198 },
    'Asia/Hong_Kong': { latitude: 22.3193, longitude: 114.1694 },
    'Asia/Taipei': { latitude: 25.0330, longitude: 121.5654 },
    'Asia/Shanghai': { latitude: 31.2304, longitude: 121.4737 },
    'Asia/Bangkok': { latitude: 13.7563, longitude: 100.5018 },
    'Asia/Phnom_Penh': { latitude: 11.5564, longitude: 104.9282 },
    'Asia/Vientiane': { latitude: 17.9757, longitude: 102.6331 },
    'Asia/Yangon': { latitude: 16.8661, longitude: 96.1951 },
    'Asia/Kuala_Lumpur': { latitude: 3.1390, longitude: 101.6869 },
    'Asia/Kuching': { latitude: 1.5533, longitude: 110.3592 },
    'Asia/Manila': { latitude: 14.5995, longitude: 120.9842 },
    'Asia/Ho_Chi_Minh': { latitude: 10.8231, longitude: 106.6297 },
    'Asia/Saigon': { latitude: 10.8231, longitude: 106.6297 },
    'Asia/Jakarta': { latitude: -6.2088, longitude: 106.8456 },
    'Asia/Kolkata': { latitude: 19.0760, longitude: 72.8777 },
    'Asia/Calcutta': { latitude: 19.0760, longitude: 72.8777 },
    'Asia/Karachi': { latitude: 24.8607, longitude: 67.0011 },
    'Asia/Dhaka': { latitude: 23.8103, longitude: 90.4125 },
    'Asia/Almaty': { latitude: 43.2220, longitude: 76.8512 },
    'Asia/Dubai': { latitude: 25.2048, longitude: 55.2708 },
    'Asia/Riyadh': { latitude: 24.7136, longitude: 46.6753 },
    'Asia/Jerusalem': { latitude: 32.0853, longitude: 34.7818 },
    'Asia/Yekaterinburg': { latitude: 56.8389, longitude: 60.6057 },
    'Asia/Novosibirsk': { latitude: 55.0084, longitude: 82.9357 },
    'Africa/Cairo': { latitude: 30.0444, longitude: 31.2357 },
    'Africa/Johannesburg': { latitude: -26.2041, longitude: 28.0473 },
    'Africa/Lagos': { latitude: 6.5244, longitude: 3.3792 },
    'Europe/London': { latitude: 51.5074, longitude: -0.1278 },
    'Europe/Dublin': { latitude: 53.3498, longitude: -6.2603 },
    'Europe/Berlin': { latitude: 52.5200, longitude: 13.4050 },
    'Europe/Vienna': { latitude: 48.2082, longitude: 16.3738 },
    'Europe/Paris': { latitude: 48.8566, longitude: 2.3522 },
    'Europe/Brussels': { latitude: 50.8503, longitude: 4.3517 },
    'Europe/Amsterdam': { latitude: 52.3676, longitude: 4.9041 },
    'Europe/Madrid': { latitude: 40.4168, longitude: -3.7038 },
    'Europe/Lisbon': { latitude: 38.7223, longitude: -9.1393 },
    'Europe/Rome': { latitude: 41.9028, longitude: 12.4964 },
    'Europe/Warsaw': { latitude: 52.2297, longitude: 21.0122 },
    'Europe/Zurich': { latitude: 47.3769, longitude: 8.5417 },
    'Europe/Stockholm': { latitude: 59.3293, longitude: 18.0686 },
    'Europe/Oslo': { latitude: 59.9139, longitude: 10.7522 },
    'Europe/Helsinki': { latitude: 60.1699, longitude: 24.9384 },
    'Europe/Copenhagen': { latitude: 55.6761, longitude: 12.5683 },
    'Europe/Prague': { latitude: 50.0755, longitude: 14.4378 },
    'Europe/Bratislava': { latitude: 48.1486, longitude: 17.1077 },
    'Europe/Budapest': { latitude: 47.4979, longitude: 19.0402 },
    'Europe/Bucharest': { latitude: 44.4268, longitude: 26.1025 },
    'Europe/Sofia': { latitude: 42.6977, longitude: 23.3219 },
    'Europe/Zagreb': { latitude: 45.8150, longitude: 15.9819 },
    'Europe/Belgrade': { latitude: 44.7866, longitude: 20.4489 },
    'Europe/Athens': { latitude: 37.9838, longitude: 23.7275 },
    'Europe/Istanbul': { latitude: 41.0082, longitude: 28.9784 },
    'Europe/Kyiv': { latitude: 50.4501, longitude: 30.5234 },
    'Europe/Kiev': { latitude: 50.4501, longitude: 30.5234 },
    'Europe/Moscow': { latitude: 55.7558, longitude: 37.6173 },
    'Australia/Sydney': { latitude: -33.8688, longitude: 151.2093 },
    'Australia/Melbourne': { latitude: -37.8136, longitude: 144.9631 },
    'Australia/Brisbane': { latitude: -27.4698, longitude: 153.0251 },
    'Australia/Perth': { latitude: -31.9505, longitude: 115.8605 },
    'Pacific/Auckland': { latitude: -36.8509, longitude: 174.7645 }
});

const TZ_COUNTRY_MAP = Object.freeze({
    'America/New_York': 'US', 'America/Chicago': 'US', 'America/Denver': 'US', 'America/Los_Angeles': 'US',
    'America/Phoenix': 'US', 'America/Anchorage': 'US', 'Pacific/Honolulu': 'US',
    'America/Toronto': 'CA', 'America/Vancouver': 'CA', 'America/Edmonton': 'CA', 'America/Halifax': 'CA',
    'America/Sao_Paulo': 'BR', 'America/Mexico_City': 'MX', 'America/Argentina/Buenos_Aires': 'AR',
    'America/Bogota': 'CO', 'America/Santiago': 'CL', 'America/Lima': 'PE',
    'Asia/Tokyo': 'JP', 'Asia/Seoul': 'KR', 'Asia/Shanghai': 'CN', 'Asia/Taipei': 'TW', 'Asia/Hong_Kong': 'HK',
    'Asia/Singapore': 'SG', 'Asia/Kuala_Lumpur': 'MY', 'Asia/Kuching': 'MY', 'Asia/Bangkok': 'TH',
    'Asia/Ho_Chi_Minh': 'VN', 'Asia/Saigon': 'VN', 'Asia/Phnom_Penh': 'KH', 'Asia/Vientiane': 'LA',
    'Asia/Yangon': 'MM', 'Asia/Jakarta': 'ID', 'Asia/Manila': 'PH',
    'Asia/Kolkata': 'IN', 'Asia/Calcutta': 'IN', 'Asia/Karachi': 'PK', 'Asia/Dhaka': 'BD', 'Asia/Almaty': 'KZ',
    'Asia/Dubai': 'AE', 'Asia/Riyadh': 'SA', 'Asia/Jerusalem': 'IL',
    'Asia/Yekaterinburg': 'RU', 'Asia/Novosibirsk': 'RU',
    'Africa/Cairo': 'EG', 'Africa/Johannesburg': 'ZA', 'Africa/Lagos': 'NG',
    'Europe/London': 'GB', 'Europe/Dublin': 'IE', 'Europe/Berlin': 'DE', 'Europe/Vienna': 'AT',
    'Europe/Zurich': 'CH', 'Europe/Paris': 'FR', 'Europe/Brussels': 'BE', 'Europe/Amsterdam': 'NL',
    'Europe/Madrid': 'ES', 'Europe/Lisbon': 'PT', 'Europe/Rome': 'IT', 'Europe/Warsaw': 'PL',
    'Europe/Stockholm': 'SE', 'Europe/Oslo': 'NO', 'Europe/Helsinki': 'FI', 'Europe/Copenhagen': 'DK',
    'Europe/Prague': 'CZ', 'Europe/Bratislava': 'SK', 'Europe/Budapest': 'HU', 'Europe/Bucharest': 'RO',
    'Europe/Sofia': 'BG', 'Europe/Zagreb': 'HR', 'Europe/Belgrade': 'RS', 'Europe/Athens': 'GR',
    'Europe/Istanbul': 'TR', 'Europe/Kyiv': 'UA', 'Europe/Kiev': 'UA', 'Europe/Moscow': 'RU',
    'Australia/Sydney': 'AU', 'Australia/Melbourne': 'AU', 'Australia/Brisbane': 'AU', 'Australia/Perth': 'AU',
    'Pacific/Auckland': 'NZ'
});

const POSIX_REGION_BY_LANG = Object.freeze({
    en: 'en_US',
    ja: 'ja_JP',
    ko: 'ko_KR',
    zh: 'zh_CN',
    de: 'de_DE',
    fr: 'fr_FR',
    es: 'es_ES',
    pt: 'pt_BR',
    it: 'it_IT',
    nl: 'nl_NL',
    ru: 'ru_RU',
    uk: 'uk_UA',
    tr: 'tr_TR',
    ar: 'ar_SA',
    hi: 'hi_IN',
    id: 'id_ID',
    vi: 'vi_VN',
    th: 'th_TH',
    km: 'km_KH',
    lo: 'lo_LA',
    my: 'my_MM',
    bn: 'bn_BD',
    pl: 'pl_PL',
    fil: 'fil_PH',
    tl: 'fil_PH',
    ms: 'ms_MY',
    cs: 'cs_CZ',
    ro: 'ro_RO',
    hu: 'hu_HU',
    el: 'el_GR',
    sv: 'sv_SE',
    da: 'da_DK',
    fi: 'fi_FI',
    no: 'nb_NO',
    nb: 'nb_NO',
    he: 'he_IL'
});

const APPLE_SILICON_VALID_CORES = [...(SDK_LAUNCHER_CONSTANTS.appleSiliconCores || [8, 10, 11, 12, 14, 16, 20, 24, 28, 32])];
const INTEL_ONLY_CORE_COUNTS = new Set(SDK_LAUNCHER_CONSTANTS.intelOnlyCoreCounts || [10, 14, 18, 22, 28]);
const APPLE_SILICON_NOTCHED_PANELS = new Set(
    Object.values(SDK_LAUNCHER_CONSTANTS.appleSiliconPanels || {}).flatMap((panels) =>
        panels.map(([w, h]) => `${w}x${h}`)
    )
);

function resolveProfileEntropySeed(profile, fallback = 'default') {
    const rawSeed = profile?.fp_seed;
    if (rawSeed !== undefined && rawSeed !== null && String(rawSeed).trim() !== '') {
        const seedStr = String(rawSeed).trim();
        return profile?.id ? `${seedStr}:${profile.id}` : seedStr;
    }
    return String(profile?.id || fallback);
}

function clampAppleSiliconCores(rawCores) {
    const n = Number(rawCores) || 8;
    if (APPLE_SILICON_VALID_CORES.includes(n)) return n;
    let best = APPLE_SILICON_VALID_CORES[0];
    for (const c of APPLE_SILICON_VALID_CORES) {
        if (Math.abs(c - n) < Math.abs(best - n) || (Math.abs(c - n) === Math.abs(best - n) && c < best)) {
            best = c;
        }
    }
    return best;
}

const SAFE_BROWSER_ENV_KEYS = new Set([
    'HOME',
    'USER',
    'LOGNAME',
    'PATH',
    'TMPDIR',
    'DISPLAY',
    'XAUTHORITY',
    'WAYLAND_DISPLAY',
    'DBUS_SESSION_BUS_ADDRESS',
    'XDG_RUNTIME_DIR',
    '__CF_USER_TEXT_ENCODING',
    'SYSTEMROOT',
    'WINDIR',
    'APPDATA',
    'LOCALAPPDATA',
    'USERPROFILE'
]);

let cachedLinuxInstalledLocales = null;

function getLinuxInstalledLocales(execLocaleFn = null) {
    if (!execLocaleFn && cachedLinuxInstalledLocales !== null) {
        return cachedLinuxInstalledLocales;
    }
    const normalized = new Set();
    try {
        const raw = typeof execLocaleFn === 'function'
            ? execLocaleFn()
            : execFileSync('locale', ['-a'], {
                encoding: 'utf8',
                timeout: 1500,
                stdio: ['ignore', 'pipe', 'ignore']
            });
        for (const line of String(raw || '').split(/\r?\n/)) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            // Normalize `en_US.utf8` / `en_US.UTF-8` / `C.utf8` -> lowercase alphanumeric without dash
            normalized.add(trimmed.toLowerCase().replace(/utf-8/g, 'utf8'));
        }
    } catch {
        // Fallback if locale binary unavailable
    }
    if (!execLocaleFn) {
        cachedLinuxInstalledLocales = normalized;
    }
    return normalized;
}

function toPosixUtf8Locale(rawLocale, fallbackCountry = null, { platform = process.platform, linuxLocales = null } = {}) {
    const cleaned = String(rawLocale || 'en-US').trim();
    const parts = cleaned.split(/[-_]/).filter(Boolean);
    const lang = (parts[0] || 'en').toLowerCase();
    const explicitRegion = parts.find((seg, idx) => idx > 0 && /^[a-zA-Z]{2}$/.test(seg));
    let candidate;
    if (explicitRegion) {
        candidate = `${lang}_${explicitRegion.toUpperCase()}.UTF-8`;
    } else if (fallbackCountry && /^[a-zA-Z]{2}$/.test(fallbackCountry)) {
        candidate = `${lang}_${fallbackCountry.toUpperCase()}.UTF-8`;
    } else {
        const mapped = POSIX_REGION_BY_LANG[lang] || 'en_US';
        candidate = `${mapped}.UTF-8`;
    }
    // On macOS, libc setlocale() rejects locales missing from /usr/share/locale/ (e.g. km_KH.UTF-8, vi_VN.UTF-8,
    // th_TH.UTF-8) and falls back to bare C. Fall back to an installed UTF-8 POSIX locale while Gecko/ICU
    // continues using the exact CAMOU_CONFIG locale.
    if (platform === 'darwin') {
        try {
            if (!fs.existsSync(path.join('/usr/share/locale', candidate))) {
                if (fs.existsSync('/usr/share/locale/en_US.UTF-8')) return 'en_US.UTF-8';
                if (fs.existsSync('/usr/share/locale/C.UTF-8')) return 'C.UTF-8';
            }
        } catch {
            // ignore fs errors
        }
    } else if (platform === 'linux') {
        const installed = linuxLocales instanceof Set
            ? linuxLocales
            : (Array.isArray(linuxLocales)
                ? new Set(linuxLocales.map((l) => String(l || '').trim().toLowerCase().replace(/utf-8/g, 'utf8')).filter(Boolean))
                : getLinuxInstalledLocales());
        const normKey = candidate.toLowerCase().replace(/utf-8/g, 'utf8');
        if (installed.size > 0 && !installed.has(normKey)) {
            if (installed.has('en_us.utf8')) return 'en_US.UTF-8';
            if (installed.has('c.utf8')) return 'C.UTF-8';
            return 'C.UTF-8';
        }
    }
    return candidate;
}

function deterministicCoordJitter(seedKey, baseLat, baseLon) {
    const digest = crypto.createHash('sha256').update(String(seedKey || 'default')).digest();
    const dLat = ((digest.readUInt16BE(0) / 65535) - 0.5) * 0.024;
    const dLon = ((digest.readUInt16BE(2) / 65535) - 0.5) * 0.024;
    return {
        latitude: Number((baseLat + dLat).toFixed(6)),
        longitude: Number((baseLon + dLon).toFixed(6)),
        accuracy: 25 + (digest[4] % 35)
    };
}

let cachedGeoipReader = null;
let cachedGeoipMmdbPath = null;
let geoipReaderInitPromise = null;

async function getLocalGeoipReader({
    cacheRoot: cacheRootOverride = undefined,
    bundledRoot: bundledRootOverride = undefined,
    readerCtor: readerCtorOverride = undefined,
    bypassCache = false
} = {}) {
    if (!bypassCache && cachedGeoipReader) return cachedGeoipReader;
    if (!bypassCache && geoipReaderInitPromise) return geoipReaderInitPromise;
    const initPromise = (async () => {
        try {
            const effectiveCacheRoot = cacheRootOverride || getCamoufoxCacheRoot();
            const effectiveBundledRoot = bundledRootOverride !== undefined ? bundledRootOverride : getBundledCamoufoxRoot();
            const candidateDirs = [
                path.join(effectiveCacheRoot, 'geoip', 'mmdb'),
                ...(effectiveBundledRoot ? [path.join(effectiveBundledRoot, 'geoip', 'mmdb')] : [])
            ];
            const candidatePaths = [];
            for (const dir of candidateDirs) {
                if (!fs.existsSync(dir)) continue;
                try {
                    const files = fs.readdirSync(dir).filter((f) => f.endsWith('.mmdb'));
                    for (const file of files) {
                        candidatePaths.push(path.join(dir, file));
                    }
                } catch {
                    // ignore directory read error and try next dir
                }
            }
            if (candidatePaths.length === 0) return null;
            let ReaderCtor = readerCtorOverride || null;
            if (!ReaderCtor) {
                let maxmindMod = null;
                try {
                    maxmindMod = await import('maxmind');
                } catch {
                    try {
                        const req = createRequire(import.meta.url);
                        maxmindMod = await import(pathToFileURL(req.resolve('maxmind')).href);
                    } catch {
                        return null;
                    }
                }
                ReaderCtor = maxmindMod?.Reader || maxmindMod?.default?.Reader;
            }
            if (!ReaderCtor) return null;
            // Try user cache first, then fall back to bundled .mmdb if user cache file is corrupt/truncated
            for (const mmdbPath of candidatePaths) {
                try {
                    const buf = fs.readFileSync(mmdbPath);
                    if (!buf || buf.length === 0) continue;
                    const reader = new ReaderCtor(buf);
                    if (!bypassCache) {
                        cachedGeoipReader = reader;
                        cachedGeoipMmdbPath = mmdbPath;
                    }
                    return reader;
                } catch {
                    // corrupt/truncated mmdb -> continue to fallback candidate
                }
            }
            return null;
        } catch {
            return null;
        } finally {
            if (!bypassCache) geoipReaderInitPromise = null;
        }
    })();
    if (!bypassCache) geoipReaderInitPromise = initPromise;
    return initPromise;
}

async function lookupIpInLocalMmdb(ip) {
    const cleanIp = String(ip || '').trim();
    if (!cleanIp || !net.isIP(cleanIp)) return null;
    try {
        const reader = await getLocalGeoipReader();
        if (!reader) return null;
        const rec = reader.get(cleanIp);
        if (!rec) return null;
        const country = rec?.country?.iso_code || rec?.registered_country?.iso_code || null;
        const timezone = rec?.location?.time_zone || null;
        const latitude = Number(rec?.location?.latitude);
        const longitude = Number(rec?.location?.longitude);
        return {
            ip: cleanIp,
            country: country ? String(country).trim().toUpperCase() : null,
            timezone: timezone ? String(timezone).trim() : null,
            latitude: Number.isFinite(latitude) ? latitude : null,
            longitude: Number.isFinite(longitude) ? longitude : null
        };
    } catch {
        return null;
    }
}

async function ensureProxyIpReputationBeforeLaunch(
    proxy,
    stateToPersist = null,
    {
        expectedTimezone = null,
        dohEnabled = null,
        force = false,
        cacheTtlMs = 15 * 60 * 1000,
        timeoutSec = 5,
        reputationFn = checkIpReputation
    } = {}
) {
    if (!proxy || !proxy.host || !proxy.port || proxy.kind === 'wireguard') {
        return null;
    }
    if (process.env.CAMOUFOX_DISABLE_AUTO_IP_CHECK === '1') {
        return proxy.last_reputation || null;
    }
    const exitIp = String(proxy.last_ip || '').trim();
    const cached = proxy.last_reputation;
    if (
        !force &&
        cached &&
        typeof cached === 'object' &&
        (cached.schemaVersion ?? 1) >= 2 &&
        (!exitIp || cached.ip === exitIp) &&
        cached.checkedAt &&
        Date.now() - Date.parse(cached.checkedAt) < cacheTtlMs
    ) {
        return cached;
    }
    const hardTimeoutMs = Math.max(2500, Math.min(9000, Math.round((Number(timeoutSec) || 5) * 1000) + 1500));
    try {
        const report = await Promise.race([
            reputationFn({
                ip: exitIp || null,
                proxy,
                exitTimezone: proxy.last_timezone || null,
                expectedTimezone: expectedTimezone || null,
                dohEnabled,
                force,
                cacheTtlMs,
                timeoutSec
            }),
            new Promise((resolve) => setTimeout(() => resolve(null), hardTimeoutMs))
        ]);
        if (report && typeof report === 'object') {
            proxy.last_reputation = report;
            if (stateToPersist) saveState(stateToPersist);
            return report;
        }
    } catch {
        // Non-fatal: never block profile launch if an external reputation service fails
    }
    return proxy.last_reputation || null;
}

async function ensureProxyExitGeoBeforeLaunch(
    proxy,
    stateToPersist = null,
    { probeFn = probeExitThroughProxy, mmdbFn = lookupIpInLocalMmdb } = {}
) {
    if (!proxy || !proxy.host || !proxy.port || proxy.kind === 'wireguard') {
        return proxy;
    }
    const needsProbe = Boolean(
        !proxy.last_country ||
        !proxy.last_timezone ||
        !isVerifiedPublicExitIpv4(proxy) ||
        proxy.rotate_url
    );
    if (!needsProbe) {
        // Backfill precise coordinates from local mmdb when missing
        if (proxy.last_ip && (!Number.isFinite(Number(proxy.last_lat)) || !Number.isFinite(Number(proxy.last_lon)))) {
            try {
                const localGeo = await mmdbFn(proxy.last_ip);
                if (localGeo && localGeo.latitude !== null && localGeo.longitude !== null) {
                    proxy.last_lat = localGeo.latitude;
                    proxy.last_lon = localGeo.longitude;
                    if (stateToPersist) saveState(stateToPersist);
                }
            } catch {
                // optional coordinate backfill failure is non-fatal when verified country/timezone already exist
            }
        }
        return proxy;
    }

    let probeError = null;
    try {
        const exitGeo = await probeFn(proxy, 6);
        if (exitGeo?.ip) {
            if (exitGeo.kind && (!proxy.kind || proxy.kind === 'auto')) {
                proxy.kind = exitGeo.kind;
            }
            const prevIp = String(proxy.last_ip || '').trim();
            const nextIp = String(exitGeo.ip).trim();
            const ipChanged = prevIp !== nextIp;
            proxy.last_ip = nextIp;
            let mmdbGeo = null;
            try {
                mmdbGeo = await mmdbFn(nextIp);
            } catch (mmdbErr) {
                probeError = probeError || mmdbErr;
            }
            const country = exitGeo.country || mmdbGeo?.country || null;
            const timezone = exitGeo.timezone || mmdbGeo?.timezone || null;
            if (country) proxy.last_country = String(country).trim().toUpperCase();
            if (timezone) proxy.last_timezone = String(timezone).trim();
            if (mmdbGeo && mmdbGeo.latitude !== null && mmdbGeo.longitude !== null) {
                proxy.last_lat = mmdbGeo.latitude;
                proxy.last_lon = mmdbGeo.longitude;
            } else if (ipChanged) {
                // Clear stale coordinates when exit IP changed and new IP lacks mmdb coordinates
                proxy.last_lat = null;
                proxy.last_lon = null;
            }
            if (stateToPersist) saveState(stateToPersist);
            if (proxy.last_country || proxy.last_timezone) {
                return proxy;
            }
        }
    } catch (err) {
        probeError = err;
        // Fall through to check verified cached exit IP ONLY (never ingress proxy.host)
    }

    // Only backfill from an already-verified cached last_ip (never persist ingress proxy.host geo as verified exit geo)
    const cachedExitIp = (proxy.last_ip && net.isIP(proxy.last_ip) && String(proxy.last_ip).trim() !== String(proxy.host).trim())
        ? String(proxy.last_ip).trim()
        : null;
    if (cachedExitIp && !isLocalOrPrivateTarget(cachedExitIp).isLocalOrPrivate) {
        try {
            const mmdbGeo = await mmdbFn(cachedExitIp);
            if (mmdbGeo) {
                if (!proxy.last_country && mmdbGeo.country) proxy.last_country = mmdbGeo.country;
                if (!proxy.last_timezone && mmdbGeo.timezone) proxy.last_timezone = mmdbGeo.timezone;
                if (mmdbGeo.latitude !== null && mmdbGeo.longitude !== null) {
                    proxy.last_lat = mmdbGeo.latitude;
                    proxy.last_lon = mmdbGeo.longitude;
                }
                if (stateToPersist) saveState(stateToPersist);
            }
        } catch (mmdbErr) {
            probeError = probeError || mmdbErr;
        }
    }

    // Fail closed: never allow a proxied profile to launch with unverified exit geo
    // (prevents silent fallback to en-US + America/New_York + NYC coordinates).
    if (!proxy.last_country && !proxy.last_timezone) {
        const detail = probeError ? ` (${probeError.message || probeError})` : '';
        throw new RpcError(
            502,
            `代理 ${proxy.name || `${proxy.host}:${proxy.port}`} 出口地理探测失败且无已验证缓存出口地理，已阻止启动以防静默回退到 en-US / America/New_York${detail}。`,
            'PROXY_GEO_UNAVAILABLE'
        );
    }
    return proxy;
}

function getHostDefaultTimezone() {
    try {
        const tz = String(Intl.DateTimeFormat().resolvedOptions().timeZone || '').trim();
        if (tz) return tz;
    } catch {
        // ignore
    }
    return 'America/New_York';
}

function resolveProfileGeoAndLocale(profile, preset, proxy, { allowUnverifiedProxyGeo = false } = {}) {
    const overrides = profile?.overrides || {};
    const hasBoundProxy = Boolean(proxy && proxy.host && proxy.port && proxy.kind !== 'wireguard');
    const isDirect = !hasBoundProxy;
    if (
        hasBoundProxy &&
        !allowUnverifiedProxyGeo &&
        !proxy.last_country &&
        !proxy.last_timezone &&
        !profile?.country &&
        !profile?.timezone
    ) {
        throw new RpcError(
            502,
            `代理 ${proxy.name || `${proxy.host}:${proxy.port}`} 缺少已验证的出口国家/时区信息，已阻止静默回退到 en-US / America/New_York。`,
            'PROXY_GEO_UNAVAILABLE'
        );
    }
    const hostTz = isDirect ? getHostDefaultTimezone() : null;
    const inferredHostCountry = isDirect && !profile?.country && !profile?.timezone
        ? (TZ_COUNTRY_MAP[hostTz] || null)
        : null;
    const hintCountry = proxy?.last_country
        || profile?.country
        || (profile?.timezone ? TZ_COUNTRY_MAP[profile.timezone] : null)
        || inferredHostCountry
        || null;
    const countryGeo = hintCountry ? resolveCountryGeoProfile(hintCountry, proxy?.last_timezone || profile?.timezone || hostTz || null) : null;
    const rawPrimary = Array.isArray(profile?.languages) && profile.languages.length > 0
        ? String(profile.languages[0]).trim()
        : String(overrides.ui_locale || countryGeo?.primaryLang || 'en-US').trim();
    const primaryBcp47 = rawPrimary.includes('-')
        ? rawPrimary
        : (POSIX_REGION_BY_LANG[rawPrimary.toLowerCase()] || 'en_US').replace('_', '-');
    const expandedLangs = Array.isArray(profile?.languages) && profile.languages.length > 0
        ? profile.languages.map((l) => String(l).trim()).filter(Boolean)
        : expandCompatibleLanguages(primaryBcp47);
    const normalizedLangs = expandedLangs[0]?.includes('-')
        ? expandedLangs
        : [primaryBcp47, ...expandedLangs.filter((x) => x.toLowerCase() !== primaryBcp47.toLowerCase())];

    const timezone = profile?.timezone
        || proxy?.last_timezone
        || (isDirect ? (countryGeo?.timeZone || hostTz) : countryGeo?.timeZone)
        || (isDirect ? hostTz : 'America/New_York');
    const bcpRegionMatch = primaryBcp47.match(/^[a-z]{2,3}-([A-Za-z]{2})\b/);
    const resolvedCountry = String(
        proxy?.last_country
        || profile?.country
        || TZ_COUNTRY_MAP[timezone]
        || (bcpRegionMatch ? bcpRegionMatch[1] : '')
    ).trim().toUpperCase() || null;
    const posixLocale = toPosixUtf8Locale(primaryBcp47, resolvedCountry || proxy?.last_country);

    const entropySeed = resolveProfileEntropySeed(profile, preset?.presetId || 'default');
    let geolocation = null;
    const rawGeo = overrides.geolocation;
    const overrideLat = rawGeo ? Number(rawGeo.latitude ?? rawGeo.lat) : NaN;
    const overrideLon = rawGeo ? Number(rawGeo.longitude ?? rawGeo.lon ?? rawGeo.lng) : NaN;
    const proxyLat = proxy && proxy.last_lat !== null && proxy.last_lat !== undefined ? Number(proxy.last_lat) : NaN;
    const proxyLon = proxy && proxy.last_lon !== null && proxy.last_lon !== undefined ? Number(proxy.last_lon) : NaN;
    if (rawGeo && Number.isFinite(overrideLat) && Number.isFinite(overrideLon)) {
        geolocation = {
            latitude: overrideLat,
            longitude: overrideLon,
            accuracy: Number(rawGeo.accuracy) || 35
        };
    } else if (Number.isFinite(proxyLat) && Number.isFinite(proxyLon) && (proxyLat !== 0 || proxyLon !== 0)) {
        geolocation = deterministicCoordJitter(entropySeed, proxyLat, proxyLon);
    } else if (TIMEZONE_METRO_COORDINATES[timezone]) {
        const base = TIMEZONE_METRO_COORDINATES[timezone];
        geolocation = deterministicCoordJitter(entropySeed, base.latitude, base.longitude);
    } else if (resolvedCountry) {
        const resolved = resolveGeoCoordinatesWithDeterministicJitter(entropySeed, resolvedCountry);
        if (resolved && Number.isFinite(Number(resolved.latitude))) {
            geolocation = {
                latitude: Number(resolved.latitude),
                longitude: Number(resolved.longitude),
                accuracy: Number(resolved.accuracy) || 35
            };
        }
    }
    if (!geolocation) {
        geolocation = deterministicCoordJitter(entropySeed, 37.7749, -122.4194);
    }

    const filteredStudioPresets = getStudioUsablePresets();
    if (
        overrides.gpu &&
        (overrides.gpu === STUDIO_UNSUPPORTED_WIN_ARM_PRESET_ID || /qualcomm|adreno|snapdragon/i.test(String(overrides.gpu)))
    ) {
        throw new RpcError(
            400,
            `GPU 覆盖项 "${overrides.gpu}" 属于 Camoufox 尚不支持的 Windows ARM/Qualcomm 硬件，请选择受支持的 x86 GPU 预设。`,
            'unsupported_windows_arm_gpu'
        );
    }
    const effectiveGpuPreset = overrides.gpu
        ? filteredStudioPresets.find((p) => p.presetId === overrides.gpu) || null
        : null;
    let resolvedHardware;
    try {
        resolvedHardware = resolveEffectiveHardwareSpec(
            preset,
            {
                ...overrides,
                ...(effectiveGpuPreset ? { gpuPreset: effectiveGpuPreset } : {}),
                presetCatalog: filteredStudioPresets
            },
            preset.os
        );
    } catch (err) {
        throw new RpcError(400, String(err?.message || err), 'invalid_hardware_override');
    }
    const effectiveHardwarePreset = effectiveGpuPreset || preset;
    const effectiveGpuVendor = effectiveHardwarePreset.webgl.unmaskedVendor;
    const effectiveGpuRenderer = effectiveHardwarePreset.webgl.unmaskedRenderer;
    const effectiveCpuModel = resolvedHardware.cpuModel || effectiveHardwarePreset.cpuModel || preset.cpuModel;
    const effectiveArchitecture = resolvedHardware.architecture || effectiveHardwarePreset.architecture || preset.architecture;
    const effectiveCores = resolvedHardware.cores;
    const effectiveScreenW = overrides.screen?.width ?? preset.screen.width;
    const effectiveScreenH = overrides.screen?.height ?? preset.screen.height;
    const effectiveDpr = overrides.screen?.device_pixel_ratio ?? preset.screen.devicePixelRatio;

    return {
        country: resolvedCountry,
        primaryLang: normalizedLangs[0] || primaryBcp47,
        languages: normalizedLangs,
        acceptLanguages: normalizedLangs.join(', '),
        timezone,
        posixLocale,
        geolocation,
        effectiveCores,
        effectiveScreenW,
        effectiveScreenH,
        effectiveDpr,
        effectiveGpuVendor,
        effectiveGpuRenderer,
        effectiveGpuPreset,
        effectiveCpuModel,
        effectiveArchitecture,
        effectiveCpuArch: resolvedHardware.cpuArch,
        effectiveCpuManufacturer: resolvedHardware.cpuManufacturer,
        effectiveCpuIdentityPref: resolvedHardware.cpuIdentityPref,
        resolvedHardware
    };
}

function buildSanitizedDesktopBrowserEnv(extraEnv = {}, { timezone, posixLocale, profileTmpDir = null, display = null, cloudMode = CLOUD_MODE } = {}) {
    const clean = {};
    for (const key of SAFE_BROWSER_ENV_KEYS) {
        if (process.env[key] !== undefined) {
            clean[key] = process.env[key];
        }
    }
    for (const [k, v] of Object.entries(extraEnv || {})) {
        if (
            k.startsWith('CAMOU_CONFIG_') ||
            k.startsWith('CAMOU_PREFS_') ||
            k === 'FONTCONFIG_FILE' ||
            k === 'SSLKEYLOGFILE' ||
            k === 'MOZ_LOG' ||
            k === 'MOZ_LOG_FILE'
        ) {
            if (v !== undefined && v !== null) clean[k] = String(v);
        }
    }
    const normalizedDisplay = typeof display === 'string' && /^:[0-9]+(?:\.[0-9]+)?$/.test(display.trim())
        ? display.trim()
        : null;
    if (normalizedDisplay) {
        clean.DISPLAY = normalizedDisplay;
        delete clean.WAYLAND_DISPLAY;
    }
    if (normalizedDisplay || cloudMode) {
        clean.GDK_BACKEND = 'x11';
        clean.MOZ_ENABLE_WAYLAND = '0';
        delete clean.WAYLAND_DISPLAY;
    }
    if (profileTmpDir) {
        try {
            ensurePrivateDirectory(profileTmpDir, { requireOwner: true });
            clean.TMPDIR = profileTmpDir;
        } catch {
            // keep inherited TMPDIR if profile tmp dir cannot be created
        }
    }
    if (timezone) clean.TZ = timezone;
    if (posixLocale) {
        clean.LANG = posixLocale;
        clean.LC_ALL = posixLocale;
        clean.LC_CTYPE = posixLocale;
    }
    clean.MOZ_CRASHREPORTER_DISABLE = '1';
    clean.MOZ_DISABLE_AUTO_SAFE_MODE = '1';
    return clean;
}

function buildProxyPrefsObject(effective, { ipv4Only = false } = {}) {
    const p = {};
    if (effective && effective.host && effective.port && effective.kind !== 'wireguard') {
        p['network.proxy.type'] = 1;
        // Force localhost / 127.0.0.0/8 / [::1] through the local proxy engine (proxy-relay / netd)
        // so transport-layer destination filtering blocks loopback, RFC1918, and protectedPorts even
        // when Juggler pwContext.route('**/*') is disabled to preserve Firefox HTTP caching.
        p['network.proxy.no_proxies_on'] = '';
        p['network.proxy.allow_hijacking_localhost'] = true;
        p['network.proxy.failover_direct'] = false;
        // When upstream proxy exit is IPv4-only, disable IPv6 DNS/ICE dual-stack sockets so Firefox nICEr
        // emits a single .local host candidate and completes SOCKS5 UDP STUN srflx gathering cleanly
        // (loopback http://localhost:<port> and http://127.0.0.1:<port> OAuth callbacks remain intact).
        p['network.dns.disableIPv6'] = Boolean(ipv4Only);
        p['network.trr.mode'] = 5;
        p['network.http.http3.enable'] = false;
        // Raise backup-socket retry timeout from Firefox's 250ms LAN default to 3000ms over proxies
        // so cross-continent residential SOCKS5/HTTP RTT (350-900ms) never spawns 2x duplicate handshakes
        p['network.http.connection-retry-timeout'] = 3000;
        p['network.captive-portal-service.enabled'] = false;
        p['network.connectivity-service.enabled'] = false;
        p['captivedetect.canonicalURL'] = '';
        p['media.peerconnection.ice.default_address_only'] = true;
        p['media.peerconnection.ice.proxy_only_if_behind_proxy'] = true;
        p['media.peerconnection.ice.obfuscate_host_addresses'] = true;
        p['media.peerconnection.ice.no_host'] = false;
        p['media.peerconnection.ice.tcp'] = true;
        if (effective.kind === 'socks5' || effective.kind === 'socks4') {
            p['network.proxy.share_proxy_settings'] = false;
            p['network.proxy.socks'] = String(effective.host);
            p['network.proxy.socks_port'] = Number(effective.port);
            p['network.proxy.socks_version'] = effective.kind === 'socks4' ? 4 : 5;
            p['network.proxy.socks_remote_dns'] = true;
            p['network.proxy.http'] = '';
            p['network.proxy.http_port'] = 0;
            p['network.proxy.ssl'] = '';
            p['network.proxy.ssl_port'] = 0;
            p['network.proxy.ftp'] = '';
            p['network.proxy.ftp_port'] = 0;
        } else {
            p['network.proxy.http'] = String(effective.host);
            p['network.proxy.http_port'] = Number(effective.port);
            p['network.proxy.ssl'] = String(effective.host);
            p['network.proxy.ssl_port'] = Number(effective.port);
            p['network.proxy.share_proxy_settings'] = true;
            p['network.proxy.socks'] = '';
            p['network.proxy.socks_port'] = 0;
        }
    } else {
        p['network.proxy.type'] = 0;
        p['network.proxy.socks'] = '';
        p['network.proxy.socks_port'] = 0;
        p['network.proxy.http'] = '';
        p['network.proxy.http_port'] = 0;
        p['network.proxy.ssl'] = '';
        p['network.proxy.ssl_port'] = 0;
        p['network.proxy.failover_direct'] = true;
        p['network.trr.mode'] = 0;
        p['network.dns.disableIPv6'] = false;
        p['media.peerconnection.ice.proxy_only_if_behind_proxy'] = false;
        p['media.peerconnection.ice.relay_only'] = false;
        p['network.http.http3.enable'] = true;
        p['network.http.connection-retry-timeout'] = 250;
    }
    return p;
}

function selectFpgenDonorWebglTuple(presetOs, gpuVendor, gpuRenderer) {
    const v = String(gpuVendor || '');
    const r = String(gpuRenderer || '');
    if (presetOs === 'macos') {
        if (/Apple/i.test(v) || /Apple\s+M\d/i.test(r)) {
            return ['Apple', 'Apple M1, or similar'];
        }
        if (/ATI|AMD|Radeon/i.test(v) || /Radeon/i.test(r)) {
            return ['ATI Technologies Inc.', 'Radeon R9 200 Series, or similar'];
        }
        return ['Intel Inc.', 'Intel(R) HD Graphics 400, or similar'];
    }
    if (presetOs === 'windows') {
        if (/Qualcomm|Adreno|Snapdragon/i.test(v) || /Qualcomm|Adreno|Snapdragon/i.test(r)) {
            throw new RpcError(
                400,
                `Camoufox Windows WebGL 目录不包含 Qualcomm/Adreno ARM GPU (${v || r})，请改用受支持的 x86 Windows 预设或 GPU。`,
                'unsupported_windows_arm_gpu'
            );
        }
        if (/NVIDIA/i.test(v) || /NVIDIA|GeForce|RTX|GTX/i.test(r)) {
            return ['Google Inc. (NVIDIA)', 'ANGLE (NVIDIA, NVIDIA GeForce GTX 980 Direct3D11 vs_5_0 ps_5_0), or similar'];
        }
        if (/\bArc\b.*\b[AB]\d{3}\b/i.test(r)) {
            return ['Google Inc. (Intel)', 'ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics Direct3D11 vs_5_0 ps_5_0), or similar'];
        }
        if (/Arc|Iris/i.test(r)) {
            return ['Google Inc. (Intel)', 'ANGLE (Intel, Intel(R) HD Graphics 400 Direct3D11 vs_5_0 ps_5_0), or similar'];
        }
        if (/AMD|Radeon/i.test(v) || /Radeon/i.test(r)) {
            return ['Google Inc. (AMD)', 'ANGLE (AMD, Radeon R9 200 Series Direct3D11 vs_5_0 ps_5_0), or similar'];
        }
        return ['Google Inc. (Intel)', 'ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_5_0 ps_5_0), or similar'];
    }
    if (/NVIDIA/i.test(v) || /NVIDIA|GeForce|RTX|GTX/i.test(r)) {
        return ['NVIDIA Corporation', 'NVIDIA GeForce GTX 980, or similar'];
    }
    if (/AMD|Radeon/i.test(v) || /Radeon/i.test(r)) {
        if (/\b(?:780M|680M|890M|760M|660M|Vega)\b/i.test(r)) {
            return ['AMD', 'Radeon HD 3200 Graphics, or similar'];
        }
        return ['AMD', 'Radeon R9 200 Series, or similar'];
    }
    return ['Intel', 'Intel(R) HD Graphics 400, or similar'];
}

const CROSS_OS_FORBIDDEN_FONTS = {
    windows: new Set([
        'sf pro', 'sf pro text', 'sf pro display', 'helvetica neue', 'menlo',
        'apple color emoji', 'geneva', 'monaco', 'pingfang sc', 'pingfang tc', 'pingfang hk',
        'heiti sc', 'heiti tc', 'gb18030 bitmap', 'hiragino sans', 'hiragino sans gb', 'apple sd gothic neo', 'lucida grande',
        'ubuntu', 'ubuntu mono', 'cantarell', 'liberation sans', 'liberation mono', 'liberation serif', 'noto color emoji'
    ]),
    macos: new Set([
        'segoe ui', 'consolas', 'calibri', 'cambria', 'candara', 'gabriola', 'ebrima',
        'microsoft yahei', 'simsun', 'malgun gothic', 'yu gothic',
        'ubuntu', 'ubuntu mono', 'cantarell', 'liberation sans', 'liberation mono', 'liberation serif', 'noto color emoji'
    ]),
    linux: new Set([
        'segoe ui', 'consolas', 'candara', 'gabriola', 'ebrima',
        'microsoft yahei', 'simsun', 'malgun gothic', 'yu gothic',
        'sf pro', 'sf pro text', 'sf pro display', 'helvetica neue', 'menlo',
        'apple color emoji', 'geneva', 'monaco', 'pingfang sc', 'pingfang tc', 'pingfang hk',
        'heiti sc', 'heiti tc', 'gb18030 bitmap', 'hiragino sans', 'hiragino sans gb', 'apple sd gothic neo', 'lucida grande'
    ])
};

function isVerifiedPublicExitIpv4(proxy) {
    const ip = String(proxy?.last_ip || '').trim();
    if (!ip || net.isIP(ip) !== 4) return false;
    if (isLocalOrPrivateTarget(ip).isLocalOrPrivate) return false;
    // Guard against unverified ingress host IP stored before exit check
    if (ip === String(proxy?.host || '').trim() && !proxy?.last_country && !proxy?.last_timezone) {
        return false;
    }
    return true;
}

function isVerifiedPublicExitIpv6(proxy) {
    for (const candidate of [proxy?.last_ipv6, proxy?.last_ip]) {
        const ip = String(candidate || '').trim();
        if (ip && net.isIP(ip) === 6 && !isLocalOrPrivateTarget(ip).isLocalOrPrivate) {
            return true;
        }
    }
    return false;
}

let cachedMacEphemeralPortCheck = null;
let loggedMacEphemeralPortWarning = false;

export function checkMacOsEphemeralPortRange({ forceRefresh = false } = {}) {
    if (cachedMacEphemeralPortCheck && !forceRefresh) {
        return cachedMacEphemeralPortCheck;
    }
    if (process.platform !== 'darwin') {
        cachedMacEphemeralPortCheck = {
            supported: false,
            platform: process.platform,
            first: null,
            last: null,
            expectedMin: 49152,
            expectedMax: 65535,
            healthy: true,
            warning: null,
            remediationCommand: null
        };
        return cachedMacEphemeralPortCheck;
    }
    const remediationCommand = 'sudo sysctl -w net.inet.ip.portrange.first=49152';
    try {
        const raw = execFileSync('/usr/sbin/sysctl', ['-n', 'net.inet.ip.portrange.first', 'net.inet.ip.portrange.last'], {
            encoding: 'utf8',
            timeout: 1500,
            stdio: ['ignore', 'pipe', 'ignore']
        });
        const nums = String(raw || '')
            .trim()
            .split(/\s+/)
            .map((x) => Number.parseInt(x, 10));
        const first = Number.isInteger(nums[0]) ? nums[0] : null;
        const last = Number.isInteger(nums[1]) ? nums[1] : null;
        const healthy = first !== null && last !== null && first >= 49152 && last <= 65535;
        const warning = !healthy && first !== null
            ? `Host macOS net.inet.ip.portrange.first=${first} (stock macOS default is 49152); WebRTC local UDP host ports may fall below 49152. Restore via: ${remediationCommand}`
            : null;
        cachedMacEphemeralPortCheck = {
            supported: true,
            platform: 'darwin',
            first,
            last,
            expectedMin: 49152,
            expectedMax: 65535,
            healthy,
            warning,
            remediationCommand
        };
        if (warning && !loggedMacEphemeralPortWarning) {
            loggedMacEphemeralPortWarning = true;
            console.warn(`[Camoufox Studio] [WARN] ${warning}`);
        }
        return cachedMacEphemeralPortCheck;
    } catch {
        cachedMacEphemeralPortCheck = {
            supported: false,
            platform: 'darwin',
            first: null,
            last: null,
            expectedMin: 49152,
            expectedMax: 65535,
            healthy: true,
            warning: null,
            remediationCommand
        };
        return cachedMacEphemeralPortCheck;
    }
}

const socks5UdpStunCache = new Map();
const inFlightSocks5UdpProbes = new Map();
const SOCKS5_UDP_STUN_CACHE_TTL_MS = 5 * 60 * 1000;

function parseStunMappedIpv4(pkt, txId) {
    if (!Buffer.isBuffer(pkt) || pkt.length < 20) return null;
    const msgType = pkt.readUInt16BE(0);
    const msgLen = pkt.readUInt16BE(2);
    const cookie = pkt.readUInt32BE(4);
    // Binding Success Response = 0x0101, RFC 5389 magic cookie = 0x2112A442
    if (msgType !== 0x0101 || cookie !== 0x2112a442) return null;
    if (!pkt.subarray(8, 20).equals(txId)) return null;
    const end = Math.min(pkt.length, 20 + msgLen);
    let off = 20;
    let fallbackMapped = null;
    while (off + 4 <= end) {
        const attrType = pkt.readUInt16BE(off);
        const attrLen = pkt.readUInt16BE(off + 2);
        const valStart = off + 4;
        if (valStart + attrLen > end) break;
        if (attrLen >= 8) {
            const family = pkt[valStart + 1];
            if (family === 0x01) {
                // RFC 5389 XOR-MAPPED-ADDRESS (0x0020) and Google STUN draft XOR-MAPPED-ADDRESS (0x8020)
                if (attrType === 0x0020 || attrType === 0x8020) {
                    const a = pkt[valStart + 4] ^ 0x21;
                    const b = pkt[valStart + 5] ^ 0x12;
                    const c = pkt[valStart + 6] ^ 0xa4;
                    const d = pkt[valStart + 7] ^ 0x42;
                    return `${a}.${b}.${c}.${d}`;
                }
                if (attrType === 0x0001) {
                    fallbackMapped = `${pkt[valStart + 4]}.${pkt[valStart + 5]}.${pkt[valStart + 6]}.${pkt[valStart + 7]}`;
                }
            }
        }
        off = valStart + ((attrLen + 3) & ~3);
    }
    return fallbackMapped;
}

async function probeSocks5UdpStunExitIpv4(proxy, timeoutMs = 1200) {
    if (!proxy || !proxy.host || !proxy.port) return null;
    const proxyKind = String(proxy.kind || 'socks5').toLowerCase();
    if (proxyKind !== 'socks5' && proxyKind !== 'socks5h') return null;

    const cacheKey = `${proxy.host}:${proxy.port}:${proxy.username || ''}`;
    const cached = socks5UdpStunCache.get(cacheKey);
    if (cached && Date.now() - cached.ts < SOCKS5_UDP_STUN_CACHE_TTL_MS) {
        return cached.udpExitIpv4 ?? null;
    }

    if (inFlightSocks5UdpProbes.has(cacheKey)) {
        return inFlightSocks5UdpProbes.get(cacheKey);
    }

    const probePromise = (async () => {
        let tempRelay = null;
        try {
            tempRelay = await startLocalProxyRelay(proxy, { blockUdp: false });
            if (!tempRelay || tempRelay.kind !== 'socks5') {
                try { tempRelay?.close(); } catch {}
                return null;
            }
        } catch {
            return null;
        }

        const udpExitIpv4 = await new Promise((resolve) => {
            let settled = false;
            let ctrl = null;
            let udp = null;
            const finish = (ip) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                try { udp?.close(); } catch {}
                try { ctrl?.destroy(); } catch {}
                try { tempRelay?.close(); } catch {}
                resolve(ip);
            };
            const timer = setTimeout(() => finish(null), timeoutMs);
            timer.unref?.();

            try {
                ctrl = net.createConnection({ host: tempRelay.host, port: tempRelay.port, noDelay: true });
                let stage = 0;
                let rx = Buffer.alloc(0);
                ctrl.on('connect', () => {
                    ctrl.write(Buffer.from([0x05, 0x01, 0x00]));
                });
                ctrl.on('data', (chunk) => {
                    rx = Buffer.concat([rx, chunk]);
                    if (stage === 0) {
                        if (rx.length < 2) return;
                        if (rx[0] !== 0x05 || rx[1] !== 0x00) {
                            finish(null);
                            return;
                        }
                        rx = rx.subarray(2);
                        stage = 1;
                        ctrl.write(Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                    }
                    if (stage === 1) {
                        if (rx.length < 10) return;
                        if (rx[0] !== 0x05 || rx[1] !== 0x00 || rx[3] !== 0x01) {
                            finish(null);
                            return;
                        }
                        const udpPort = rx.readUInt16BE(8);
                        rx = rx.subarray(10);
                        stage = 2;
                        if (!udpPort) {
                            finish(null);
                            return;
                        }
                        const txId = crypto.randomBytes(12);
                        const stunReq = Buffer.alloc(20);
                        stunReq.writeUInt16BE(0x0001, 0);
                        stunReq.writeUInt16BE(0x0000, 2);
                        stunReq.writeUInt32BE(0x2112a442, 4);
                        txId.copy(stunReq, 8);
                        // Send RFC 1928 ATYP=0x03 domain header (stun.l.google.com:19302) matching Firefox nICEr
                        const dom = Buffer.from('stun.l.google.com', 'utf8');
                        const hdrDom = Buffer.concat([
                            Buffer.from([0x00, 0x00, 0x00, 0x03, dom.length]),
                            dom,
                            Buffer.from([(19302 >> 8) & 0xff, 19302 & 0xff])
                        ]);
                        const pktDom = Buffer.concat([hdrDom, stunReq]);
                        udp = dgram.createSocket('udp4');
                        udp.on('error', () => finish(null));
                        udp.on('message', (msg) => {
                            if (msg.length < 24 || msg[2] !== 0x00) return;
                            const rAtyp = msg[3];
                            const hdrLen = rAtyp === 0x01 ? 10 : rAtyp === 0x04 ? 22 : rAtyp === 0x03 ? (5 + msg[4] + 2) : 0;
                            if (!hdrLen || msg.length < hdrLen + 20) return;
                            const mappedIp = parseStunMappedIpv4(msg.subarray(hdrLen), txId);
                            if (mappedIp && net.isIP(mappedIp) === 4) {
                                finish(mappedIp);
                            }
                        });
                        udp.send(pktDom, udpPort, '127.0.0.1');
                        const retryDelayMs = Math.min(450, Math.max(150, Math.trunc(timeoutMs * 0.38)));
                        const retryTimer = setTimeout(() => {
                            if (!settled && udp) {
                                try { udp.send(pktDom, udpPort, '127.0.0.1'); } catch {}
                            }
                        }, retryDelayMs);
                        retryTimer.unref?.();
                    }
                });
                ctrl.on('error', () => finish(null));
                ctrl.on('close', () => { if (stage !== 2) finish(null); });
            } catch {
                finish(null);
            }
        });

        // Cache both positive and negative (`null`) UDP STUN results so proxies without
        // SOCKS5 UDP ASSOCIATE support do not re-block every subsequent browser launch.
        if (socks5UdpStunCache.size > 256) socks5UdpStunCache.clear();
        socks5UdpStunCache.set(cacheKey, { udpExitIpv4: udpExitIpv4 || null, ts: Date.now() });
        return udpExitIpv4;
    })().finally(() => {
        if (inFlightSocks5UdpProbes.get(cacheKey) === probePromise) {
            inFlightSocks5UdpProbes.delete(cacheKey);
        }
    });

    inFlightSocks5UdpProbes.set(cacheKey, probePromise);
    return probePromise;
}

export async function resolveEffectiveNetworkConfigForProxy(proxy, rawNetworkConfig = {}) {
    const normalized = normalizeNetworkConfig(rawNetworkConfig);
    const proxyKind = String(proxy?.kind || 'socks5').toLowerCase();
    if (
        normalized.udp_mode === 'socks5-udp' &&
        isVerifiedPublicExitIpv4(proxy) &&
        (proxyKind === 'socks5' || proxyKind === 'socks5h')
    ) {
        const expectedIpv4 = String(proxy.last_ip).trim();
        const udpExitIpv4 = await probeSocks5UdpStunExitIpv4(proxy, 1200);
        if (udpExitIpv4 && udpExitIpv4 !== expectedIpv4) {
            console.warn(
                `[Camoufox Studio] Multi-hop SOCKS5 UDP STUN exit IP (${udpExitIpv4}) !== verified TCP exit IP (${expectedIpv4}); auto-downgrading session udp_mode to "block-udp" to prevent WebRTC srflx mismatch.`
            );
            return {
                ...rawNetworkConfig,
                udp_mode: 'block-udp'
            };
        }
    }
    return rawNetworkConfig;
}

const TRANSPARENT_1X1_GIF = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
const PLAYLOG_PROTOBUF_ACK = Buffer.from([0x08, 0x98, 0xd7, 0x0a]); // LogResponse { next_request_wait_millis: 175000 }
const TELEMETRY_CORS_ALLOW_HEADERS = [
    'X-Playlog-Web',
    'Content-Type',
    'Authorization',
    'X-Goog-AuthUser',
    'X-Same-Domain',
    'X-Goog-Visitor-Id',
    'X-Youtube-Client-Name',
    'X-Youtube-Client-Version',
    'X-Origin',
    'X-Client-Details',
    'X-Goog-PageId'
].join(', ');

const ISO2_TO_ISO3_COUNTRY = Object.freeze({
    US: 'USA', JP: 'JPN', GB: 'GBR', DE: 'DEU', FR: 'FRA', CA: 'CAN', AU: 'AUS',
    SG: 'SGP', HK: 'HKG', TW: 'TWN', KR: 'KOR', NL: 'NLD', CH: 'CHE', SE: 'SWE',
    BR: 'BRA', IN: 'IND', MX: 'MEX', ES: 'ESP', IT: 'ITA', TR: 'TUR', EG: 'EGY',
    CN: 'CHN', VN: 'VNM', TH: 'THA', ID: 'IDN', PH: 'PHL', MY: 'MYS', PL: 'POL',
    AT: 'AUT', BE: 'BEL', DK: 'DNK', FI: 'FIN', NO: 'NOR', IE: 'IRL', PT: 'PRT',
    CZ: 'CZE', RO: 'ROU', HU: 'HUN', UA: 'UKR', AR: 'ARG', CL: 'CHL', CO: 'COL',
    PE: 'PER', ZA: 'ZAF', AE: 'ARE', SA: 'SAU', IL: 'ISR', NZ: 'NZL',
    GR: 'GRC', RU: 'RUS', KH: 'KHM', LA: 'LAO', MM: 'MMR', PK: 'PAK', BD: 'BGD',
    NG: 'NGA', BG: 'BGR', SK: 'SVK', HR: 'HRV', RS: 'SRB', KZ: 'KAZ'
});

function isPlaylogEndpoint(host, pathname) {
    if (host === 'play.google.com' || host === 'play.googleapis.com') {
        return /^\/(?:play\/)?log(?:\/|$)/.test(pathname);
    }
    if (host === 'clients2.google.com' || host === 'clients6.google.com' || host === 'cloud.google.com') {
        return /^\/log(?:\/|$)/.test(pathname);
    }
    return false;
}

function isLocaleTagCompatibleWithGeo(rawTag, geoLocale) {
    const normalized = String(rawTag || '').trim().replace(/_/g, '-').toLowerCase();
    if (!normalized || !geoLocale) return true;
    const primary = String(geoLocale.primaryLang || 'en-US').trim().replace(/_/g, '-').toLowerCase();
    const primaryParts = primary.split('-');
    const primaryFamily = primaryParts[0];
    const allowedExact = new Set(
        [geoLocale.primaryLang, ...(geoLocale.languages || [])]
            .filter(Boolean)
            .map((t) => String(t).trim().replace(/_/g, '-').toLowerCase())
    );
    if (allowedExact.has(normalized)) return true;

    const tagParts = normalized.split('-');
    const tagFamily = tagParts[0];
    if (tagFamily !== primaryFamily) return false;
    // Bare language family (e.g. "en", "zh", "ja") matches same primary family
    if (tagParts.length === 1) return true;

    // Chinese regional/script isolation: zh-CN/zh-Hans MUST NOT pass on zh-TW/zh-HK, and vice-versa
    if (tagFamily === 'zh') {
        const isTraditionalProfile = primary.includes('tw') || primary.includes('hk') || primary.includes('mo') || primary.includes('hant');
        const isTraditionalTag = normalized.includes('tw') || normalized.includes('hk') || normalized.includes('mo') || normalized.includes('hant');
        const isSimplifiedTag = normalized.includes('cn') || normalized.includes('sg') || normalized.includes('hans');
        if (isTraditionalProfile && isSimplifiedTag) return false;
        if (!isTraditionalProfile && isTraditionalTag) return false;
        return isTraditionalProfile ? isTraditionalTag : isSimplifiedTag;
    }

    // Non-Chinese same-language regional variants (e.g. en-GB / en-CA on en-US) share primary language family
    return true;
}

const EXPLICIT_BODY_LOCALE_KV_RE =
    /(?:\\*"|\b)(?:locale|lang|language|hl|ul|user_locale|browser_language|app_locale|ui_locale)(?:\\*")?\s*[:=]\s*(?:\\*")?((?:zh-(?:CN|TW|HK|SG|Hans|Hant)|ja-JP|ko-KR|ru-RU|de-DE|fr-FR|es-ES|pt-BR|vi-VN|th-TH))(?:\\*"|\b)/gi;

function extractPreRouteLeakSignals(rawUrl, rawPostBuf, reqHeaders = {}) {
    const queryParams = {};
    const bodyLocales = new Set();
    const bodyTimezones = new Set();
    const isTelemetryUrl = classifyTelemetryEndpoint(rawUrl) !== null;
    if (isTelemetryUrl) {
        try {
            const u = new URL(rawUrl);
            for (const [k, v] of u.searchParams.entries()) {
                const kl = k.toLowerCase();
                if (kl === 'ctz' || kl === 'tz' || kl === 'timezone' || kl === 'hl' || kl === 'ul' || kl === 'gl') {
                    queryParams[kl] = v;
                }
            }
        } catch {}
    }

    if (Buffer.isBuffer(rawPostBuf) && rawPostBuf.length > 0 && rawPostBuf.length <= 512 * 1024 && isLosslessUtf8PlainText(rawPostBuf, reqHeaders)) {
        try {
            const rawText = rawPostBuf.toString('utf8');
            const candidates = [rawText];
            if (rawText.includes('%')) {
                try {
                    candidates.push(decodeURIComponent(rawText.replace(/\+/g, '%20')));
                } catch {
                    const freqMatch = rawText.match(/(?:^|&)f\.req=([^&]+)/);
                    if (freqMatch?.[1]) {
                        try { candidates.push(decodeURIComponent(freqMatch[1].replace(/\+/g, '%20'))); } catch {}
                    }
                }
            }
            for (const text of candidates) {
                for (const m of text.matchAll(EXPLICIT_BODY_LOCALE_KV_RE)) {
                    if (m[1]) bodyLocales.add(m[1]);
                }
                if (isTelemetryUrl) {
                    for (const m of text.matchAll(/(?:\\*"|\[|,)((?:zh-(?:CN|TW|HK|SG|Hans|Hant)|ja-JP|ko-KR))(?:\\*"|\]|,)/gi)) {
                        if (m[1]) bodyLocales.add(m[1]);
                    }
                }
                for (const m of text.matchAll(/\b((?:Asia|America|Europe|Australia|Pacific|Africa)\/[A-Za-z0-9_]+(?:\/[A-Za-z0-9_]+)?)\b/g)) {
                    if (m[1]) bodyTimezones.add(m[1]);
                }
            }
        } catch {}
    }

    const hasSignals = Object.keys(queryParams).length > 0 || bodyLocales.size > 0 || bodyTimezones.size > 0;
    return {
        hasSignals,
        queryParams,
        bodyLocales: [...bodyLocales],
        bodyTimezones: [...bodyTimezones]
    };
}

function classifyTelemetryEndpoint(urlStr) {
    let parsed = null;
    try { parsed = new URL(urlStr); } catch { return null; }
    const host = parsed.hostname.toLowerCase();
    const pathname = parsed.pathname || '';
    if (isPlaylogEndpoint(host, pathname)) {
        return { kind: 'playlog', parsed };
    }
    if (
        (host === 'www.youtube.com' || host === 'm.youtube.com' || host === 'music.youtube.com') &&
        /^\/youtubei\/v1\/log_event(?:\/|$)/i.test(pathname)
    ) {
        return { kind: 'youtube_log', parsed };
    }
    if (/\/_\/[^/]+\/browserinfo(?:\/|$)/i.test(pathname) && host.endsWith('.google.com')) {
        return { kind: 'browserinfo', parsed };
    }
    if (
        /\/(?:gen204|generate_204|gen_204|client_204|error_204|csi)(?:\/|$)/i.test(pathname) ||
        /\/cspreport(?:\/|$)/i.test(pathname) ||
        host === 'csp.withgoogle.com' ||
        (host === 'mail.google.com' && /\/mail\/.*\/(?:jserror|logstreamz)(?:\/|$)/i.test(pathname)) ||
        ((host === 'www.youtube.com' || host === 'm.youtube.com' || host === 'music.youtube.com') && pathname.startsWith('/api/stats/'))
    ) {
        return { kind: 'gen204', parsed };
    }
    if (
        ((host === 'www.google-analytics.com' || host === 'analytics.google.com' || host.endsWith('.google-analytics.com')) &&
            /^\/(?:g\/|j\/|r\/)?collect(?:\/|$)/i.test(pathname)) ||
        ((host === 'www.google.com' || host === 'google.com') && /^\/ccm\/collect(?:\/|$)/i.test(pathname)) ||
        ((host === 'www.googletagmanager.com' || host === 'googletagmanager.com') && /^\/(?:gtag\/js|gtm\.js|td)(?:\/|$)/i.test(pathname)) ||
        ((host === 'www.googleadservices.com' || host === 'googleadservices.com' || host === 'googleads.g.doubleclick.net') && pathname.startsWith('/pagead/')) ||
        (host === 'stats.g.doubleclick.net' && /^\/(?:g\/|j\/|r\/)?collect(?:\/|$)/i.test(pathname)) ||
        (host === 'ad.doubleclick.net' && /^\/(?:activity|ddm\/activity)/i.test(pathname)) ||
        (host === 'pagead2.googlesyndication.com' && pathname.startsWith('/pcs/activeview'))
    ) {
        return { kind: 'analytics', parsed };
    }
    return null;
}

function isLosslessUtf8PlainText(buf, reqHeaders = {}) {
    if (!Buffer.isBuffer(buf) || buf.length === 0) return false;
    // Never decode gzipped (0x1f 0x8b) or compressed/protobuf binary streams as UTF-8
    if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) return false;
    const enc = String(reqHeaders['content-encoding'] || '').toLowerCase();
    if (enc && enc !== 'identity') return false;
    const ct = String(reqHeaders['content-type'] || '').toLowerCase();
    if (ct.includes('protobuf') || ct.includes('octet-stream')) return false;
    const decoded = buf.toString('utf8');
    if (decoded.includes('\ufffd')) return false;
    return Buffer.from(decoded, 'utf8').equals(buf);
}

function sanitizeOutboundTelemetryRequest(urlStr, postBuf, kind, { geoLocale, reqHeaders = {} } = {}) {
    let parsed;
    try { parsed = new URL(urlStr); } catch { return { url: urlStr, postBuf, changed: false }; }
    let urlChanged = false;

    if (geoLocale) {
        const expectedFamily = String(geoLocale.primaryLang || 'en-US').split('-')[0].toLowerCase();
        for (const key of [...parsed.searchParams.keys()]) {
            const kl = key.toLowerCase();
            const curVal = parsed.searchParams.get(key) || '';
            if ((kl === 'ctz' || kl === 'tz' || kl === 'timezone') && geoLocale.timezone && curVal.includes('/') && curVal !== geoLocale.timezone) {
                parsed.searchParams.set(key, geoLocale.timezone);
                urlChanged = true;
            } else if ((kl === 'hl' || kl === 'ul') && geoLocale.primaryLang && curVal) {
                if (!isLocaleTagCompatibleWithGeo(curVal, geoLocale)) {
                    parsed.searchParams.set(key, curVal.includes('-') || curVal.includes('_') ? geoLocale.primaryLang : expectedFamily);
                    urlChanged = true;
                }
            } else if (kl === 'gl' && geoLocale.country && curVal && curVal.toUpperCase() !== String(geoLocale.country).toUpperCase()) {
                parsed.searchParams.set(key, String(geoLocale.country).toUpperCase());
                urlChanged = true;
            }
        }
    }

    // Preserve native Firefox gen204 network telemetry (e.g. rtembps=-1 because Gecko does not expose
    // Chromium's navigator.connection.downlink); mutating it to fixed constants creates a Gecko/Chromium tell.

    let nextBuf = postBuf;
    let bodyChanged = false;
    if ((kind === 'playlog' || kind === 'youtube_log' || kind === 'browserinfo') && postBuf && postBuf.length > 0 && geoLocale && isLosslessUtf8PlainText(postBuf, reqHeaders)) {
        try {
            const rawTxt = postBuf.toString('utf8');
            const targetBcp47 = String(geoLocale.primaryLang || 'en-US');
            const targetShort = targetBcp47.split('-')[0];
            const iso3 = geoLocale.country ? ISO2_TO_ISO3_COUNTRY[String(geoLocale.country).toUpperCase()] || null : null;

            let cleanedTxt = rawTxt.replace(/(\\*")(zh-CN|zh-TW|zh-HK|zh-SG|zh-Hans|zh-Hant|zh|ja-JP|ko-KR)(\\*")/gi, (full, q1, tag, q2) => {
                if (isLocaleTagCompatibleWithGeo(tag, geoLocale)) {
                    return full;
                }
                const replacement = tag.includes('-') ? targetBcp47 : targetShort;
                return `${q1}${replacement}${q2}`;
            });
            if (iso3) {
                const allowedIso3 = iso3;
                cleanedTxt = cleanedTxt.replace(/(\\*")(CHN|HKG|TWN)(\\*")/g, (full, q1, code, q2) => {
                    return code === allowedIso3 ? full : `${q1}${allowedIso3}${q2}`;
                });
            }
            if (geoLocale.timezone) {
                cleanedTxt = cleanedTxt.replace(
                    /(\\*")((?:Asia|America|Europe|Australia|Pacific|Africa)\/[A-Za-z0-9_]+(?:\/[A-Za-z0-9_]+)?)(\\*")/g,
                    (full, q1, tz, q2) => (tz === geoLocale.timezone ? full : `${q1}${geoLocale.timezone}${q2}`)
                );
            }
            if (cleanedTxt !== rawTxt) {
                nextBuf = Buffer.from(cleanedTxt, 'utf8');
                bodyChanged = true;
            }
        } catch {
            // Keep original buffer untouched
        }
    }

    return { url: parsed.toString(), postBuf: nextBuf, bodyChanged, changed: urlChanged || bodyChanged };
}

function resolveRequesterOrigin(reqOrigin = '', reqReferer = '') {
    const trimmed = String(reqOrigin || '').trim();
    if (trimmed === 'null') return 'null';
    if (trimmed) return trimmed;
    if (reqReferer) {
        try {
            return new URL(reqReferer).origin;
        } catch {}
    }
    return '';
}

function sanitizeTelemetryResponseHeaders(reqOrigin = '', reqReferer = '', kind = 'gen204') {
    const clean = {};
    const effectiveOrigin = resolveRequesterOrigin(reqOrigin, reqReferer);
    if (effectiveOrigin === 'null') {
        clean['access-control-allow-origin'] = 'null';
        clean['access-control-allow-credentials'] = 'true';
        clean['access-control-allow-headers'] = TELEMETRY_CORS_ALLOW_HEADERS;
        clean['vary'] = 'Origin';
    } else if (effectiveOrigin) {
        clean['access-control-allow-origin'] = effectiveOrigin;
        clean['access-control-allow-credentials'] = 'true';
        clean['access-control-allow-headers'] = TELEMETRY_CORS_ALLOW_HEADERS;
        clean['vary'] = 'Origin';
    } else {
        clean['access-control-allow-origin'] = '*';
    }
    clean['access-control-expose-headers'] = 'Content-Length, Content-Type, Date, Server';
    clean['timing-allow-origin'] = effectiveOrigin && effectiveOrigin !== 'null' ? effectiveOrigin : '*';
    clean['cross-origin-resource-policy'] = 'cross-origin';
    clean['cache-control'] = kind === 'playlog' ? 'private' : 'no-cache, no-store, max-age=0, must-revalidate';
    return clean;
}

function buildSanitizedTelemetryFulfillment(urlStr, resourceType = '', reqOrigin = '', reqReferer = '', reqHeaders = {}) {
    let parsed = null;
    try { parsed = new URL(urlStr); } catch {}
    const pathname = parsed?.pathname || '';
    const host = (parsed?.hostname || '').toLowerCase();

    if (isPlaylogEndpoint(host, pathname)) {
        const formatParam = String(parsed?.searchParams?.get('format') || '').toLowerCase();
        const reqCt = String(reqHeaders?.['content-type'] || '').toLowerCase();
        const baseHeaders = {
            ...sanitizeTelemetryResponseHeaders(reqOrigin, reqReferer, 'playlog'),
            server: 'Playlog'
        };
        if (formatParam === 'raw' || reqCt.includes('protobuf') || reqCt.includes('x-protobuf')) {
            return {
                status: 200,
                headers: {
                    ...baseHeaders,
                    'content-type': 'application/protobuf'
                },
                body: PLAYLOG_PROTOBUF_ACK
            };
        }
        if (formatParam === 'json_proto' || formatParam === 'json') {
            return {
                status: 200,
                headers: {
                    ...baseHeaders,
                    'content-type': 'application/json; charset=UTF-8'
                },
                body: '{"nextRequestWaitMillis":"175000"}'
            };
        }
        return {
            status: 200,
            headers: {
                ...baseHeaders,
                'content-type': 'text/plain; charset=UTF-8'
            },
            body: '["175000"]'
        };
    }
    if (
        (host === 'www.youtube.com' || host === 'm.youtube.com' || host === 'music.youtube.com') &&
        /^\/youtubei\/v1\/log_event(?:\/|$)/i.test(pathname)
    ) {
        return {
            status: 200,
            headers: {
                ...sanitizeTelemetryResponseHeaders(reqOrigin, reqReferer, 'json'),
                'content-type': 'application/json; charset=UTF-8'
            },
            body: '{"responseContext":{}}'
        };
    }
    if (
        resourceType === 'image' &&
        (/collect|activity|activeview|gen_204|gen204|csi/i.test(pathname) || pathname.startsWith('/api/stats/') || host.endsWith('doubleclick.net'))
    ) {
        return {
            status: 200,
            contentType: 'image/gif',
            headers: {
                ...sanitizeTelemetryResponseHeaders(reqOrigin, reqReferer, 'gen204'),
                'cache-control': 'no-store'
            },
            body: TRANSPARENT_1X1_GIF
        };
    }
    if (
        /gen204|generate_204|gen_204|client_204|error_204|csi|cspreport|beacon|collect|jserror|logstreamz|activeview|activity/i.test(pathname) ||
        pathname.startsWith('/api/stats/') ||
        host === 'csp.withgoogle.com'
    ) {
        return {
            status: 204,
            headers: sanitizeTelemetryResponseHeaders(reqOrigin, reqReferer, 'gen204'),
            body: ''
        };
    }
    if (/\/_\/[^/]+\/browserinfo(?:\/|$)/i.test(pathname)) {
        return {
            status: 200,
            headers: {
                ...sanitizeTelemetryResponseHeaders(reqOrigin, reqReferer, 'browserinfo'),
                'content-type': 'application/json; charset=utf-8'
            },
            body: ")]}'\n[]"
        };
    }
    if (resourceType === 'image' || /\.(?:gif|png|jpe?g|webp|ico)$/i.test(pathname)) {
        return {
            status: 200,
            contentType: 'image/gif',
            headers: {
                ...sanitizeTelemetryResponseHeaders(reqOrigin, reqReferer, 'gen204'),
                'cache-control': 'no-store'
            },
            body: TRANSPARENT_1X1_GIF
        };
    }
    if (resourceType === 'script' || /\.m?js$/i.test(pathname)) {
        return {
            status: 200,
            contentType: 'application/javascript; charset=utf-8',
            headers: {
                ...sanitizeTelemetryResponseHeaders(reqOrigin, reqReferer, 'gen204'),
                'cache-control': 'no-store'
            },
            body: '/* noop */'
        };
    }
    return {
        status: 200,
        headers: {
            ...sanitizeTelemetryResponseHeaders(reqOrigin, reqReferer, 'json'),
            'content-type': 'application/json; charset=utf-8'
        },
        body: '{}'
    };
}

async function handleSanitizedTelemetryRoute(route, req, telemetryMatch, {
    profileId,
    geoLocale,
    trafficRecorder = null,
    initiatorUrl = null,
    allowGoogleUaSpoof = false
} = {}) {
    const { kind } = telemetryMatch;
    const reqHeaders = req.headers();

    // Always continue OPTIONS preflights natively inside Firefox Necko + NSS TLS + proxy
    if (req.method() === 'OPTIONS') {
        await route.continue();
        return;
    }

    const rawUrl = req.url();
    const rawPost = req.postDataBuffer();
    const preRouteSignals = extractPreRouteLeakSignals(rawUrl, rawPost, reqHeaders);
    const { url: sanitizedUrl, postBuf: nextBuf, bodyChanged, changed } = sanitizeOutboundTelemetryRequest(
        rawUrl,
        rawPost,
        kind,
        { profileId, geoLocale, reqHeaders }
    );

    const googleSpoofUa = allowGoogleUaSpoof
        ? getGoogleVerificationSpoofUa(sanitizedUrl || rawUrl, reqHeaders, initiatorUrl)
        : null;

    // Continue ALL matched telemetry/analytics requests natively through Firefox Necko + NSS TLS + SOCKS5/HTTP proxy
    // (never fake via local route.fulfill(), which erases PerformanceResourceTiming entries, drops authenticated
    // SAPISIDHASH playlog beacons, injects synthetic headers/noop scripts, and distorts RTT to 2-5ms)
    trafficRecorder?.annotateRouteMutation?.(req, {
        effectiveUrl: sanitizedUrl,
        sanitized: changed,
        ...(bodyChanged ? { bodySanitized: true } : {}),
        locallyFulfilled: false,
        routeKind: googleSpoofUa ? `${kind}+google-verification-ua-spoof` : kind,
        ...(preRouteSignals.hasSignals ? { preRouteSignals } : {})
    });
    const continueOverrides = {};
    if (sanitizedUrl !== rawUrl) continueOverrides.url = sanitizedUrl;
    if (bodyChanged && Buffer.isBuffer(nextBuf)) continueOverrides.postData = nextBuf;
    if (googleSpoofUa) {
        const nextHdrs = { ...reqHeaders };
        for (const key of Object.keys(nextHdrs)) {
            const lk = key.toLowerCase();
            if (lk === 'user-agent' || lk.startsWith('sec-ch-ua') || (bodyChanged && lk === 'content-length')) {
                delete nextHdrs[key];
            }
        }
        nextHdrs['user-agent'] = googleSpoofUa;
        continueOverrides.headers = nextHdrs;
    }
    await route.continue(continueOverrides);
}

const CRITICAL_LOCAL_ADMIN_PORTS = new Set([
    22, 23, 445, 1080, 2375, 2376, 2828, 3128, 3389, 4444, 4723, 5037,
    5900, 5901, 5902, 5903, 5904, 5905, 5906, 5907, 5908, 5909, 5910,
    5938, 6379, 7070, 7890, 7891, 8080, 8118, 8888, 9050, 9150, 9222, 9229, 9515,
    10808, 10809, 11434
]);

const OAUTH_REDIRECT_PARAM_KEYS = new Set([
    'redirect_uri', 'redirect_url', 'redirect', 'callback', 'callback_url',
    'return_to', 'returnurl', 'return_url', 'next', 'continue', 'dest',
    'reply_url', 'app_redirect', 'post_logout_redirect_uri'
]);
const OAUTH_FORM_POST_BODY_RE =
    /(?:^|&)(?:code|id_token|access_token|state|error|SAMLResponse|SAMLRequest|RelayState|oauth_token|oauth_verifier)=/i;
const OAUTH_CALLBACK_QUERY_OR_HASH_RE =
    /[?&#](?:code|state|id_token|access_token|oauth_token|oauth_verifier|session_state|auth_code|samlresponse|samlrequest|relaystate|error|iss|openid\.[a-z_]+)=/i;
const OAUTH_CALLBACK_PATH_RE =
    /\/(?:oauth|oauth2|oidc|saml|cas|callback|oauth-callback|oauth2callback|auth\/callback|sso\/callback|login\/callback|signin-oidc)(?:\/|$)/i;

function isLoopbackHostOnly(rawHostname = '') {
    const clean = String(rawHostname || '')
        .trim()
        .toLowerCase()
        .replace(/^\[|\]$/g, '')
        .replace(/%(?:25)?[^/?#\]]+$/i, '')
        .replace(/\.+$/, '');
    return (
        clean === 'localhost' ||
        clean.endsWith('.localhost') ||
        clean === '::1' ||
        clean === '0:0:0:0:0:0:0:1' ||
        /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(clean) ||
        /^::ffff:127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(clean) ||
        /^::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(clean)
    );
}

function isRequestMainFrameDocument(req) {
    const resourceType = req?.resourceType?.() || '';
    if (resourceType !== 'document') return false;
    try {
        const frame = req.frame?.() || null;
        const page = frame?.page?.() || null;
        if (frame && page && typeof page.mainFrame === 'function') {
            return frame === page.mainFrame();
        }
        if (frame && typeof frame.parentFrame === 'function') {
            return frame.parentFrame() === null;
        }
    } catch {}
    return true;
}

function recordOAuthRedirectLoopbackPorts(req, rawUrl, authorizedPortsMap, protectedPorts, crossSitePopupPages = null) {
    if (!rawUrl || !authorizedPortsMap) return;
    if (!isRequestMainFrameDocument(req)) return;
    try {
        const page = req?.frame?.()?.page?.() || null;
        if (page && crossSitePopupPages?.has(page)) return;
    } catch {}
    let parsed;
    try { parsed = new URL(rawUrl); } catch { return; }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return;
    for (const [rawKey, rawVal] of parsed.searchParams.entries()) {
        if (!OAUTH_REDIRECT_PARAM_KEYS.has(rawKey.toLowerCase()) || !rawVal) continue;
        const candidates = [rawVal];
        if (rawVal.includes('%')) {
            try { candidates.push(decodeURIComponent(rawVal)); } catch {}
        }
        for (const candidate of candidates) {
            try {
                const redir = new URL(candidate);
                const proto = redir.protocol.toLowerCase();
                if ((proto === 'http:' || proto === 'https:') && isLoopbackHostOnly(redir.hostname)) {
                    const p = redir.port ? Number(redir.port) : (proto === 'https:' ? 443 : 80);
                    if (
                        Number.isInteger(p) &&
                        p >= 1024 &&
                        p <= 65535 &&
                        !protectedPorts?.has(p) &&
                        !CRITICAL_LOCAL_ADMIN_PORTS.has(p)
                    ) {
                        authorizedPortsMap.set(p, Date.now() + 15 * 60_000);
                    }
                }
            } catch {}
        }
    }
}

function isAllowedInteractiveLoopbackRequest(req, targetUrl, {
    initiatorUrl = null,
    protectedPorts = null,
    allowedFiles = null,
    authorizedOAuthPorts = null,
    crossSitePopupPages = null,
    portSweepState = null
} = {}) {
    let parsed;
    try { parsed = new URL(targetUrl); } catch { return false; }
    const protocol = parsed.protocol.toLowerCase();
    if (protocol !== 'http:' && protocol !== 'https:' && protocol !== 'ws:' && protocol !== 'wss:') return false;
    if (!isLoopbackHostOnly(parsed.hostname)) return false;

    const port = parsed.port ? Number(parsed.port) : (protocol === 'https:' || protocol === 'wss:' ? 443 : 80);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
    if (protectedPorts?.has(port)) return false;

    const headers = req.headers?.() || {};
    const secFetchSite = String(headers['sec-fetch-site'] || '').toLowerCase();

    // Browser C++ engine guarantees Sec-Fetch-Site: same-origin ONLY when the active document
    // is already on this exact loopback host+port (handles 302 redirect commit race before frame.url() updates)
    if (secFetchSite === 'same-origin') {
        return true;
    }

    if (protocol !== 'http:' && protocol !== 'https:') return false;
    const resourceType = req.resourceType?.() || '';
    if (resourceType !== 'document') return false;
    if (typeof req.isNavigationRequest === 'function' && !req.isNavigationRequest()) return false;

    let frame = null;
    let page = null;
    let isMainFrame = true;
    try {
        frame = req.frame?.() || null;
        page = frame?.page?.() || null;
        if (frame && page && typeof page.mainFrame === 'function') {
            isMainFrame = frame === page.mainFrame();
        } else if (frame && typeof frame.parentFrame === 'function') {
            isMainFrame = frame.parentFrame() === null;
        }
    } catch {}
    if (!isMainFrame) return false;

    const secFetchMode = String(headers['sec-fetch-mode'] || '').toLowerCase();
    const secFetchUser = String(headers['sec-fetch-user'] || '').trim();
    if (secFetchMode && secFetchMode !== 'navigate') return false;

    // 1. Direct address-bar / bookmark / trusted-local-origin navigation by user.
    // IMPORTANT: Never trust `about:blank` or empty `initiatorUrl` when Sec-Fetch-Site is `cross-site`/`same-site`
    // (a cross-site popup opened via `window.open('about:blank')` has `frame.url() === 'about:blank'`!).
    if (secFetchSite === 'none') return true;
    const isCrossSiteInitiated = secFetchSite === 'cross-site' || secFetchSite === 'same-site';
    if (!isCrossSiteInitiated) {
        if (!secFetchSite && (!initiatorUrl || /^about:(?:blank|newtab|home)$/i.test(initiatorUrl))) {
            return true;
        }
        if (initiatorUrl && (allowedFiles?.has(initiatorUrl) || /^moz-extension:/i.test(initiatorUrl))) {
            return true;
        }
        if (initiatorUrl) {
            try {
                const initParsed = new URL(initiatorUrl);
                if (isLoopbackHostOnly(initParsed.hostname)) return true;
            } catch {}
        }
    }

    // Never allow cross-site navigations/redirects onto critical remote-admin, proxy, or debugger ports
    if (CRITICAL_LOCAL_ADMIN_PORTS.has(port)) return false;

    // Enforce safe HTTP methods on cross-site loopback navigations to prevent POST form CSRF against local daemons
    const method = String(req.method?.() || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
        if (method !== 'POST') return false;
        const ct = String(headers['content-type'] || '').toLowerCase();
        const postBody = typeof req.postData === 'function' ? String(req.postData() || '') : '';
        if (!ct.startsWith('application/x-www-form-urlencoded') || !OAUTH_FORM_POST_BODY_RE.test(postBody)) {
            return false;
        }
    }

    const now = Date.now();

    // Block cross-site popups still at `about:blank` (`window.open('http://127.0.0.1:PORT/')` port-scanning)
    if (
        page &&
        crossSitePopupPages?.has(page) &&
        (!initiatorUrl || /^about:blank$/i.test(initiatorUrl))
    ) {
        return false;
    }

    const recordSweepAndCheckAllowed = () => {
        if (!portSweepState) return true;
        if (now - portSweepState.windowStartMs > 15_000) {
            portSweepState.windowStartMs = now;
            portSweepState.ports.clear();
        }
        portSweepState.ports.add(port);
        return portSweepState.ports.size <= 4;
    };

    const isPreAuthorizedOAuthPort = Boolean(authorizedOAuthPorts && (authorizedOAuthPorts.get(port) || 0) > now);
    if (isPreAuthorizedOAuthPort) {
        return recordSweepAndCheckAllowed();
    }

    // 2. Strict RFC 8252 OAuth 2.0 / OIDC / SAML loopback callback redirect on unprivileged port.
    // Never allow arbitrary cross-site user clicks (`Sec-Fetch-User: ?1`) or generic `/login`/`/verify`
    // paths to reach unauthenticated local daemons: require both an explicit OAuth/OIDC/SAML callback
    // path AND a matching OAuth/OIDC/SAML query/hash parameter (or pre-authorized redirect_uri port above).
    if (
        port >= 1024 &&
        OAUTH_CALLBACK_QUERY_OR_HASH_RE.test(`${parsed.search}${parsed.hash}`) &&
        OAUTH_CALLBACK_PATH_RE.test(parsed.pathname)
    ) {
        return recordSweepAndCheckAllowed();
    }

    return false;
}

export const GOOGLE_VERIF_IPAD_MINI_UA = QR_UA_RULES
    ? QR_UA_RULES.IPAD_MINI_UA
    : 'Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1';
export const GOOGLE_VERIF_IPHONE_UA = QR_UA_RULES
    ? QR_UA_RULES.IPHONE_UA
    : 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1';

/**
 * Decide whether a request to accounts.google.com must carry a spoofed verification UA.
 *
 * The decision itself lives in vendor/extensions/google-qr-sms-helper/qr-ua-rules.js, which the
 * bundled extension loads as its first background script. Both layers therefore evaluate the
 * exact same predicate (path / referer / initiator / rpcids / source-path / tab state) instead of
 * maintaining two diverging copies — the previous drift produced iPad-vs-desktop header fights.
 *
 * @param {string} rawUrl
 * @param {string|object|null} headersOrReferer referer string or a headers object carrying `referer`
 * @param {string} [initiatorUrl] requesting frame URL
 * @param {{isDowngradedTab?: boolean}} [options] marks a page/tab already inside the SMS challenge
 * @returns {string|null} null => pass through with the native desktop User-Agent
 */
export function getGoogleVerificationSpoofUa(rawUrl, headersOrReferer = null, initiatorUrl = '', options = {}) {
    if (!QR_UA_RULES) {
        warnMissingQrRulesOnce();
        return null;
    }
    return QR_UA_RULES.computeGoogleVerificationUa(rawUrl, {
        referer: headersOrReferer,
        initiatorUrl,
        isDowngradedTab: options?.isDowngradedTab === true
    });
}


let cachedJsQrFn = undefined;

function getNodeJsQrDecoder() {
    if (cachedJsQrFn !== undefined) return cachedJsQrFn;
    try {
        const req = createRequire(import.meta.url);
        const mod = req('./vendor/extensions/google-qr-sms-helper/vendor/jsQR.js');
        cachedJsQrFn = typeof mod === 'function' ? mod : (typeof mod?.default === 'function' ? mod.default : null);
    } catch {
        cachedJsQrFn = null;
    }
    return cachedJsQrFn;
}

function decodePngToRgba(pngBuf) {
    if (!Buffer.isBuffer(pngBuf) || pngBuf.length < 33) return null;
    const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    if (!pngBuf.subarray(0, 8).equals(PNG_SIG)) return null;

    let offset = 8;
    let width = 0;
    let height = 0;
    let bitDepth = 0;
    let colorType = 0;
    let interlace = 0;
    let palette = null;
    let trns = null;
    const idatChunks = [];

    while (offset + 8 <= pngBuf.length) {
        const chunkLen = pngBuf.readUInt32BE(offset);
        const chunkType = pngBuf.toString('ascii', offset + 4, offset + 8);
        const dataStart = offset + 8;
        const dataEnd = dataStart + chunkLen;
        if (dataEnd + 4 > pngBuf.length) break;

        if (chunkType === 'IHDR' && chunkLen >= 13) {
            width = pngBuf.readUInt32BE(dataStart);
            height = pngBuf.readUInt32BE(dataStart + 4);
            bitDepth = pngBuf[dataStart + 8];
            colorType = pngBuf[dataStart + 9];
            interlace = pngBuf[dataStart + 12];
        } else if (chunkType === 'PLTE') {
            palette = pngBuf.subarray(dataStart, dataEnd);
        } else if (chunkType === 'tRNS') {
            trns = pngBuf.subarray(dataStart, dataEnd);
        } else if (chunkType === 'IDAT') {
            idatChunks.push(pngBuf.subarray(dataStart, dataEnd));
        } else if (chunkType === 'IEND') {
            break;
        }
        offset = dataEnd + 4;
    }

    if (!width || !height || bitDepth !== 8 || interlace !== 0 || idatChunks.length === 0) {
        return null;
    }

    const channels = colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 4 ? 2 : (colorType === 0 || colorType === 3) ? 1 : 0;
    if (!channels) return null;

    const bpp = channels;
    const stride = width * bpp;
    let inflated;
    try {
        inflated = zlib.inflateSync(Buffer.concat(idatChunks));
    } catch {
        return null;
    }
    if (inflated.length < height * (1 + stride)) return null;

    const rawPixels = new Uint8Array(width * height * bpp);
    const paethPredictor = (a, b, c) => {
        const p = a + b - c;
        const pa = Math.abs(p - a);
        const pb = Math.abs(p - b);
        const pc = Math.abs(p - c);
        if (pa <= pb && pa <= pc) return a;
        return pb <= pc ? b : c;
    };

    for (let y = 0; y < height; y++) {
        const rowStart = y * (1 + stride);
        const filter = inflated[rowStart];
        const dstRow = y * stride;
        const prevRow = (y - 1) * stride;

        for (let x = 0; x < stride; x++) {
            const raw = inflated[rowStart + 1 + x];
            const left = x >= bpp ? rawPixels[dstRow + x - bpp] : 0;
            const up = y > 0 ? rawPixels[prevRow + x] : 0;
            const upLeft = y > 0 && x >= bpp ? rawPixels[prevRow + x - bpp] : 0;

            let val = raw;
            if (filter === 1) val = (raw + left) & 0xff;
            else if (filter === 2) val = (raw + up) & 0xff;
            else if (filter === 3) val = (raw + ((left + up) >> 1)) & 0xff;
            else if (filter === 4) val = (raw + paethPredictor(left, up, upLeft)) & 0xff;
            rawPixels[dstRow + x] = val;
        }
    }

    const rgba = new Uint8ClampedArray(width * height * 4);
    if (colorType === 6) {
        rgba.set(rawPixels);
    } else if (colorType === 2) {
        for (let i = 0, j = 0; i < rawPixels.length; i += 3, j += 4) {
            rgba[j] = rawPixels[i];
            rgba[j + 1] = rawPixels[i + 1];
            rgba[j + 2] = rawPixels[i + 2];
            rgba[j + 3] = 255;
        }
    } else if (colorType === 0) {
        for (let i = 0, j = 0; i < rawPixels.length; i += 1, j += 4) {
            const g = rawPixels[i];
            rgba[j] = g;
            rgba[j + 1] = g;
            rgba[j + 2] = g;
            rgba[j + 3] = 255;
        }
    } else if (colorType === 4) {
        for (let i = 0, j = 0; i < rawPixels.length; i += 2, j += 4) {
            const g = rawPixels[i];
            rgba[j] = g;
            rgba[j + 1] = g;
            rgba[j + 2] = g;
            rgba[j + 3] = rawPixels[i + 1];
        }
    } else if (colorType === 3 && palette) {
        for (let i = 0, j = 0; i < rawPixels.length; i += 1, j += 4) {
            const idx = rawPixels[i] * 3;
            rgba[j] = palette[idx] ?? 0;
            rgba[j + 1] = palette[idx + 1] ?? 0;
            rgba[j + 2] = palette[idx + 2] ?? 0;
            rgba[j + 3] = trns && rawPixels[i] < trns.length ? trns[rawPixels[i]] : 255;
        }
    } else {
        return null;
    }

    return { width, height, data: rgba };
}

function decodeQrFromPngBuffer(pngBuf) {
    const jsqr = getNodeJsQrDecoder();
    if (!jsqr) return null;
    const decoded = decodePngToRgba(pngBuf);
    if (!decoded) return null;

    const fullHit = jsqr(decoded.data, decoded.width, decoded.height, { inversionAttempts: 'attemptBoth' });
    if (fullHit?.data) return fullHit.data;

    // On Retina 2x screenshots (>1800px wide), try a 2x downsampled pass so dense QR modules decode fast & reliably
    if (decoded.width >= 1400 && decoded.height >= 900) {
        const hw = Math.floor(decoded.width / 2);
        const hh = Math.floor(decoded.height / 2);
        const half = new Uint8ClampedArray(hw * hh * 4);
        for (let y = 0; y < hh; y++) {
            const srcRow = y * 2 * decoded.width * 4;
            const dstRow = y * hw * 4;
            for (let x = 0; x < hw; x++) {
                const s = srcRow + x * 2 * 4;
                const d = dstRow + x * 4;
                half[d] = decoded.data[s];
                half[d + 1] = decoded.data[s + 1];
                half[d + 2] = decoded.data[s + 2];
                half[d + 3] = decoded.data[s + 3];
            }
        }
        const halfHit = jsqr(half, hw, hh, { inversionAttempts: 'attemptBoth' });
        if (halfHit?.data) return halfHit.data;
    }
    return null;
}

function shouldClearGoogleQrDowngradeForUrl(rawUrl) {
    // Shared with the extension (qr-ua-rules.js): only real page navigations back into the
    // sign-in flow / QR page clear the downgrade mark. Subresource endpoints such as
    // /_/bscframe and /generate_204 MUST NOT reset it, otherwise every QR page asset wipes the
    // downgraded state mid-challenge.
    if (!QR_UA_RULES) {
        warnMissingQrRulesOnce();
        return false;
    }
    return QR_UA_RULES.shouldResetDowngradeState(rawUrl);
}

function wireQrDowngradePageLifecycle(page, downgradedPages) {
    if (!page || !downgradedPages) return;
    try {
        page.on('framenavigated', (frame) => {
            try {
                if (frame !== page.mainFrame()) return;
                const navUrl = frame.url() || '';
                if (shouldClearGoogleQrDowngradeForUrl(navUrl)) {
                    downgradedPages.delete(page);
                }
            } catch {}
        });
        page.on('close', () => {
            try { downgradedPages.delete(page); } catch {}
        });
    } catch {}
}

const QR_MEDIA_SELECTOR = 'img, canvas, svg';
const QR_MEDIA_MIN_SIDE = 40;
const QR_MEDIA_MAX_SIDE = 1024;
const QR_MEDIA_MAX_CANDIDATES = 24;
// Hard wall-clock budget for the candidate sweep: 24 element screenshots plus the full-page
// capture plus the DOM fallback must stay far inside the HUD's RPC timeout.
const QR_EXTRACT_BUDGET_MS = 8000;

// Read-only DOM measurement: returns bounding boxes so the QR candidate can be picked WITHOUT
// touching the page (no globals, no prototype edits, no DOM writes).
async function collectQrMediaCandidates(page) {
    try {
        const measured = await page.evaluate((selector) => {
            const out = [];
            const nodes = document.querySelectorAll(selector);
            for (let i = 0; i < nodes.length; i += 1) {
                const el = nodes[i];
                const rect = typeof el.getBoundingClientRect === 'function' ? el.getBoundingClientRect() : null;
                if (!rect) continue;
                out.push({
                    index: i,
                    width: Math.round(rect.width || 0),
                    height: Math.round(rect.height || 0)
                });
            }
            return out;
        }, QR_MEDIA_SELECTOR);
        return Array.isArray(measured) ? measured : [];
    } catch {
        return [];
    }
}

// The old scan stopped after the first 8 media nodes, so a page whose leading icons/avatars came
// first never reached the QR bitmap. Rank by squareness + size instead and keep every plausible
// candidate (bounded so a huge page cannot stall the RPC).
function rankQrMediaCandidates(candidates) {
    const scored = [];
    for (const candidate of Array.isArray(candidates) ? candidates : []) {
        const width = Number(candidate?.width) || 0;
        const height = Number(candidate?.height) || 0;
        if (width < QR_MEDIA_MIN_SIDE || height < QR_MEDIA_MIN_SIDE) continue;
        if (width > QR_MEDIA_MAX_SIDE || height > QR_MEDIA_MAX_SIDE) continue;
        const ratio = Math.min(width, height) / Math.max(width, height);
        if (!Number.isFinite(ratio) || ratio < 0.55) continue;
        scored.push({ index: candidate.index, score: ratio * 10000 + Math.min(width, height) });
    }
    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, QR_MEDIA_MAX_CANDIDATES).map((entry) => entry.index);
}

export async function extractGoogleQrUrlReadOnly(page) {
    if (!page) return null;
    try {
        const pngBuf = await page.screenshot({ type: 'png', fullPage: false, timeout: 6000 });
        const qrFromPng = decodeQrFromPngBuffer(pngBuf);
        if (qrFromPng && (qrFromPng.includes('g.co/verify') || qrFromPng.includes('devicephoneverification'))) {
            return qrFromPng;
        }
        // Element-level screenshots on ranked <img> / <canvas> / <svg> candidates
        // (no DOM mutation: only read-only bounding boxes + element screenshots).
        const candidateIndexes = rankQrMediaCandidates(await collectQrMediaCandidates(page));
        const mediaLocator = page.locator(QR_MEDIA_SELECTOR);
        const sweepStartedAt = Date.now();
        for (const index of candidateIndexes) {
            if (Date.now() - sweepStartedAt > QR_EXTRACT_BUDGET_MS) break;
            try {
                const loc = mediaLocator.nth(index);
                const elPng = await loc.screenshot({ type: 'png', timeout: 1500 });
                const hit = decodeQrFromPngBuffer(elPng);
                if (hit) return hit;
            } catch {}
        }
    } catch {}

    // Strictly read-only isolated Juggler sandbox lookup (0 main-world globals, 0 DOM writes, 0 prototype edits)
    try {
        const fallbackUrl = await page.evaluate(() => {
            const toAbsolute = (value) => {
                if (!value) return '';
                if (/^https?:\/\//i.test(value)) return value;
                return `https://accounts.google.com${value.startsWith('/') ? '' : '/'}${value}`;
            };
            const looksLikeVerification = (value) =>
                typeof value === 'string' &&
                (value.includes('devicephoneverification/begin') || /g\.co\/verify\//i.test(value));

            const readRef = (el) => {
                if (!el || typeof el.getAttribute !== 'function') return '';
                return (
                    el.getAttribute('href') ||
                    (typeof el.getAttributeNS === 'function'
                        ? el.getAttributeNS('http://www.w3.org/1999/xlink', 'href')
                        : '') ||
                    el.getAttribute('src') ||
                    el.getAttribute('data-url') ||
                    ''
                );
            };

            // a. Anything carrying the verification URL as an attribute (covers <img>, <a>, and
            //    SVG <image>/<use> nodes whose xlink:href holds the payload).
            const refSelectors = [
                '[src*="devicephoneverification" i]',
                '[href*="devicephoneverification" i]',
                '[data-url*="devicephoneverification" i]',
                'svg image',
                'svg use',
                'svg a',
                'a[href*="g.co/verify" i]'
            ];
            for (const selector of refSelectors) {
                let nodes = [];
                try {
                    nodes = document.querySelectorAll(selector);
                } catch {
                    continue;
                }
                for (const el of nodes) {
                    const raw = readRef(el);
                    if (looksLikeVerification(raw)) return toAbsolute(raw);
                }
            }

            // b. Visible text: Google's "trouble scanning?" fallback link.
            const bodyText = document.body && typeof document.body.innerText === 'string' ? document.body.innerText : '';
            const shortText = bodyText.match(/g\.co\/verify\/[A-Za-z0-9_-]+/);
            if (shortText) return `https://${shortText[0]}`;
            const longText = bodyText.match(/devicephoneverification\/begin\?[^\s"'<>]+/);
            if (longText) return toAbsolute(longText[0]);

            // c. Serialized markup (inline scripts, SVG markup, JSON blobs).
            const rawHtml = document.documentElement ? document.documentElement.innerHTML : '';
            const cleanHtml = rawHtml
                .replace(/\\u002f/gi, '/')
                .replace(/\\u003d/gi, '=')
                .replace(/\\u0026/gi, '&')
                .replace(/\\\//g, '/');
            const m = cleanHtml.match(/https:\/\/accounts\.google\.com\/devicephoneverification\/begin\?[^"'\s<>]+/);
            if (m) return m[0];
            const sm = cleanHtml.match(/https:\/\/g\.co\/verify\/[A-Za-z0-9_-]+/);
            if (sm) return sm[0];
            return null;
        });
        if (fallbackUrl) return fallbackUrl;
    } catch {}
    return null;
}

/**
 * Playwright proxy descriptor for the profile's own egress.
 *
 * Network is configured only through firefoxUserPrefs (network.proxy.*), which the browser's
 * Necko stack honours. `context.request` / `request.newContext` run outside Necko, so without an
 * explicit descriptor the background RPCs would leave the machine directly and hand Google a
 * datacenter IP that does not match the browser session at all.
 */
export function resolveSessionProxyOption(session) {
    const node = session?.networkProxy || session?.relay || null;
    if (!node || !node.host || !node.port) return null;
    const kind = String(node.kind || 'socks5').toLowerCase();
    const scheme = kind === 'http' || kind === 'https' ? 'http' : 'socks5';
    const option = { server: `${scheme}://${node.host}:${node.port}` };
    if (node.username) option.username = String(node.username);
    if (node.password) option.password = String(node.password);
    return option;
}

/**
 * Open an APIRequestContext that (a) egresses through the profile proxy and (b) reuses the live
 * browser cookies, so Google sees the same device/IP/session as the browser window.
 */
export async function openSessionApiRequestContext({ proxy = null, cookieSource = null, requestFactory = null } = {}) {
    const factory =
        typeof requestFactory === 'function'
            ? requestFactory
            : async (options) => {
                  const { request } = await import('playwright-core');
                  return request.newContext(options);
              };

    let cookies = [];
    if (cookieSource && typeof cookieSource.cookies === 'function') {
        try {
            const jar = await cookieSource.cookies();
            if (Array.isArray(jar) && jar.length > 0) cookies = jar;
        } catch {}
    }

    const baseOptions = {};
    if (proxy) baseOptions.proxy = proxy;

    // Playwright's APIRequestContext exposes NO addCookies() (that method only exists on
    // BrowserContext); cookies can only be seeded through the `storageState` constructor option.
    if (cookies.length === 0) return factory(baseOptions);

    const seededOptions = { ...baseOptions, storageState: { cookies, origins: [] } };
    try {
        return await factory(seededOptions);
    } catch (err) {
        // A single malformed cookie must never break the whole downgrade: fall back to a plain
        // context and let the in-page (cookie-authenticated) retry cover the session.
        console.warn(`[Camoufox Studio] QR downgrade cookie seeding rejected (${err?.message || err}); continuing without a shared cookie jar.`);
        return factory(baseOptions);
    }
}

/**
 * Transport-level retry for the sequential Google round-trips below.
 *
 * Profile egress is host → local netd/relay → xfrpc tunnel → rotating residential proxy. A single
 * fresh TLS connection through that chain is dropped often enough (socket hang up / aborted /
 * SOCKS rejection) that one hiccup used to surface in the HUD as "⚠ 转换失败" without the request
 * ever reaching Google — the QR page and the live tab were perfectly healthy.
 *
 * Every step here is a GET or an idempotent batchexecute call, so retrying a transport error only
 * repeats work that never produced a response.
 */
const QR_TRANSPORT_ATTEMPTS = 3;
const QR_TRANSPORT_BACKOFF_MS = 350;

export function isQrTransportError(err) {
    const message = String(err?.message || err || '');
    return /socket hang up|aborted|ECONNRESET|ECONNREFUSED|ECONNABORTED|ETIMEDOUT|EPIPE|EAI_AGAIN|ENETUNREACH|ENETDOWN|Socks5 proxy rejected|Proxy connection ended|Connection closed|connection closed/i.test(message);
}

export function withQrTransportRetry(apiRequest, attempts = QR_TRANSPORT_ATTEMPTS) {
    const run = async (kind, url, options) => {
        let lastError = null;
        for (let attempt = 1; attempt <= attempts; attempt += 1) {
            try {
                return await apiRequest[kind](url, options);
            } catch (err) {
                lastError = err;
                if (attempt === attempts || !isQrTransportError(err)) throw err;
                await new Promise((resolve) => setTimeout(resolve, QR_TRANSPORT_BACKOFF_MS * attempt));
            }
        }
        throw lastError;
    };
    return {
        get: (url, options) => run('get', url, options),
        post: (url, options) => run('post', url, options)
    };
}

export async function executeGoogleQrDowngradeViaApiRequest(rawApiRequest, qrUrl) {
    if (!rawApiRequest || typeof rawApiRequest.get !== 'function') {
        return { ok: false, error: '当前浏览器上下文不支持代理网络请求' };
    }
    const apiRequest = withQrTransportRetry(rawApiRequest);
    const baseHeaders = {
        'User-Agent': GOOGLE_VERIF_IPHONE_UA,
        'Accept-Language': 'en-US,en;q=0.9'
    };
    // Keep the failing round-trip in the surfaced message: the HUD tooltip and the app log need
    // to distinguish "short link resolve" from "modacintro permission" at a glance.
    async function step(label, run) {
        try {
            return await run();
        } catch (err) {
            const detail = String(err?.message || err).split('\n')[0];
            throw new Error(`${label}失败：${detail}`);
        }
    }

    let targetUrl = qrUrl;
    if (targetUrl.includes('g.co/verify/')) {
        const shortResp = await step('解析二维码短链', () =>
            apiRequest.get(targetUrl, { headers: baseHeaders })
        );
        const finalUrl = shortResp.url();
        if (finalUrl && finalUrl.includes('devicephoneverification/begin')) {
            targetUrl = finalUrl;
        } else {
            const shortHtml = await shortResp.text();
            const sm = shortHtml.match(/devicephoneverification\/begin\?[^"'\s<>]+/);
            if (sm) {
                targetUrl =
                    'https://accounts.google.com/' +
                    sm[0].replace(/\\u003d/g, '=').replace(/\\u0026/g, '&').replace(/&quot;.*$/, '');
            }
        }
    }

    const initResp = await step('打开二维码验证页', () =>
        apiRequest.get(targetUrl, { headers: baseHeaders })
    );
    const html = await initResp.text();
    const atMatch = html.match(/["']?SNlM0e["']?\s*[:=,]\s*["']([^"']+)["']/);
    const dshMatch = html.match(/["']?Qzxixc["']?\s*[:=,]\s*["']([^"']+)["']/);
    let tl = '';
    const ds0Match = html.match(/key:\s*['"]ds:0['"][^\}]*data:\["([^"]+)"\]/);
    if (ds0Match) {
        tl = ds0Match[1];
    } else {
        const tlMatch = html.match(/ADG-[A-Za-z0-9_-]+/);
        if (tlMatch) {
            tl = tlMatch[0];
        } else {
            try {
                const u = new URL(targetUrl);
                tl = u.searchParams.get('tl') || u.searchParams.get('TL') || '';
            } catch {}
        }
    }

    if (!atMatch || !dshMatch || !tl) {
        return { ok: false, error: '未能从二维码验证链接提取 SNlM0e / Qzxixc / TL 参数' };
    }
    const at = atMatch[1];
    const dsh = dshMatch[1];

    async function callRpc(rpcid, payload, sourcePath) {
        const url =
            `https://accounts.google.com/devicephoneverification/_/DevicePhoneVerificationUi/data/batchexecute?rpcids=${rpcid}&source-path=${sourcePath}&hl=en&tl=${encodeURIComponent(tl)}&rt=c`;
        const body = new URLSearchParams({
            'f.req': JSON.stringify([[[rpcid, JSON.stringify(payload), null, 'generic']]]),
            at
        });
        const r = await step(`提交 ${rpcid} RPC`, () => apiRequest.post(url, {
            headers: {
                ...baseHeaders,
                'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
                Origin: 'https://accounts.google.com',
                Referer: targetUrl
            },
            data: body.toString()
        }));
        return await r.text();
    }

    await callRpc(
        'MypxBd',
        [tl, dsh, false, null, null, false, null, null, 'browser'],
        '%2Fdevicephoneverification%2Finitiate'
    );

    const consentUrl =
        `https://accounts.google.com/devicephoneverification/consent?flow=browser&plt&dsh=${encodeURIComponent(dsh)}&hl=en&tl=${encodeURIComponent(tl)}`;
    const consentResp = await step('打开 consent 页面', () =>
        apiRequest.get(consentUrl, { headers: baseHeaders })
    );
    const consentHtml = await consentResp.text();
    const uuidMatch = consentHtml.match(
        /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i
    );
    if (!uuidMatch) {
        return { ok: false, error: '未能从 consent 页面提取验证会话 UUID' };
    }
    const rid = uuidMatch[0];

    const ydResp = await callRpc(
        'YDtwf',
        [null, rid, dsh, 7, null, tl, false],
        '%2Fdevicephoneverification%2Fmodacintro'
    );
    if (!ydResp || !ydResp.includes('[3,null,4]')) {
        return {
            ok: false,
            error: `服务端未返回 [3,null,4] 降级许可: ${String(ydResp || '').slice(0, 80)}`
        };
    }
    return { ok: true, rid, ydResp, tl };
}

/**
 * Page-context fallback for the QR downgrade RPC chain.
 *
 * `openSessionApiRequestContext` talks to Google from the Node process (correct proxy, correct
 * cookies) but with Node's TLS/HTTP2 stack, i.e. a different transport fingerprint than the
 * Firefox session it is supposed to belong to. When Google rejects that shape the RPC returns
 * without `[3,null,4]`; retrying inside the live page uses Necko, the profile proxy prefs, the
 * Firefox TLS fingerprint and the real cookie jar — a strictly more faithful client.
 */
export async function executeGoogleQrDowngradeInPage(page, qrUrl) {
    if (!page || typeof page.evaluate !== 'function') {
        return { ok: false, error: '当前页面不支持页内降级请求' };
    }
    try {
        const result = await page.evaluate(async (startUrl) => {
            // g.co/verify/<code> is cross-origin for a credentialed fetch, but the redirect target
            // (accounts.google.com/shorturl?ns=1&sc=<code>) is same-origin and holds the begin URL.
            // Resolving it here keeps the whole chain on the tab's own Necko stack instead of the
            // flaky Node APIRequestContext (which drops a large share of connections on the
            // residential egress and used to fail the entire downgrade before it started).
            let targetUrl = String(startUrl || '');
            const shortMatch = /^https:\/\/g\.co\/verify\/([A-Za-z0-9_-]+)/i.exec(targetUrl);
            if (shortMatch) {
                const shortResp = await fetch(
                    'https://accounts.google.com/shorturl?ns=1&sc=' + shortMatch[1],
                    { credentials: 'include' }
                );
                const shortHtml = await shortResp.text();
                const beginMatch = shortHtml.match(/devicephoneverification\/begin\?[^"'<>\s]+/);
                if (!beginMatch) {
                    return { ok: false, code: 'short_link_unresolved', error: '短链页未包含 devicephoneverification/begin 链接' };
                }
                targetUrl =
                    'https://accounts.google.com/' +
                    beginMatch[0].replace(/\\u003d/g, '=').replace(/\\u0026/g, '&').replace(/&quot;.*$/, '');
            }
            if (!/^https:\/\/accounts\.google\.com\//i.test(targetUrl)) {
                return { ok: false, code: 'cross_origin', error: '页内降级仅支持 accounts.google.com 同源链接' };
            }

            const initResp = await fetch(targetUrl, { credentials: 'include' });
            const html = await initResp.text();
            const atMatch = html.match(/["']?SNlM0e["']?\s*[:=,]\s*["']([^"']+)["']/);
            const dshMatch = html.match(/["']?Qzxixc["']?\s*[:=,]\s*["']([^"']+)["']/);
            let tl = '';
            const ds0Match = html.match(/key:\s*['"]ds:0['"][^\}]*data:\["([^"]+)"\]/);
            if (ds0Match) {
                tl = ds0Match[1];
            }
            if (!tl) {
                const tlMatch = html.match(/ADG-[A-Za-z0-9_-]+/);
                if (tlMatch) tl = tlMatch[0];
            }
            if (!tl) {
                try {
                    const u = new URL(targetUrl);
                    tl = u.searchParams.get('tl') || u.searchParams.get('TL') || '';
                } catch {}
            }
            if (!atMatch || !dshMatch || !tl) {
                return { ok: false, error: '未能从二维码验证链接提取 SNlM0e / Qzxixc / TL 参数' };
            }
            const at = atMatch[1];
            const dsh = dshMatch[1];

            const callRpc = async (rpcid, payload, sourcePath) => {
                const url =
                    `https://accounts.google.com/devicephoneverification/_/DevicePhoneVerificationUi/data/batchexecute?rpcids=${rpcid}&source-path=${sourcePath}&hl=en&tl=${encodeURIComponent(tl)}&rt=c`;
                const body = new URLSearchParams({
                    'f.req': JSON.stringify([[[rpcid, JSON.stringify(payload), null, 'generic']]]),
                    at
                });
                const r = await fetch(url, {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
                    body: body.toString()
                });
                return await r.text();
            };

            await callRpc(
                'MypxBd',
                [tl, dsh, false, null, null, false, null, null, 'browser'],
                '%2Fdevicephoneverification%2Finitiate'
            );

            const consentUrl =
                `https://accounts.google.com/devicephoneverification/consent?flow=browser&plt&dsh=${encodeURIComponent(dsh)}&hl=en&tl=${encodeURIComponent(tl)}`;
            const consentResp = await fetch(consentUrl, { credentials: 'include' });
            const consentHtml = await consentResp.text();
            const uuidMatch = consentHtml.match(
                /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i
            );
            if (!uuidMatch) {
                return { ok: false, error: '未能从 consent 页面提取验证会话 UUID' };
            }
            const rid = uuidMatch[0];

            const ydResp = await callRpc(
                'YDtwf',
                [null, rid, dsh, 7, null, tl, false],
                '%2Fdevicephoneverification%2Fmodacintro'
            );
            if (!ydResp || !ydResp.includes('[3,null,4]')) {
                return {
                    ok: false,
                    error: `服务端未返回 [3,null,4] 降级许可: ${String(ydResp || '').slice(0, 80)}`
                };
            }
            return { ok: true, rid, ydResp, tl, consentUrl, transport: 'page' };
        }, qrUrl);
        if (!result || typeof result !== 'object') {
            return { ok: false, error: '页内降级未返回结果' };
        }
        return result;
    } catch (err) {
        return { ok: false, error: String(err?.message || err) };
    }
}

/**
 * Resolve a `g.co/verify/...` short link to the canonical accounts.google.com
 * `devicephoneverification/begin` URL using the proxied API context (no CORS involved).
 * Returns null when the link cannot be resolved; the caller then skips the in-page retry.
 */
export async function resolveGoogleQrBeginUrl(apiRequest, qrUrl) {
    const raw = String(qrUrl || '');
    if (!raw) return null;
    if (/^https:\/\/accounts\.google\.com\//i.test(raw)) return raw;
    if (!apiRequest || typeof apiRequest.get !== 'function') return null;
    // Same egress chain as the RPC path: retry the transport before giving up on the in-page retry.
    const request = typeof apiRequest.get === 'function' ? withQrTransportRetry(apiRequest) : apiRequest;
    try {
        const resp = await request.get(raw, { headers: { 'User-Agent': GOOGLE_VERIF_IPHONE_UA } });
        const finalUrl = resp.url();
        if (finalUrl && /^https:\/\/accounts\.google\.com\/.*devicephoneverification\/begin/i.test(finalUrl)) {
            return finalUrl;
        }
        const html = await resp.text();
        const m = html.match(/devicephoneverification\/begin\?[^"'\s<>]+/);
        if (m) {
            return (
                'https://accounts.google.com/' +
                m[0].replace(/\\u003d/g, '=').replace(/\\u0026/g, '&').replace(/&quot;.*$/, '')
            );
        }
    } catch {}
    return null;
}

/**
 * Read the User-Agent that the downgraded tab will actually send.
 *
 * The QR→SMS downgrade depends on the tab looking like an iPad: the extension's
 * webRequest listener and the Playwright route guard are both supposed to rewrite it, and when
 * neither reaches the wire Google serves the desktop challenge whose submit RPC returns a bare
 * error ("Something went wrong. Try again."). Reporting the observed value turns that silent
 * miss into something the HUD tooltip, the app log and the caller can see.
 */
/**
 * Record the challenge's own batchexecute round-trips (status + body) in the session.
 *
 * Google renders "Something went wrong. Try again." for a whole family of backend failures; the
 * only way to tell an internal error from a rejected phone number is the raw RPC payload, which the
 * traffic recorder does not keep (it stores request bodies only).
 */
function attachQrRpcLog(page, session) {
    if (!page || typeof page.on !== 'function' || page.__qrRpcLogAttached) return;
    page.__qrRpcLogAttached = true;
    page.on('response', async (response) => {
        try {
            const url = String(response.url() || '');
            if (!url.includes('/data/batchexecute')) return;
            const body = await response.text().catch(() => '');
            session.qrRpcLog = session.qrRpcLog || [];
            session.qrRpcLog.push({
                at: new Date().toISOString(),
                status: response.status(),
                rpc: (url.match(/rpcids=([^&]+)/) || [null, ''])[1],
                sourcePath: decodeURIComponent((url.match(/source-path=([^&]+)/) || [null, ''])[1] || ''),
                body: String(body).slice(0, 4000)
            });
            if (session.qrRpcLog.length > 30) session.qrRpcLog.shift();
        } catch {}
    });
}

/**
 * Upstream `ua_spoof.js`: make the challenge page *report* itself as an iPad Mini, not just send the
 * header. Without this the page's own fingerprint (navigator + browserinfo RPC) still describes a
 * desktop Firefox while the header claims iPad — exactly the split identity Google rejects.
 * Width/height are deliberately untouched (upstream does the same: resizing triggers a Closure relayout
 * that resets the challenge).
 */
/**
 * document_start 钩子：捕获 Google "用手机发短信" 页里 JS 拼出来的 `sms:` 深链。
 * 这个 URI 里有目标号码和短信正文，但只在点击 Send SMS 的瞬间由 JS 生成；页面 DOM 里查不到。
 * 存 localStorage（同源导航后仍可读），所以点击后即使页面跳走也能取回。
 */
const SMS_CAPTURE_INIT_SCRIPT = `(() => {
    const KEY = '__smsCapture';
    const isSms = (u) => typeof u === 'string' && /^(sms|smsto):/i.test(u.trim());
    const save = (u) => {
        try { if (isSms(u)) localStorage.setItem(KEY, String(u).trim()); } catch (e) {}
    };
    try {
        const realOpen = window.open;
        window.open = function (u) {
            if (isSms(u)) { save(u); return null; }
            return realOpen.apply(this, arguments);
        };
    } catch (e) {}
    try {
        const desc = Object.getOwnPropertyDescriptor(Location.prototype, 'href');
        if (desc && desc.set) {
            Object.defineProperty(Location.prototype, 'href', {
                configurable: true,
                enumerable: desc.enumerable,
                get: desc.get,
                set: function (value) {
                    if (isSms(value)) { save(value); return; }
                    return desc.set.call(this, value);
                }
            });
        }
    } catch (e) {}
    try {
        if (typeof Location !== 'undefined' && Location.prototype) {
            const realAssign = Location.prototype.assign;
            const realReplace = Location.prototype.replace;
            if (typeof realAssign === 'function') {
                Location.prototype.assign = function (u) {
                    if (isSms(u)) { save(u); return; }
                    return realAssign.apply(this, arguments);
                };
            }
            if (typeof realReplace === 'function') {
                Location.prototype.replace = function (u) {
                    if (isSms(u)) { save(u); return; }
                    return realReplace.apply(this, arguments);
                };
            }
        }
    } catch (e) {}
    try {
        const proto = HTMLAnchorElement.prototype;
        const realClick = proto.click;
        proto.click = function () { save(this.getAttribute('href')); return realClick.apply(this, arguments); };
    } catch (e) {}
})();`;

const IPHONE_UA_SPOOF_INIT_SCRIPT = `(() => {
    const IPHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";
    const define = (name, value) => {
        try { Object.defineProperty(navigator, name, { get: () => value, configurable: true }); } catch {}
    };
    define('userAgent', IPHONE_UA);
    define('appVersion', "5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1");
    define('platform', 'iPhone');
    define('vendor', 'Apple Computer, Inc.');
    define('maxTouchPoints', 5);
    define('userAgentData', undefined);
})();`;

const IPAD_UA_SPOOF_INIT_SCRIPT = `(() => {
    const IPAD_MINI_UA = "Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1";
    const define = (name, value) => {
        try { Object.defineProperty(navigator, name, { get: () => value, configurable: true }); } catch {}
    };
    define('userAgent', IPAD_MINI_UA);
    define('appVersion', "5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1");
    define('platform', 'iPad');
    define('vendor', 'Apple Computer, Inc.');
    define('maxTouchPoints', 5);
    define('userAgentData', undefined);
})();`;

/**
 * One-shot verdict for a 转短信 attempt.
 *
 * Google accepts exactly two shapes: the mobile-scan path, or `uplevelingstep/selection` reached
 * through a *clean* (Google-owned) `continue`. Everything else is refused server-side, so a click
 * must end with an actionable verdict instead of a generic failure the operator retries ten times.
 */
export function classifyQrOutcome(outcome = {}) {
    const stage = String(outcome.stage || '');
    const text = String(outcome.error || '');
    if (outcome.ok && stage === 'selection') {
        return {
            verdict: 'sms-selection',
            hint: '已进入短信/语音选择页：选 Text message → 填号 → 收 6 位码。'
        };
    }
    if (outcome.ok && stage === 'iap-mobile') {
        return {
            verdict: 'sms-fallback',
            hint: '已落到 IAP 短信页（移动 UA）。该页在拿不到干净挑战的环境里提交通常被回 [13]，只能算兜底。'
        };
    }
    if (/cloudshell|setupsession|devshell|Cloud Shell/i.test(text)) {
        return {
            verdict: 'environment-blocked',
            hint: 'Cloud Shell 建不了 devshell（setupsession 403），拿不到干净挑战；IAP 填号提交必被拒。换能开 Cloud Shell 的账号/环境，或用真实手机完成验证。'
        };
    }
    if (stage === 'bounced') {
        return {
            verdict: 'challenge-spent',
            hint: 'Google 把 uplevelingstep 打回了二维码（这条挑战的 continue 是第三方的）。改从 Cloud Shell 的 Verify 取一条干净挑战再点。'
        };
    }
    if (stage === 'grant') {
        return {
            verdict: 'grant-failed',
            hint: '降级链没跑通（出口网络丢连接的概率很高），隔几秒再点一次即可。'
        };
    }
    if (stage === 'no_challenge') {
        return { verdict: 'no-challenge', hint: '当前没有可用挑战：先用客户端/Cloud Shell 唤起二维码页。' };
    }
    return { verdict: 'unknown', hint: '未分类失败，看 landedUrl 与 profile.qrRpcLog。' };
}

/**
 * Parse the "send this SMS from your phone" challenge out of the device-verification page.
 *
 * Google renders either an `sms:` deep link (number + pre-filled body) or plain text such as
 * "Send this message to (+1) 650-253-0000: G-123456". Both shapes are handled, and the parser is
 * pure so it can be unit-tested without a browser.
 */
export function parseDeviceSmsChallenge({ text = '', links = [] } = {}) {
    const rawText = String(text || '');
    for (const href of Array.isArray(links) ? links : []) {
        const raw = String(href || '');
        const m = /^sms(t o)?:([^?]+)(?:\?(?:body=)?(.+))?$/i.exec(raw);
        if (m) {
            const number = decodeURIComponent(m[2] || '').trim();
            const message = decodeURIComponent((m[3] || '').replace(/\+/g, ' ')).trim();
            if (number) return { number, message, source: 'sms-link' };
        }
    }
    const numMatch = rawText.match(/(\+?\d[\d\s().-]{6,20}\d)/);
    const codeMatch =
        rawText.match(/\b(G-\d{6})\b/) ||
        rawText.match(/\b([A-Z0-9]{1,4}-\d{4,8})\b/) ||
        rawText.match(/\b(\d{6})\b/);
    if (numMatch && codeMatch) {
        return {
            number: numMatch[1].replace(/\s+/g, ' ').trim(),
            message: codeMatch[1],
            source: 'text'
        };
    }
    return { number: null, message: null, source: 'none' };
}

/**
 * RFC 6238 TOTP（Base32 secret，SHA-1，30s，6 位）——与 HUD 里那份实现等价，服务端自用。
 */
export function computeTotpCode(secretOrUri, nowMs = Date.now()) {
    let raw = String(secretOrUri || '').trim();
    if (!raw) return null;
    if (/^otpauth:\/\//i.test(raw)) {
        try {
            raw = new URL(raw).searchParams.get('secret') || '';
        } catch {
            return null;
        }
    }
    const cleaned = raw.toUpperCase().replace(/[^A-Z2-7]/g, '');
    if (cleaned.length < 8) return null;
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const ch of cleaned) {
        const idx = alphabet.indexOf(ch);
        if (idx < 0) continue;
        bits += idx.toString(2).padStart(5, '0');
    }
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
    const counter = Math.floor(nowMs / 1000 / 30);
    const msg = Buffer.alloc(8);
    msg.writeBigUInt64BE(BigInt(counter));
    const digest = crypto.createHmac('sha1', Buffer.from(bytes)).update(msg).digest();
    const offset = digest[digest.length - 1] & 0x0f;
    const code = (digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
    return String(code).padStart(6, '0');
}

async function readDowngradeUaDiagnostic(page) {
    if (!page || typeof page.evaluate !== 'function') return null;
    try {
        const info = await page.evaluate(() => ({ userAgent: navigator.userAgent, url: location.href }));
        const userAgent = String(info?.userAgent || '');
        return {
            userAgent,
            url: String(info?.url || ''),
            spoofed: userAgent === GOOGLE_VERIF_IPAD_MINI_UA
        };
    } catch {
        return null;
    }
}

/**
 * Upstream (github.com/havenicec/google-qr-sms-helper) 的核心前提：
 * 只有从 Google Cloud Console 的 Cloud Shell「Verify」入口唤出的二维码页，`continue` 才是纯净的
 * `https://accounts.google.com/uplevelingstep/selection?TL=…&authuser=0&flowName=…&sarp=1&scc=1`。
 * 第三方客户端（Antigravity / Gemini Code Assist）弹出的二维码页带多层嵌套 `continue`，Google 会把它
 * 重新拦截回二维码页 —— 此时无论怎么降级都拿不到短信选择页，强行跳到 /challenge/iap 还会在提交手机号时
 * 得到 "Something went wrong"。
 */
const CLOUD_CONSOLE_URL = 'https://console.cloud.google.com/';
const CLOUD_SHELL_BUTTON_SELECTORS = [
    'button[aria-label*="Cloud Shell"]',
    'button[mattooltip*="Cloud Shell"]',
    '[id*="cloudshell"] button',
    '[id*="cloudshell"]'
];

export function isThirdPartyVerificationChallenge(rawHref) {
    const raw = String(rawHref || '');
    if (!raw.includes('/challenge/iap')) return false;
    try {
        const url = new URL(raw);
        const cont = url.searchParams.get('continue') || '';
        if (!cont) return false;
        const contUrl = new URL(cont);
        if (contUrl.hostname !== 'accounts.google.com') return false;
        // A nested `continue=` points at a third-party OAuth client: Google re-intercepts the
        // uplevelingstep redirect for those challenges.
        return contUrl.searchParams.has('continue');
    } catch {
        return false;
    }
}

const CLOUD_SHELL_ADVANCE_SCRIPT = `(() => {
    const deepCollect = (root, out) => {
        const queue = [root];
        let guard = 0;
        while (queue.length && guard < 4000) {
            guard += 1;
            const node = queue.shift();
            if (!node) continue;
            try {
                if (node.querySelectorAll) {
                    for (const el of node.querySelectorAll('button, a, [role="button"]')) out.push(el);
                    for (const el of node.querySelectorAll('*')) if (el.shadowRoot) queue.push(el.shadowRoot);
                }
            } catch {}
        }
        return out;
    };
    const text = (el) => ((el.textContent || '').trim().replace(/\\s+/g, ' '));
    const label = (el) => ((el.getAttribute && (el.getAttribute('aria-label') || '')) || '').trim();
    const wanted = [
        /^continue$/i,
        /^ok,? got it$/i,
        /^got it$/i,
        /^dismiss$/i,
        /^select a project$/i,
        /^verify$/i,
        /^verify now$/i
    ];
    const nodes = deepCollect(document, []);
    for (const pattern of wanted) {
        const hit = nodes.find((el) => pattern.test(text(el)) || pattern.test(label(el)));
        if (!hit) continue;
        const clickable = (hit.closest && hit.closest('button, a, [role="button"]')) || hit;
        if (clickable.disabled) continue;
        try {
            clickable.click();
            return { ok: true, clicked: text(hit) || label(hit) };
        } catch {}
    }
    return { ok: false, reason: 'nothing_to_advance' };
})()`;

function safePageHref(page) {
    try { return String(page?.url() || ''); } catch { return ''; }
}

/**
 * Cloud Shell first-run wizard walker: dismiss banners, accept the free-tier consent, open the
 * project picker and finally click Verify, until Google opens the QR challenge popup.
 */
async function advanceCloudShellUntilQr(context, page, deadline) {
    const clicked = [];
    while (Date.now() < deadline) {
        for (const candidate of context.pages?.() || []) {
            const href = safePageHref(candidate);
            if (href.includes('/challenge/iap') && href.includes('/qrcode')) {
                try {
                    await candidate.waitForLoadState?.('domcontentloaded', { timeout: 15000 });
                } catch {}
                return candidate;
            }
        }
        const frames = [page, ...(page.frames?.() || []).filter((f) => f !== page)];
        for (const frame of frames) {
            try {
                const res = await frame.evaluate(CLOUD_SHELL_ADVANCE_SCRIPT);
                if (res?.ok) {
                    clicked.push(String(res.clicked || '').slice(0, 30));
                    break;
                }
            } catch {}
        }
        await new Promise((resolve) => setTimeout(resolve, 900));
    }
    return null;
}

async function describePageForDiagnostics(page) {
    try {
        const info = await page.evaluate(() => ({
            url: location.href,
            text: (document.body?.innerText || '').replace(/\s+/g, ' ').slice(0, 220)
        }));
        const frames = (page.frames?.() || []).filter((f) => f !== page).length;
        return `url=${info.url} frames=${frames} text="${info.text}"`;
    } catch (err) {
        return `diagnostics failed: ${String(err?.message || err).split('\n')[0]}`;
    }
}

async function clickInAnyFrame(page, clickScript, { totalMs = 20000, pollMs = 400 } = {}) {
    const deadline = Date.now() + totalMs;
    let lastReason = 'not_found';
    while (Date.now() < deadline) {
        const frames = [page, ...(page.frames?.() || []).filter((f) => f !== page)];
        for (const frame of frames) {
            try {
                const res = await frame.evaluate(clickScript);
                if (res && res.ok) return res;
                if (res && res.reason) lastReason = res.reason;
            } catch {}
        }
        await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
    return { ok: false, reason: lastReason };
}

const DEEP_CLICK_HELPER = `
    const deepCollect = (root, out) => {
        const queue = [root];
        let guard = 0;
        while (queue.length && guard < 4000) {
            guard += 1;
            const node = queue.shift();
            if (!node) continue;
            try {
                if (node.querySelectorAll) {
                    for (const el of node.querySelectorAll('button, a, [role="button"], [aria-label], [mattooltip]')) out.push(el);
                    for (const el of node.querySelectorAll('*')) if (el.shadowRoot) queue.push(el.shadowRoot);
                }
            } catch {}
        }
        return out;
    };
    const labelOf = (el) => ((el.getAttribute && (el.getAttribute('aria-label') || el.getAttribute('mattooltip') || el.getAttribute('title'))) || '').trim();
    const textOf = (el) => ((el.textContent || '').trim());
`;

const CLOUD_SHELL_CLICK_SCRIPT = `(() => {
    ${DEEP_CLICK_HELPER}
    const nodes = deepCollect(document, []);
    const match = nodes.find((el) => /cloud\\s*shell/i.test(labelOf(el)) || /cloud\\s*shell/i.test(textOf(el)));
    if (!match) return { ok: false, reason: 'no_cloud_shell_button', seen: nodes.length };
    const clickable = (match.closest && match.closest('button, a, [role="button"]')) || match;
    if (typeof clickable.click !== 'function') return { ok: false, reason: 'no_cloud_shell_button' };
    clickable.click();
    return { ok: true, clicked: 'cloud-shell', label: labelOf(match) || textOf(match).slice(0, 40) };
})()`;

const CLOUD_SHELL_VERIFY_SCRIPT = `(() => {
    ${DEEP_CLICK_HELPER}
    const nodes = deepCollect(document, []);
    const match = nodes.find((el) => {
        const text = textOf(el);
        if (/^verify$/i.test(text)) return true;
        return /^verify$/i.test(labelOf(el));
    });
    if (!match) return { ok: false, reason: 'no_verify_button', seen: nodes.length };
    const clickable = (match.closest && match.closest('button, a, [role="button"]')) || match;
    if (clickable.disabled) return { ok: false, reason: 'verify_disabled' };
    clickable.click();
    return { ok: true, clicked: 'verify', label: labelOf(match) || textOf(match).slice(0, 40) };
})()`;

const DISMISS_MODAL_SCRIPT = `(() => {
    ${DEEP_CLICK_HELPER}
    const nodes = deepCollect(document, []);
    const match = nodes.find((el) => /^(dismiss|no thanks|got it|maybe later|关闭)$/i.test(textOf(el) || labelOf(el)));
    if (!match) return { ok: false, reason: 'no_dismiss' };
    const clickable = (match.closest && match.closest('button, a, [role="button"]')) || match;
    if (typeof clickable.click === 'function') { clickable.click(); return { ok: true }; }
    return { ok: false, reason: 'no_dismiss' };
})()`;

/**
 * Drive Cloud Console → Cloud Shell → Verify and return the QR challenge page Google opens.
 * That challenge is the only one whose `uplevelingstep/selection` redirect is not re-intercepted.
 */
export async function openCloudShellVerifyChallenge(session, { timeoutMs = 180000 } = {}) {
    const context = session?.pwContext;
    if (!context) throw new RpcError(409, '请先打开该环境的浏览器窗口后再执行二维码转短信');

    // Google's Verify prompt only exists inside Cloud Shell, and which entry URL renders it depends
    // on the account's project state: a console window with ?cloudshell=true, the web IDE URL, or
    // the editor route. Walk them and retry once — the prompt is timing sensitive.
    const entries = [
        'https://console.cloud.google.com/welcome/new?cloudshell=true',
        'https://shell.cloud.google.com/?show=ide%2Cterminal',
        'https://console.cloud.google.com/cloudshell/editor'
    ];
    const page = await context.newPage();
    const deadline = Date.now() + timeoutMs;
    let lastError = null;

    for (let round = 0; round < 2 && Date.now() < deadline; round += 1) {
        for (const url of entries) {
            if (Date.now() >= deadline) break;
            try {
                await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 45000 }).catch(() => {});
                await clickInAnyFrame(page, DISMISS_MODAL_SCRIPT, { totalMs: 5000, pollMs: 400 });
                await clickInAnyFrame(page, CLOUD_SHELL_CLICK_SCRIPT, { totalMs: 8000, pollMs: 400 });
                const qrPage = await advanceCloudShellUntilQr(context, page, Math.min(deadline, Date.now() + 45000));
                if (!qrPage) continue;
                const qrUrl = safePageHref(qrPage);
                // The Verify window is transient and can be closed by its opener: keep a stable tab.
                await new Promise((resolve) => setTimeout(resolve, 1200));
                if (qrPage.isClosed?.()) {
                    const stable = await context.newPage();
                    await stable.goto(qrUrl, { waitUntil: 'domcontentloaded', timeout: 45000 }).catch(() => {});
                    return { page: stable, url: safePageHref(stable) || qrUrl };
                }
                return { page: qrPage, url: qrUrl };
            } catch (err) {
                lastError = err;
            }
        }
    }

    const snapshot = await describePageForDiagnostics(page);
    // 403 on /cloudshell/setupsession (visible as a shell stuck on "Cloud Shell is loading...") means
    // the account has no usable GCP project, so Google never raises its Verify prompt. Say that
    // outright instead of leaving a generic timeout.
    const noProject =
        /Try Google Cloud with \$300|Try for free|Start your Free Trial|Cloud Shell is loading/i.test(snapshot);
    throw new RpcError(
        502,
        `Cloud Shell 未打开二维码验证页：${snapshot}${lastError ? `（最后一次错误：${String(lastError?.message || lastError).split('\n')[0]}）` : ''}` +
            (noProject
                ? '｜判定：该账号还没有可用的 GCP 项目，Cloud Shell 建不了 devshell（setupsession 403），Google 也就不会弹 Verify。先在 console.cloud.google.com 点一次「Try for free」开通试用项目（试用期不扣费），再重试。'
                : '') +
            '｜手动路径：本窗口打开 console.cloud.google.com → 右上角 >_ 打开 Cloud Shell → 面板里点 Continue/Verify，' +
            '弹出的二维码窗口就是干净挑战（continue 指向 uplevelingstep/selection，无第三方嵌套），在那窗口再点「转短信」即可。',
        'cloudshell_no_verify'
    );
}

async function downgradeGoogleQrForProfile(_state, { profileId } = {}) {
    const id = String(profileId || '').trim();
    if (!id) throw new RpcError(400, '缺少环境 ID');
    const session = activeLocalProcesses.get(id);
    if (!session?.pwContext) {
        throw new RpcError(409, '请先打开该环境的浏览器窗口后再执行二维码转短信');
    }
    const pages = session.pwContext.pages?.() || [];
    const googlePages = pages.filter((p) => {
        try {
            const u = new URL(p.url() || '');
            return u.hostname === 'accounts.google.com';
        } catch {
            return false;
        }
    });
    let qrPage =
        googlePages.find((p) => {
            try { return p.url().toLowerCase().includes('/qrcode'); } catch { return false; }
        }) ||
        googlePages[googlePages.length - 1] ||
        null;

    const hrefOf = (p) => {
        try { return String(p?.url() || ''); } catch { return ''; }
    };

    // 1) Try the challenge already on screen. The UA now actually reaches the wire, so a
    //    third-party challenge can succeed on its own — no Cloud Shell detour required.
    // 2) If Google bounces `uplevelingstep/selection` back to the QR page, re-acquire a canonical
    //    challenge through Cloud Console → Cloud Shell → Verify (upstream's stated precondition)
    //    and retry there.
    let qrUrl = null;

    const readQr = async (page, waitMs = 0) => {
        const deadline = Date.now() + waitMs;
        let hit = await extractGoogleQrUrlReadOnly(page);
        while (!hit && Date.now() < deadline) {
            await new Promise((resolve) => setTimeout(resolve, 700));
            hit = await extractGoogleQrUrlReadOnly(page);
        }
        return hit;
    };

    // A tab that already sits on the SMS form (`/challenge/iap` + idv_xdevice=1) must NOT run the
    // chain again: the challenge is single-use, and a second pass makes Google 500 the OAuth
    // `signin/continue` of an already spent `plt`.
    const existingHref = safePageHref(qrPage);
    if (qrPage && /\/challenge\/iap(?!\/qrcode)/i.test(existingHref) && existingHref.includes('idv_xdevice=1')) {
        return {
            ok: true,
            alreadyAtChallenge: true,
            landedUrl: existingHref,
            message: '当前标签页已经停在短信验证页，直接填号码提交即可（不要再点转短信，挑战只能用一次）。'
        };
    }

    const attempt = async (page, url, source) => {
        const prevDowngraded = Boolean(session.downgradedPages?.has(page));
        const markPageDowngraded = () => {
            try { session.downgradedPages?.add?.(page); } catch {}
        };
        const resetTemporaryHeaders = async (targetPage) => {
            try { await targetPage?.setExtraHTTPHeaders?.({}); } catch {}
        };
        // Phone-scanning leg must look like an iPhone. Isolate temporary extra headers and ALWAYS reset
        // them in finally so interactive user tabs never remain permanently stuck with mobile UA/Accept-Language.
        let keepMobileHeadersOnPage = false;
        let dedicatedConsentPage = null;
        try {
            await page
                .setExtraHTTPHeaders?.({ 'User-Agent': GOOGLE_VERIF_IPHONE_UA })
                .catch(() => {});
            const grant = await executeGoogleQrDowngradeInPage(page, url).catch((err) => ({
                ok: false,
                error: String(err?.message || err).split('\n')[0]
            }));
            if (!grant.ok) return { ok: false, stage: 'grant', source, error: grant.error || '降级请求失败' };

            const curHref = safePageHref(page);
            const target = QR_UA_RULES ? QR_UA_RULES.buildDowngradeRedirectUrl(curHref) : curHref;
            let navResponse = null;
            if (target && target !== curHref) {
                markPageDowngraded();
                await page
                    .setExtraHTTPHeaders?.({ 'User-Agent': GOOGLE_VERIF_IPAD_MINI_UA })
                    .catch(() => {});
                navResponse = await page
                    .goto(target, { waitUntil: 'domcontentloaded', timeout: 30000 })
                    .catch(() => null);
            }
            attachQrRpcLog(page, session);
            await new Promise((resolve) => setTimeout(resolve, 1200));
            const landed = safePageHref(page);
            const navStatus = navResponse ? navResponse.status() : null;
            const reachedSelection =
                /uplevelingstep|idvuplevelingui/i.test(landed) &&
                !/signin\/continue|challenge\/iap/i.test(landed) &&
                (navStatus === null || navStatus === 200);
            if (reachedSelection) {
                return { ok: true, stage: 'selection', source, grant, redirectUrl: target, landedUrl: landed };
            }

            // Fallback 1: the same IAP challenge without `/qrcode`, opened on an isolated dedicated tab
            // so the user's original interactive tab never gets permanent UA overrides or initScripts.
            try {
                const iap = new URL(curHref);
                iap.pathname = iap.pathname.replace(/\/qrcode\/?$/, '').replace('/qrcode', '');
                if (!iap.searchParams.has('cid')) iap.searchParams.set('cid', '1');
                iap.searchParams.set('authuser', '0');
                iap.searchParams.set('idv_xdevice', '1');
                markPageDowngraded();
                await page
                    .setExtraHTTPHeaders?.({ 'User-Agent': GOOGLE_VERIF_IPAD_MINI_UA })
                    .catch(() => {});
                await page.goto(iap.toString(), { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => {});
                await new Promise((resolve) => setTimeout(resolve, 1000));
                const iapLanded = safePageHref(page);
                if (/\/challenge\/iap(?!\/qrcode)/i.test(iapLanded)) {
                    keepMobileHeadersOnPage = true;
                    // Auto-clear temporary extra headers as soon as this tab navigates off /challenge/iap
                    // and detach this listener once cleared so repeated invocations never accumulate listeners.
                    const onIapFrameNav = (frame) => {
                        try {
                            if (frame !== page.mainFrame()) return;
                            const nextUrl = frame.url() || '';
                            if (shouldClearGoogleQrDowngradeForUrl(nextUrl) || !/\/challenge\/iap/i.test(nextUrl)) {
                                void page.setExtraHTTPHeaders?.({}).catch(() => {});
                                try { session.downgradedPages?.delete?.(page); } catch {}
                                page.off?.('framenavigated', onIapFrameNav);
                            }
                        } catch {}
                    };
                    page.on?.('framenavigated', onIapFrameNav);
                    return {
                        ok: true,
                        stage: 'iap-mobile',
                        source,
                        grant,
                        redirectUrl: target,
                        landedUrl: iapLanded,
                        consentUrl: grant.consentUrl
                    };
                }
            } catch {}

            // Fallback 2: isolate device-verification UI in a short-lived dedicated tab so the interactive
            // tab never receives permanent IPHONE_UA_SPOOF_INIT_SCRIPT or mobile headers.
            if (grant.consentUrl && typeof session.pwContext?.newPage === 'function') {
                dedicatedConsentPage = await session.pwContext.newPage();
                await dedicatedConsentPage
                    .setExtraHTTPHeaders?.({ 'User-Agent': GOOGLE_VERIF_IPHONE_UA })
                    .catch(() => {});
                await dedicatedConsentPage.addInitScript?.(IPHONE_UA_SPOOF_INIT_SCRIPT).catch(() => {});
                await dedicatedConsentPage.goto(grant.consentUrl, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => {});
                await new Promise((resolve) => setTimeout(resolve, 1000));
                const consentLanded = safePageHref(dedicatedConsentPage);
                const consentOk = /devicephoneverification\/(consent|begin|initiate)/i.test(consentLanded);
                if (!consentOk) {
                    try { await dedicatedConsentPage.setExtraHTTPHeaders?.({}); } catch {}
                    try { await dedicatedConsentPage.close(); } catch {}
                    dedicatedConsentPage = null;
                } else {
                    const consentPageRef = dedicatedConsentPage;
                    const onConsentFrameNav = (frame) => {
                        try {
                            if (frame !== consentPageRef.mainFrame()) return;
                            const nextUrl = frame.url() || '';
                            if (shouldClearGoogleQrDowngradeForUrl(nextUrl) || !/devicephoneverification/i.test(nextUrl)) {
                                void consentPageRef.setExtraHTTPHeaders?.({}).catch(() => {});
                                consentPageRef.off?.('framenavigated', onConsentFrameNav);
                            }
                        } catch {}
                    };
                    consentPageRef.on?.('framenavigated', onConsentFrameNav);
                }
                return {
                    ok: consentOk,
                    stage: consentOk ? 'device-ui' : 'bounced',
                    source,
                    grant,
                    redirectUrl: target,
                    landedUrl: consentLanded,
                    consentUrl: grant.consentUrl
                };
            }

            return { ok: false, stage: 'bounced', source, grant, redirectUrl: target, landedUrl: landed };
        } finally {
            if (!keepMobileHeadersOnPage) {
                await resetTemporaryHeaders(page);
                if (!prevDowngraded) {
                    try { session.downgradedPages?.delete?.(page); } catch {}
                }
            }
        }
    };

    if (!qrPage) {
        // Fail fast: the HUD gives this RPC 45s, and hunting for a challenge through Cloud Console
        // must never be the price of clicking 转短信 on a tab without a QR page.
        return {
            ...classifyQrOutcome({ stage: 'no_challenge' }),
            ok: false,
            code: 'no_qr_page',
            error: '当前标签页不是 Google 二维码验证页：先用客户端重新唤起二维码页，再点转短信'
        };
    }

    qrUrl = await readQr(qrPage);
    if (!qrUrl) {
        return { ok: false, code: 'qr_not_found', error: '未在当前页面识别到 Google 验证二维码' };
    }

    let outcome = await attempt(qrPage, qrUrl, 'current-tab');

    // Only a *bounced* redirect justifies the Cloud Shell detour: the challenge is spent, so a new
    // canonical one is the only way forward. Everything else returns immediately.
    if (!outcome.ok && outcome.stage === 'bounced') {
        try {
            const entry = await openCloudShellVerifyChallenge(session, { timeoutMs: 60000 });
            const entryQr = await readQr(entry.page, 12000);
            if (entryQr) {
                qrPage = entry.page;
                const second = await attempt(entry.page, entryQr, 'cloud-shell');
                if (second.ok) outcome = second;
            }
        } catch (err) {
            // Keep the reason: it is what tells the operator "this environment can never pass"
            // instead of leaving them to click again and again.
            const reason = String(err?.message || err).split('\n')[0];
            console.warn(`[Camoufox Studio] Cloud Shell entry failed: ${reason}`);
            outcome = {
                ...outcome,
                error: `${outcome.error || 'Google 把 uplevelingstep 打回了二维码页'}｜Cloud Shell：${reason}`
            };
        }
    }
    if (!outcome.ok) {
        return {
            ...classifyQrOutcome(outcome),
            ok: false,
            code: outcome.stage === 'bounced' ? 'redirect_bounced' : 'page_failed',
            error:
                outcome.stage === 'bounced'
                    ? `Google 把 uplevelingstep 打回了二维码页，继续在那页提交只会得到旧表单报错。着陆：${outcome.landedUrl}`
                    : outcome.error || '降级请求失败',
            stage: outcome.stage,
            landedUrl: outcome.landedUrl || null
        };
    }

    const uaDiagnostic = await readDowngradeUaDiagnostic(qrPage);
    return {
        ...classifyQrOutcome(outcome),
        ok: true,
        rid: outcome.grant?.rid,
        tl: outcome.grant?.tl,
        redirectUrl: outcome.redirectUrl,
        landedUrl: outcome.landedUrl,
        proxied: Boolean(resolveSessionProxyOption(session)),
        ua: uaDiagnostic?.userAgent || null,
        uaSpoofed: uaDiagnostic ? uaDiagnostic.spoofed : null,
        challengeSource: outcome.source
    };
}

const CLOUD_BLOCKED_ABOUT_PREFIXES = Object.freeze([
    'about:config',
    'about:debugging',
    'about:profiles',
    'about:support',
    'about:addons',
    'about:preferences',
    'about:networking',
    'about:memory',
    'about:telemetry',
    'about:processes',
    'about:logging',
    'about:cache',
    'about:studies',
    'about:policies',
    'about:certificate'
]);

function isCloudBlockedNavigationUrl(rawUrl, allowedFiles = new Set()) {
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) return false;
    const lower = trimmed.toLowerCase();
    for (const prefix of CLOUD_BLOCKED_ABOUT_PREFIXES) {
        if (lower === prefix || lower.startsWith(`${prefix}?`) || lower.startsWith(`${prefix}#`) || lower.startsWith(`${prefix}/`)) {
            return true;
        }
    }
    if (lower.startsWith('file:')) {
        if (allowedFiles.has(trimmed)) return false;
        for (const allowed of allowedFiles) {
            if (trimmed.startsWith(`${allowed}#`) || trimmed.startsWith(`${allowed}?`)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

function getCloudProtectedPorts({ boundPort = getBoundServerPort(), env = process.env } = {}) {
    const cloudGatewayPort = Number.parseInt(String(env?.CLOUD_PORT || '8443'), 10);
    const ports = [5274];
    if (Number.isInteger(boundPort) && boundPort > 0 && boundPort <= 65535) ports.push(boundPort);
    if (Number.isInteger(PORT) && PORT > 0 && PORT <= 65535) ports.push(PORT);
    if (Number.isInteger(cloudGatewayPort) && cloudGatewayPort > 0 && cloudGatewayPort <= 65535) ports.push(cloudGatewayPort);
    for (let i = 0; i < 160; i += 1) {
        ports.push(5940 + i);
    }
    return [...new Set(ports)];
}

export async function attachStandardStudioContextHooks(pwContext, {
    profileId,
    geoLocale = null,
    trafficRecorder = null,
    allowedPorts = [],
    protectedPorts = [],
    getProtectedPorts = null,
    allowSameOriginLocalDev = false,
    allowInteractiveLoopbackNavigation = false,
    allowedFileUrls = [],
    blocklists = [],
    qrHelperEnabled = false,
    downgradedPages = null,
    onBlockedAttempt = null,
    enableRouteInterception = true,
    cloudMode = CLOUD_MODE
} = {}) {
    const effectiveDowngradedPages = downgradedPages || new WeakSet();
    const allowedFiles = new Set((allowedFileUrls || []).filter(Boolean));
    const fallbackSafeUrl = Array.from(allowedFiles)[0] || 'about:blank';
    const wireCloudNavigationLockdown = (page) => {
        if (!cloudMode || !page || typeof page.on !== 'function') return;
        const enforceUrl = (rawUrl) => {
            if (!isCloudBlockedNavigationUrl(rawUrl, allowedFiles)) return;
            onBlockedAttempt?.({
                type: 'cloud-ui-lockdown',
                profileId,
                url: rawUrl,
                reason: 'Blocked sensitive internal browser URL in cloud mode'
            });
            try {
                const pages = pwContext.pages?.() || [];
                if (pages.length > 1 && typeof page.close === 'function') {
                    void page.close().catch(() => {});
                } else if (typeof page.goto === 'function') {
                    void page.goto(fallbackSafeUrl, { waitUntil: 'domcontentloaded' }).catch(() => {});
                }
            } catch {
                // ignore page lockdown navigation error
            }
        };
        try {
            enforceUrl(page.url?.() || '');
            page.on('framenavigated', (frame) => {
                try {
                    if (frame === page.mainFrame?.()) {
                        enforceUrl(frame.url?.() || '');
                    }
                } catch {}
            });
        } catch {}
    };
    try {
        for (const p of pwContext.pages?.() || []) {
            wireQrDowngradePageLifecycle(p, effectiveDowngradedPages);
            wireCloudNavigationLockdown(p);
        }
        pwContext.on?.('page', (newPage) => {
            wireQrDowngradePageLifecycle(newPage, effectiveDowngradedPages);
            wireCloudNavigationLockdown(newPage);
        });
    } catch {}

    // Playwright Firefox's Juggler sends Browser.setCacheDisabled({ cacheDisabled: true }) whenever
    // requestInterceptors.length > 0 (even for targeted non-matching route regexes). Only register
    // pwContext.route(...) when route interception is explicitly enabled (direct no-proxy profiles,
    // blocklists, qrHelperEnabled, cloud mode, or explicit opt-in).
    if (enableRouteInterception || cloudMode) {
        await attachNetworkOnlySecurityGuard(pwContext, {
            profileId,
            geoLocale,
            trafficRecorder,
            allowedPorts: cloudMode ? [] : allowedPorts,
            protectedPorts,
            getProtectedPorts,
            allowSameOriginLocalDev: cloudMode ? false : allowSameOriginLocalDev,
            allowInteractiveLoopbackNavigation: cloudMode ? false : allowInteractiveLoopbackNavigation,
            allowedFileUrls,
            blocklists,
            qrHelperEnabled,
            downgradedPages: effectiveDowngradedPages,
            onBlockedAttempt,
            cloudMode
        });
    }

    if (trafficRecorder) {
        await trafficRecorder.attachContext(pwContext);
    }

    return { downgradedPages: effectiveDowngradedPages, routeInterceptionEnabled: Boolean(enableRouteInterception || cloudMode) };
}





async function attachNetworkOnlySecurityGuard(pwContext, {
    profileId,
    geoLocale = null,
    trafficRecorder = null,
    allowedPorts = [],
    protectedPorts = [],
    getProtectedPorts = null,
    allowSameOriginLocalDev = false,
    allowInteractiveLoopbackNavigation = false,
    allowedFileUrls = [],
    blocklists = [],
    qrHelperEnabled = false,
    downgradedPages = null,
    onBlockedAttempt = null,
    cloudMode = CLOUD_MODE
} = {}) {
    const allowedFiles = new Set((allowedFileUrls || []).filter(Boolean));
    const allowedFileList = Array.from(allowedFiles);
    const staticProtectedPorts = (protectedPorts || []).map(Number).filter((p) => Number.isInteger(p) && p > 0);
    const resolveDynamicProtectedPortSet = () => {
        const set = new Set(staticProtectedPorts);
        if (typeof getProtectedPorts === 'function') {
            try {
                const dyn = getProtectedPorts();
                if (Array.isArray(dyn)) {
                    for (const p of dyn) {
                        const n = Number(p);
                        if (Number.isInteger(n) && n > 0) set.add(n);
                    }
                }
            } catch {}
        }
        return set;
    };
    const authorizedOAuthPorts = new Map();
    const crossSitePopupPages = new WeakSet();
    const portSweepState = { windowStartMs: Date.now(), ports: new Set() };
    const normalizedBlockPatterns = (Array.isArray(blocklists) ? blocklists : [])
        .map((entry) => String(entry || '').trim().toLowerCase())
        .filter(Boolean);

    const isTrustedLocalPageUrl = (pageUrl) => {
        if (!pageUrl) return true;
        if (allowedFiles.has(pageUrl) || /^about:(?:blank|newtab|home)$/i.test(pageUrl) || /^moz-extension:/i.test(pageUrl)) {
            return true;
        }
        try {
            return isLoopbackHostOnly(new URL(pageUrl).hostname);
        } catch {
            return false;
        }
    };
    const wirePagePopupGuard = (p) => {
        try {
            p.on('popup', (popup) => {
                try {
                    const openerUrl = p.url?.() || '';
                    if (!isTrustedLocalPageUrl(openerUrl)) {
                        crossSitePopupPages.add(popup);
                    }
                    wirePagePopupGuard(popup);
                } catch {}
            });
        } catch {}
    };
    try {
        for (const existingPage of pwContext.pages?.() || []) {
            wirePagePopupGuard(existingPage);
        }
        pwContext.on?.('page', (newPage) => wirePagePopupGuard(newPage));
    } catch {}

    await pwContext.route('**/*', async (route) => {
        const req = route.request();
        const url = req.url();
        const resourceType = req.resourceType?.() || '';
        const isMainFrameDoc = isRequestMainFrameDocument(req);
        const currentProtectedPorts = resolveDynamicProtectedPortSet();
        recordOAuthRedirectLoopbackPorts(req, url, authorizedOAuthPorts, currentProtectedPorts, crossSitePopupPages);
        if (allowedFiles.has(url) || (allowedFileList.length > 0 && allowedFileList.some((f) => url.startsWith(`${f}#`) || url.startsWith(`${f}?`)))) {
            await route.continue();
            return;
        }
        if (cloudMode && isCloudBlockedNavigationUrl(url, allowedFiles)) {
            const blockedPayload = {
                type: 'cloud-ui-lockdown',
                profileId,
                url,
                reason: 'Blocked sensitive internal browser URL or file:// access in cloud mode'
            };
            if (trafficRecorder?.markSecurityBlockedRequest) {
                try { trafficRecorder.markSecurityBlockedRequest(req, blockedPayload); } catch {}
            } else {
                onBlockedAttempt?.(blockedPayload);
            }
            await route.abort('connectionrefused');
            return;
        }
        const schemeCheck = evaluateInternalSchemeAccess(url);
        if (schemeCheck.shouldBlock) {
            const blockedPayload = {
                type: 'internal-scheme',
                profileId,
                url,
                matchedScheme: schemeCheck.matchedScheme,
                reason: schemeCheck.reason
            };
            if (trafficRecorder?.markSecurityBlockedRequest) {
                try { trafficRecorder.markSecurityBlockedRequest(req, blockedPayload); } catch {}
            } else {
                onBlockedAttempt?.(blockedPayload);
            }
            await route.abort('connectionrefused');
            return;
        }
        let initiatorUrl = null;
        try {
            initiatorUrl = req.frame()?.url?.() || null;
        } catch {}
        const portCheck = evaluatePortScanRequest(url, {
            enabled: true,
            allowedPorts,
            allowSameOriginLocalDev,
            initiatorUrl
        });
        if (
            portCheck.shouldBlock &&
            !(allowInteractiveLoopbackNavigation && isAllowedInteractiveLoopbackRequest(req, url, {
                initiatorUrl,
                protectedPorts: currentProtectedPorts,
                allowedFiles,
                authorizedOAuthPorts,
                crossSitePopupPages,
                portSweepState
            }))
        ) {
            const blockedPayload = {
                type: 'local-port-scan',
                profileId,
                url,
                host: portCheck.host,
                port: portCheck.port,
                scope: portCheck.scope,
                service: portCheck.service,
                category: portCheck.category,
                severity: portCheck.severity,
                initiatorUrl,
                reason: portCheck.reason
            };
            if (trafficRecorder?.markSecurityBlockedRequest) {
                try { trafficRecorder.markSecurityBlockedRequest(req, blockedPayload); } catch {}
            } else {
                onBlockedAttempt?.(blockedPayload);
            }
            // Emulate normal closed TCP socket rather than NS_ERROR_CONTENT_BLOCKED ('accessdenied')
            await route.abort('connectionrefused');
            return;
        }
        if (normalizedBlockPatterns.length > 0 && !isMainFrameDoc) {
            const lowerUrl = url.toLowerCase();
            if (normalizedBlockPatterns.some((pat) => lowerUrl.includes(pat))) {
                const reqHdrs = req.headers();
                const preRouteSignals = extractPreRouteLeakSignals(url, req.postDataBuffer(), reqHdrs);
                trafficRecorder?.annotateRouteMutation?.(req, {
                    effectiveUrl: url,
                    sanitized: true,
                    locallyFulfilled: true,
                    routeKind: 'blocklist',
                    ...(preRouteSignals.hasSignals ? { preRouteSignals } : {})
                });
                const sanitized = buildSanitizedTelemetryFulfillment(
                    url,
                    resourceType,
                    reqHdrs.origin || '',
                    reqHdrs.referer || '',
                    reqHdrs
                );
                await route.fulfill(sanitized);
                return;
            }
        }
        let reqPage = null;
        try {
            reqPage = req.frame()?.page?.() || null;
        } catch {}
        if (isMainFrameDoc && reqPage && downgradedPages && shouldClearGoogleQrDowngradeForUrl(url)) {
            try { downgradedPages.delete(reqPage); } catch {}
        }
        const isDowngradedPage = Boolean(
            reqPage && downgradedPages && typeof downgradedPages.has === 'function' && downgradedPages.has(reqPage)
        );
        const allowGoogleUaSpoof = Boolean(qrHelperEnabled || isDowngradedPage);

        if (!isMainFrameDoc) {
            const telemetryMatch = classifyTelemetryEndpoint(url);
            if (telemetryMatch) {
                await handleSanitizedTelemetryRoute(route, req, telemetryMatch, {
                    profileId,
                    geoLocale,
                    trafficRecorder,
                    initiatorUrl,
                    allowGoogleUaSpoof
                });
                return;
            }
        }

        const googleSpoofUa = allowGoogleUaSpoof
            ? getGoogleVerificationSpoofUa(url, req.headers(), initiatorUrl, { isDowngradedTab: isDowngradedPage })
            : null;
        if (googleSpoofUa) {
            const reqHdrs = { ...req.headers() };
            // 剥离可能泄露桌面端特征的 Client Hints
            for (const key of Object.keys(reqHdrs)) {
                const lk = key.toLowerCase();
                if (lk === 'user-agent' || lk.startsWith('sec-ch-ua')) {
                    delete reqHdrs[key];
                }
            }
            reqHdrs['user-agent'] = googleSpoofUa;

            let preRouteSignals = null;
            if (trafficRecorder?.annotateRouteMutation && req.method() === 'POST') {
                try {
                    const extracted = extractPreRouteLeakSignals(url, req.postDataBuffer(), req.headers());
                    if (extracted?.hasSignals) preRouteSignals = extracted;
                } catch {}
            }

            trafficRecorder?.annotateRouteMutation?.(req, {
                effectiveUrl: url,
                sanitized: false,
                locallyFulfilled: false,
                routeKind: 'google-verification-ua-spoof',
                ...(preRouteSignals ? { preRouteSignals } : {})
            });

            await route.continue({ headers: reqHdrs });
            return;
        }

        if (trafficRecorder?.annotateRouteMutation && req.method() === 'POST') {
            try {
                const preRouteSignals = extractPreRouteLeakSignals(url, req.postDataBuffer(), req.headers());
                if (preRouteSignals.hasSignals) {
                    trafficRecorder.annotateRouteMutation(req, {
                        effectiveUrl: url,
                        sanitized: false,
                        locallyFulfilled: false,
                        routeKind: 'passthrough',
                        preRouteSignals
                    });
                }
            } catch {}
        }
        await route.continue();
    });
}
let cachedHostMacLocaleHints = null;

function getHostMacLocaleHints() {
    if (cachedHostMacLocaleHints) return cachedHostMacLocaleHints;
    const exactLocales = new Set();
    const primaryFamilies = new Set();
    const addTag = (raw) => {
        const norm = String(raw || '')
            .trim()
            .replace(/^["']|["']$/g, '')
            .replace(/@.*$/, '')
            .replace(/_/g, '-')
            .toLowerCase();
        if (!norm || norm === 'c' || norm === 'posix') return;
        exactLocales.add(norm);
        const parts = norm.split('-').filter(Boolean);
        if (parts.length > 0) primaryFamilies.add(parts[0]);
        if (parts.length >= 3 && (parts[1] === 'hans' || parts[1] === 'hant')) {
            exactLocales.add(`${parts[0]}-${parts[2]}`);
        }
    };
    if (process.platform === 'darwin') {
        try {
            const loc = execFileSync('defaults', ['read', '-g', 'AppleLocale'], {
                encoding: 'utf8',
                timeout: 1500,
                stdio: ['ignore', 'pipe', 'ignore']
            });
            addTag(loc);
        } catch {}
        try {
            const langsRaw = execFileSync('defaults', ['read', '-g', 'AppleLanguages'], {
                encoding: 'utf8',
                timeout: 1500,
                stdio: ['ignore', 'pipe', 'ignore']
            });
            const firstMatch = langsRaw.match(/["']?([A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,4})*)["']?\s*,/);
            if (firstMatch?.[1]) addTag(firstMatch[1]);
        } catch {}
    }
    if (exactLocales.size === 0) {
        try {
            addTag(Intl.DateTimeFormat().resolvedOptions().locale);
        } catch {}
    }
    cachedHostMacLocaleHints = {
        exactLocales,
        primaryFamilies
    };
    return cachedHostMacLocaleHints;
}

function normalizeVoiceNameKey(rawName) {
    return String(rawName || '')
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .trim()
        .toLowerCase();
}

const MACOS_CANONICAL_DEFAULT_VOICES = Object.freeze({
    'en-us': 'samantha',
    'en-gb': 'daniel',
    'en-au': 'karen',
    'en-in': 'rishi',
    'en-ie': 'moira',
    'en-za': 'tessa',
    'zh-cn': 'tingting',
    'zh-tw': 'meijia',
    'zh-hk': 'sinji',
    'ja-jp': 'kyoko',
    'ko-kr': 'yuna',
    'de-de': 'anna',
    'fr-fr': 'thomas',
    'fr-ca': 'amelie',
    'es-es': 'monica',
    'es-mx': 'paulina',
    'it-it': 'alice',
    'pt-br': 'luciana',
    'pt-pt': 'joana',
    'ru-ru': 'milena',
    'nl-nl': 'xander',
    'pl-pl': 'zosia',
    'tr-tr': 'yelda',
    'vi-vn': 'linh',
    'th-th': 'kanya',
    'ar-001': 'majed',
    'ar-sa': 'majed',
    'ar-ae': 'majed',
    'ar-eg': 'majed',
    'hi-in': 'lekha',
    'id-id': 'damayanti'
});

const MACOS_VOICE_NAME_ALIASES = Object.freeze({
    majed: ['majed', 'maged']
});

function matchesCanonicalVoiceName(voiceName, canonicalKey) {
    if (!canonicalKey) return false;
    const norm = normalizeVoiceNameKey(voiceName);
    const aliases = MACOS_VOICE_NAME_ALIASES[canonicalKey] || [canonicalKey];
    return aliases.includes(norm);
}

function normalizeNonMacSpeechVoices(rawVoices) {
    if (!Array.isArray(rawVoices) || rawVoices.length === 0) return rawVoices;
    return rawVoices.map((v) => ({
        ...v,
        isDefault: false
    }));
}

function ensureSingleDefaultSpeechVoice(rawVoices, geoLocale, { targetOs = 'windows' } = {}) {
    if (!Array.isArray(rawVoices) || rawVoices.length === 0) return rawVoices;
    const normOs = String(targetOs || '').trim().toLowerCase();
    // Stock Windows (SapiService) and Linux (SpeechDispatcherService) Firefox expose 0 default=true voices.
    // Never force isDefault: true (or an unrelated en-US default for locales like km-KH) on Windows/Linux.
    if (normOs === 'windows' || normOs === 'win' || normOs === 'linux' || normOs === 'lin') {
        return normalizeNonMacSpeechVoices(rawVoices);
    }
    const targetPrimary = String(geoLocale?.primaryLang || 'en-US').trim().replace(/_/g, '-').toLowerCase();
    const targetPrimaryFamily = targetPrimary.split('-')[0] || 'en';
    let defaultIdx = rawVoices.findIndex(
        (v) => v?.isDefault && String(v?.lang || '').trim().replace(/_/g, '-').toLowerCase() === targetPrimary
    );
    if (defaultIdx < 0) {
        defaultIdx = rawVoices.findIndex(
            (v) => String(v?.lang || '').trim().replace(/_/g, '-').toLowerCase() === targetPrimary
        );
    }
    if (defaultIdx < 0) {
        defaultIdx = rawVoices.findIndex(
            (v) => String(v?.lang || '').trim().replace(/_/g, '-').toLowerCase().split('-')[0] === targetPrimaryFamily
        );
    }
    if (defaultIdx < 0) {
        defaultIdx = rawVoices.findIndex(
            (v) => String(v?.lang || '').trim().replace(/_/g, '-').toLowerCase() === 'en-us'
        );
    }
    if (defaultIdx < 0) {
        defaultIdx = rawVoices.findIndex((v) => v?.isDefault);
    }
    if (defaultIdx < 0) defaultIdx = 0;
    return rawVoices.map((v, idx) => ({
        ...v,
        isDefault: idx === defaultIdx
    }));
}

function sanitizeMacOsSpeechVoices(rawVoices, geoLocale) {
    if (!Array.isArray(rawVoices) || rawVoices.length === 0) return rawVoices;
    const targetPrimary = String(geoLocale?.primaryLang || 'en-US').trim().replace(/_/g, '-').toLowerCase();
    const targetPrimaryFamily = targetPrimary.split('-')[0] || 'en';
    const hostHints = getHostMacLocaleHints();

    // Camoufox's macOS OSXSpeechSynthesizer promotes any voice matching the live host macOS
    // default voice (e.g. Tingting on a zh_CN Mac) to default=true even when CAMOU_CONFIG
    // sets isDefault:false. Filter out host-locale Apple compact/default voices whenever the
    // host locale differs from the profile's target primary locale so strictly one target-locale
    // voice ever reports default=true.
    const filtered = rawVoices.filter((v) => {
        if (!v || typeof v !== 'object') return false;
        if (process.platform !== 'darwin') return true;
        const vLang = String(v.lang || '').trim().replace(/_/g, '-').toLowerCase();
        const vFamily = vLang.split('-')[0];
        const vName = normalizeVoiceNameKey(v.name);
        const vUri = String(v.voiceUri || v.voiceURI || '').trim().toLowerCase();
        const isAppleSystemDefaultCandidate =
            vUri.includes('com.apple.voice.compact.') ||
            vUri.includes('com.apple.speech.synthesis.voice.');
        if (!isAppleSystemDefaultCandidate) return true;

        const matchesHostExact = Boolean(vLang && hostHints.exactLocales.has(vLang));
        const matchesHostFamily = Boolean(vFamily && hostHints.primaryFamilies.has(vFamily));
        const matchesTargetExact = vLang === targetPrimary;
        const matchesTargetFamily = vFamily === targetPrimaryFamily;

        if (matchesHostExact && !matchesTargetExact) return false;
        if (matchesHostFamily && !matchesTargetFamily) return false;
        // Belt-and-suspenders: if host locale family matches a canonical macOS default voice name
        // whose locale differs from target primary locale, drop it.
        if (vLang && matchesCanonicalVoiceName(vName, MACOS_CANONICAL_DEFAULT_VOICES[vLang]) && matchesHostFamily && !matchesTargetExact) {
            return false;
        }
        return true;
    });

    const list = filtered.length > 0 ? filtered : rawVoices;
    const preferredVoiceName = MACOS_CANONICAL_DEFAULT_VOICES[targetPrimary]
        || (targetPrimaryFamily === 'ar' ? 'majed' : null);
    let defaultIdx = -1;
    if (preferredVoiceName) {
        defaultIdx = list.findIndex((v) => {
            const vl = String(v?.lang || '').trim().replace(/_/g, '-').toLowerCase();
            return matchesCanonicalVoiceName(v?.name, preferredVoiceName) &&
                (vl === targetPrimary || vl.split('-')[0] === targetPrimaryFamily);
        });
    }
    if (defaultIdx < 0) {
        defaultIdx = list.findIndex(
            (v) => v?.isDefault && String(v?.lang || '').trim().replace(/_/g, '-').toLowerCase() === targetPrimary
        );
    }
    if (defaultIdx < 0) {
        defaultIdx = list.findIndex(
            (v) => String(v?.lang || '').trim().replace(/_/g, '-').toLowerCase() === targetPrimary
        );
    }
    if (defaultIdx < 0) {
        defaultIdx = list.findIndex(
            (v) => String(v?.lang || '').trim().replace(/_/g, '-').toLowerCase().split('-')[0] === targetPrimaryFamily
        );
    }
    // When targetPrimary has no native macOS voice (e.g. km-KH), fall back to canonical en-US "Samantha"
    // rather than index 0 (alphabetically first novelty voice like "Albert").
    if (defaultIdx < 0) {
        defaultIdx = list.findIndex((v) => {
            const vl = String(v?.lang || '').trim().replace(/_/g, '-').toLowerCase();
            return normalizeVoiceNameKey(v?.name) === 'samantha' && vl === 'en-us';
        });
    }
    if (defaultIdx < 0) {
        defaultIdx = list.findIndex((v) => normalizeVoiceNameKey(v?.name) === 'samantha');
    }
    if (defaultIdx < 0) defaultIdx = 0;

    return list.map((v, idx) => ({
        ...v,
        isDefault: idx === defaultIdx
    }));
}

let cachedHostAppleSiliconInfo = undefined;
function getHostAppleSiliconInfo() {
    if (cachedHostAppleSiliconInfo !== undefined) return cachedHostAppleSiliconInfo;
    if (process.platform !== 'darwin' || process.arch !== 'arm64') {
        cachedHostAppleSiliconInfo = { gen: null, tier: null, brand: '' };
        return cachedHostAppleSiliconInfo;
    }
    try {
        const brand = String(execFileSync('/usr/sbin/sysctl', ['-n', 'machdep.cpu.brand_string'], {
            encoding: 'utf8',
            timeout: 1500,
            stdio: ['ignore', 'pipe', 'ignore']
        }) || '').trim();
        const m = brand.match(/\bApple\s+M(\d+)(?:\s+(Pro|Max|Ultra))?\b/i);
        cachedHostAppleSiliconInfo = {
            gen: m ? Number.parseInt(m[1], 10) : null,
            tier: m ? String(m[2] || 'base').toLowerCase() : null,
            brand
        };
    } catch {
        cachedHostAppleSiliconInfo = { gen: null, tier: null, brand: '' };
    }
    return cachedHostAppleSiliconInfo;
}

function getHostAppleSiliconGeneration() {
    return getHostAppleSiliconInfo().gen;
}

function parseAppleSiliconChipSpec(text) {
    const m = String(text || '').match(/\bApple\s+M(\d+)(?:\s+(Pro|Max|Ultra))?\b/i);
    if (!m) return { gen: null, tier: null };
    return {
        gen: Number.parseInt(m[1], 10),
        tier: String(m[2] || 'base').toLowerCase()
    };
}

function resolveHostWebgpuBlacklistPolicy({
    preset,
    effectiveGpuPreset = null,
    effectiveGpuRenderer = '',
    webgpuMode = 'auto',
    canvasNoiseActive = false,
    cloudMode = false,
    headless = false,
    hostPlatform = process.platform,
    hostAppleInfo = null
} = {}) {
    const effectivePreset = effectiveGpuPreset || preset;
    const targetOs = preset?.os || 'macos';
    const rendererStr = String(effectiveGpuRenderer || effectivePreset?.webgl?.unmaskedRenderer || '');
    const isAppleSiliconTarget = targetOs === 'macos' && /^Apple\s+M\d/i.test(rendererStr);
    const webgpuShouldEnable = webgpuMode === 'disabled'
        ? false
        : (targetOs === 'windows' || isAppleSiliconTarget);

    // Block WebGPU in headless, cloudMode, Linux server hosts (prevents llvmpipe/server GPU leak),
    // or whenever canvas noise / cross-OS isolation is active.
    if (!webgpuShouldEnable || canvasNoiseActive || cloudMode || headless || hostPlatform === 'linux') {
        return { webgpuShouldEnable, webgpuBlacklistCode: 4 };
    }

    if (isAppleSiliconTarget) {
        if (hostPlatform !== 'darwin') {
            return { webgpuShouldEnable, webgpuBlacklistCode: 4 };
        }
        const hostApple = hostAppleInfo || getHostAppleSiliconInfo();
        const targetApple = parseAppleSiliconChipSpec(
            `${effectivePreset?.gpuModel || ''} ${effectivePreset?.cpuModel || ''} ${rendererStr}`
        );
        // Require exact Apple Silicon generation AND tier match (e.g. M1 host -> M1 preset = 1,
        // M2 host -> M2 preset = 1, M4 Max host -> M3 Air 8c preset = 4, M1/M2 vs M3+ = 4).
        const exactChipMatch = Boolean(
            Number.isInteger(hostApple?.gen) &&
            Number.isInteger(targetApple.gen) &&
            hostApple.gen === targetApple.gen &&
            hostApple.tier === targetApple.tier
        );
        return {
            webgpuShouldEnable,
            webgpuBlacklistCode: exactChipMatch ? 1 : 4
        };
    }

    if (targetOs === 'windows') {
        // Cross-OS (macOS/Linux hosting a Windows preset) must ALWAYS block WebGPU (4).
        // On a native Windows host, allow WebGPU (1) when not in software/noise mode.
        return {
            webgpuShouldEnable,
            webgpuBlacklistCode: hostPlatform === 'win32' ? 1 : 4
        };
    }

    return { webgpuShouldEnable: false, webgpuBlacklistCode: 4 };
}

function resolveStudioCanvasNoise({
    targetOs,
    webglDonor = null,
    cloudMode = false,
    headless = false,
    explicitCanvasMode = undefined,
    hostPlatform = process.platform,
    hostCpuModel = undefined
} = {}) {
    const resolvedExplicit = explicitCanvasMode !== undefined
        ? explicitCanvasMode
        : (process.env.CAMOUFOX_CANVAS_NOISE === 'true'
            ? true
            : process.env.CAMOUFOX_CANVAS_NOISE === 'false'
                ? false
                : undefined);
    const builderDecision = resolveDefaultCanvasNoise({
        targetOs,
        hostPlatform,
        hostCpuModel: hostCpuModel !== undefined ? hostCpuModel : (hostPlatform === process.platform ? String(os.cpus()?.[0]?.model || '') : ''),
        webglDonor,
        cloudMode: Boolean(cloudMode),
        headless: Boolean(headless),
        explicitCanvasMode: resolvedExplicit
    });
    if (resolvedExplicit !== undefined) {
        return Boolean(builderDecision);
    }
    // Option A + tp5 headless/server hardening: headless, cloudMode, and Linux servers (llvmpipe/Xvfb)
    // always default canvas_noise to true unless explicitly overridden to 'real'/false.
    if (headless || cloudMode || hostPlatform === 'linux') {
        return true;
    }
    return Boolean(builderDecision);
}

function buildCoherentStudioMediaDevices(seedKey, targetOs, { deviceModel = '', category = '', includeLabels = true } = {}) {
    const baseDevices = createCoherentMediaDevices(String(seedKey || 'default-profile'), targetOs, {
        deviceModel,
        includeLabels
    });
    const modelStr = String(deviceModel || '');
    const catStr = String(category || '').toLowerCase();
    const isHeadlessMacDesktop = targetOs === 'macos' && /\bMac\s+(?:mini|Studio|Pro)\b/i.test(modelStr);
    const isLaptopModel = /\b(?:MacBook|Laptop|ThinkPad|XPS|Surface|ZenBook|IdeaPad|Spectre|Envy|EliteBook|ProBook|Blade|ROG\s+Zephyrus|Framework|Gram|Inspiron|VivoBook|Swift|Latitude|Yoga|Pavilion|MateBook|Aero)\b/i.test(modelStr);
    const isDesktopTower = !isLaptopModel && (
        catStr === 'desktop' ||
        catStr === 'workstation' ||
        /\b(?:Desktop|Tower|Workstation|OptiPlex|ThinkCentre|Precision|Custom\s+PC|Gaming\s+PC|Mini\s+PC)\b/i.test(modelStr)
    );

    if (isHeadlessMacDesktop) {
        // Mac mini / Mac Studio / Mac Pro do not ship with a Studio Display camera/microphone by default.
        const speakerLabel = /\bMac\s+Studio\b/i.test(modelStr)
            ? 'Mac Studio Speakers'
            : /\bMac\s+mini\b/i.test(modelStr)
                ? 'Mac mini Speakers'
                : 'Built-in Output';
        const audioGroupId = crypto.createHash('sha256').update(`${seedKey}:mac-desktop-audio`).digest('hex').slice(0, 32);
        return [
            {
                kind: 'audiooutput',
                label: includeLabels ? speakerLabel : '',
                hardwareLabel: speakerLabel,
                deviceId: crypto.createHash('sha256').update(`${seedKey}:audiooutput:0`).digest('hex').slice(0, 32),
                groupId: audioGroupId
            }
        ];
    }

    if (isDesktopTower && (targetOs === 'windows' || targetOs === 'linux')) {
        // Desktop towers must not expose laptop integrated webcams or laptop smart-sound microphone arrays.
        return baseDevices
            .filter((d) => {
                if (d.kind !== 'videoinput') return true;
                const lbl = String(d.hardwareLabel || d.label || '');
                return !/Integrated|Laptop|HD User Facing|TrueVision|FaceTime/i.test(lbl);
            })
            .map((d) => {
                if (targetOs === 'windows' && d.kind === 'audioinput') {
                    const lbl = String(d.hardwareLabel || d.label || '');
                    if (/Microphone Array|Intel.*Smart Sound/i.test(lbl)) {
                        const desktopMic = 'Microphone (Realtek(R) Audio)';
                        return { ...d, label: includeLabels ? desktopMic : '', hardwareLabel: desktopMic };
                    }
                }
                if (targetOs === 'windows' && d.kind === 'audiooutput') {
                    const lbl = String(d.hardwareLabel || d.label || '');
                    if (/Speaker\/Headphone/i.test(lbl)) {
                        const desktopSpk = 'Speakers (Realtek(R) Audio)';
                        return { ...d, label: includeLabels ? desktopSpk : '', hardwareLabel: desktopSpk };
                    }
                }
                if (targetOs === 'linux' && (d.kind === 'audioinput' || d.kind === 'audiooutput')) {
                    const desktopAudio = 'Built-in Audio Analog Stereo';
                    return { ...d, label: includeLabels ? desktopAudio : '', hardwareLabel: desktopAudio };
                }
                return d;
            });
    }

    return baseDevices;
}

async function buildCamoufoxLaunchBundle({
    profile,
    preset,
    proxy,
    relay,
    executablePath,
    browserMajor,
    browserKind,
    geoLocale,
    headless = false,
    homepageUrl = null,
    profileTmpDir = null,
    display = null,
    cloudMode = CLOUD_MODE,
    isPinnedRelay = false
}) {
    const major = browserMajor || String(getInstalledCamoufoxMajorVersion(executablePath));
    const uaByOs = {
        macos: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:${major}.0) Gecko/20100101 Firefox/${major}.0`,
        windows: `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:${major}.0) Gecko/20100101 Firefox/${major}.0`,
        linux: `Mozilla/5.0 (X11; Linux x86_64; rv:${major}.0) Gecko/20100101 Firefox/${major}.0`
    };
    const fallbackUa = uaByOs[preset.os] || uaByOs.macos;
    const geoDataUrl = `data:application/json,${encodeURIComponent(JSON.stringify({
        status: 'OK',
        location: { lat: geoLocale.geolocation.latitude, lng: geoLocale.geolocation.longitude },
        accuracy: geoLocale.geolocation.accuracy
    }))}`;

    const activeState = loadState();
    const profileAddons = (activeState.extensions?.[profile?.id] || [])
        .map((e) => {
            const rawPath = e?.path;
            if (rawPath && fs.existsSync(rawPath)) return path.resolve(rawPath);
            const resolved = resolveExtensionDir(e?.id);
            if (resolved) return path.resolve(resolved);
            return null;
        })
        .filter(Boolean);
    const hasEnabledExtensions = profileAddons.length > 0;
    const verifiedExitIpv4 = isVerifiedPublicExitIpv4(proxy) ? String(proxy.last_ip).trim() : null;
    const hasVerifiedExitIpv6 = isVerifiedPublicExitIpv6(proxy);
    const hasActiveProxy = Boolean((relay || proxy) && (relay?.host || proxy?.host) && (relay?.port || proxy?.port) && (relay?.kind || proxy?.kind) !== 'wireguard');
    const isDynamicProxy = Boolean(
        proxy?.rotate_url ||
        proxy?.rotating ||
        proxy?.hot_swappable ||
        isPinnedRelay ||
        relay?.isPinnedRelay ||
        (profile?.id && pinnedRelays.has(profile.id))
    );
    // Default IPv6 DNS disabled on proxied profiles unless an IPv6 exit has been explicitly verified
    // (prevents dual-stack IPv6 leak or probe failure fallback when initial exit geo check fails transiently).
    const ipv4OnlyProxy = Boolean(hasActiveProxy && !hasVerifiedExitIpv6);
    const rawColorScheme = String(profile?.overrides?.colorScheme || '').trim().toLowerCase();
    const colorSchemeMode = rawColorScheme === 'dark' ? 'dark' : 'light';
    const useDarkTheme = colorSchemeMode === 'dark';
    const rawWebgpuOverride = String(profile?.overrides?.webgpu || '').trim().toLowerCase();
    const webgpuMode = rawWebgpuOverride === 'enabled' || rawWebgpuOverride === 'disabled'
        ? rawWebgpuOverride
        : 'auto';

    let resolvedHardware = geoLocale?.resolvedHardware || null;
    if (!resolvedHardware) {
        try {
            resolvedHardware = resolveEffectiveHardwareSpec(
                preset,
                {
                    ...(profile?.overrides || {}),
                    ...(geoLocale?.effectiveGpuPreset ? { gpuPreset: geoLocale.effectiveGpuPreset } : {}),
                    presetCatalog: getStudioUsablePresets()
                },
                preset.os
            );
        } catch (err) {
            throw new RpcError(400, String(err?.message || err), 'invalid_hardware_override');
        }
    }
    const osShort = resolvedHardware.shortOs || normalizeShortOs(preset.os);
    const cpuArch = resolvedHardware.cpuArch;
    const cpuManufacturer = resolvedHardware.cpuManufacturer;
    const cpuIdentityCode = resolvedHardware.cpuIdentityPref || (cpuArch === 'arm' ? 3 : cpuManufacturer === 'amd' ? 2 : 1);
    const clampedTouchPoints = resolvedHardware.maxTouchPoints;
    const effectiveCores = resolvedHardware.cores;
    const donorTuple = resolvedHardware.webgl_config;

    const explicitCanvasMode = profile?.overrides?.canvas === 'noise'
        ? 'noise'
        : profile?.overrides?.canvas === 'real'
            ? 'real'
            : undefined;
    const canvasNoiseOpt = resolveStudioCanvasNoise({
        targetOs: preset.os,
        webglDonor: donorTuple,
        cloudMode: Boolean(cloudMode),
        headless: Boolean(headless),
        explicitCanvasMode
    });

    const cloudDisplayW = Number.parseInt(process.env.CAMOUFOX_CLOUD_DISPLAY_WIDTH || '1440', 10) || 1440;
    const cloudDisplayH = Number.parseInt(process.env.CAMOUFOX_CLOUD_DISPLAY_HEIGHT || '900', 10) || 900;

    const baseFirefoxPrefs = {
        ...(hasEnabledExtensions
            ? {
                'xpinstall.signatures.required': false,
                'extensions.autoDisableScopes': 0,
                'extensions.enabledScopes': 15,
                'extensions.startupScanScopes': 15,
                'extensions.install.requireSecureURI': false
            }
            : {}),
        'browser.shell.checkDefaultBrowser': false,
        'browser.startup.homepage_override.mstone': 'ignore',
        'datareporting.policy.firstRunURL': '',
        'trailhead.firstrun.didSeeAboutWelcome': true,
        'browser.aboutwelcome.enabled': false,
        'toolkit.telemetry.reportingpolicy.firstRun': false,
        'toolkit.telemetry.enabled': false,
        'toolkit.telemetry.unified': false,
        'toolkit.telemetry.archive.enabled': false,
        'toolkit.telemetry.bhrPing.enabled': false,
        'toolkit.telemetry.firstShutdownPing.enabled': false,
        'toolkit.telemetry.newProfilePing.enabled': false,
        'toolkit.telemetry.shutdownPingSender.enabled': false,
        'toolkit.telemetry.updatePing.enabled': false,
        'datareporting.healthreport.uploadEnabled': false,
        'app.normandy.enabled': false,
        'app.shield.optoutstudies.enabled': false,
        'browser.discovery.enabled': false,
        'browser.ping-centre.telemetry': false,
        'browser.newtabpage.activity-stream.feeds.telemetry': false,
        'browser.newtabpage.activity-stream.telemetry': false,
        'breakpad.reportURL': '',
        'browser.tabs.crashReporting.sendReport': false,
        'browser.safebrowsing.downloads.remote.enabled': false,
        'dom.private-attribution.submission.enabled': false,
        // Keep window.PushManager intact (do NOT set dom.push.enabled: false; Camoufox uses push-connect-on-demand.patch)
        'dom.push.connection.enabled': false,
        'dom.reporting.enabled': true,
        'dom.reporting.header.enabled': false,
        'security.csp.reporting.enabled': false,
        'network.sslkeylog_warning': false,
        'toolkit.legacyUserProfileCustomizations.stylesheets': true,
        'browser.tabs.warnOnClose': false,
        'browser.tabs.warnOnCloseOtherTabs': false,
        'browser.warnOnQuit': false,
        'browser.warnOnQuitShortcut': false,
        'browser.sessionstore.resume_from_crash': false,
        // Network DNS/predictor/ping leak blocking (preserve stock Firefox speculative-loading prefs
        // network.prefetch-next and network.http.speculative-parallel-limit per camoufox.cfg invariant)
        'network.dns.disablePrefetch': true,
        'network.dns.disablePrefetchFromHTTPS': true,
        'network.predictor.enabled': false,
        'network.predictor.enable-prefetch': false,
        'browser.urlbar.speculativeConnect.enabled': false,
        'browser.places.speculativeConnect.enabled': false,
        'browser.send_pings': false,
        // Cross-site tracking & storage partitioning (native Firefox dFPI, keeps Google/OAuth seamless;
        // preserve stock Firefox network.http.referer.XOriginTrimmingPolicy = 0)
        'network.cookie.cookieBehavior': 5,
        'privacy.partition.network_state': true,
        'privacy.bounceTrackingProtection.mode': 1,
        'network.http.referer.defaultPolicy': 2,
        'network.http.referer.defaultPolicy.pbmode': 2,
        // Peripheral & host screen-capture isolation (keep stock Firefox 159 WebIDL for Gamepad, Sensors, WebMIDI)
        'dom.webserial.enabled': false,
        'dom.battery.enabled': false,
        'dom.vibrator.enabled': false,
        'dom.vr.enabled': false,
        'dom.webxr.enabled': false,
        'media.getdisplaymedia.screencapturekit.enabled': false,
        'media.getdisplaymedia.screencapturekit.picker.enabled': false,
        'media.navigator.permission.disabled': false,
        'permissions.default.camera': 0,
        'permissions.default.microphone': 0,
        'media.webspeech.synth.enabled': true,
        'intl.accept_languages': geoLocale.acceptLanguages,
        'intl.locale.requested': geoLocale.primaryLang,
        'geo.enabled': true,
        'geo.provider.use_corelocation': false,
        'geo.provider.ms-windows-location': false,
        'geo.provider.use_gpsd': false,
        'geo.provider.use_geoclue': false,
        'geo.provider.network.url': geoDataUrl,
        ...(cloudMode
            ? {
                'devtools.policy.disabled': true,
                'browser.aboutConfig.showWarning': false,
                'network.proxy.allow_hijacking_localhost': true,
                'network.proxy.no_proxies_on': '',
                'network.proxy.failover_direct': false
            }
            : {}),
        ...buildProxyPrefsObject(relay || proxy, { ipv4Only: ipv4OnlyProxy })
    };

    const interactiveHistoryAndSessionPrefs = headless
        ? {}
        : {
            'places.history.enabled': true,
            'browser.places.interactions.enabled': true,
            'browser.urlbar.suggest.history': true,
            'browser.urlbar.suggest.bookmark': true,
            'browser.urlbar.suggest.openpage': true,
            'browser.urlbar.autoFill': true,
            'browser.urlbar.autoFill.adaptiveHistory.enabled': true,
            'browser.formfill.enable': true,
            'privacy.sanitize.sanitizeOnShutdown': false,
            'privacy.clearOnShutdown.history': false,
            'privacy.clearOnShutdown.sessions': false,
            'privacy.clearOnShutdown.cookies': false,
            'privacy.clearOnShutdown.cache': false,
            'privacy.clearOnShutdown.formdata': false,
            'privacy.clearOnShutdown.openWindows': false,
            'privacy.clearOnShutdown_v2.historyFormDataAndDownloads': false,
            'privacy.clearOnShutdown_v2.browsingHistoryAndDownloads': false,
            'privacy.clearOnShutdown_v2.cookiesAndStorage': false,
            // Avoid dual-restore race with Studio's deduplicated/filtered session-tabs.json restoration
            'browser.startup.page': 1,
            ...(homepageUrl ? { 'browser.startup.homepage': homepageUrl } : {}),
            'browser.link.open_newwindow': 3,
            'browser.link.open_newwindow.restriction': 0,
            'browser.tabs.loadDivertedInBackground': true,
            'browser.tabs.loadInBackground': true,
            'browser.sessionstore.resume_from_crash': false,
            'browser.sessionstore.max_resumed_crashes': 0,
            'browser.sessionstore.privacy_level': 0,
            'browser.sessionstore.restore_on_demand': true,
            'browser.sessionstore.max_tabs_undo': 25,
            'browser.sessionstore.max_windows_undo': 5
        };

    if (browserKind !== 'camoufox' || !isCamoufoxModuleResolvable()) {
        const fallbackGeometry = buildCoherentBfpGeometry({
            screen: {
                width: geoLocale.effectiveScreenW,
                height: geoLocale.effectiveScreenH,
                devicePixelRatio: geoLocale.effectiveDpr
            },
            targetOs: osShort,
            dpr: geoLocale.effectiveDpr,
            cloudMode: Boolean(cloudMode),
            ...(cloudMode ? { maxDisplayWidth: cloudDisplayW, maxDisplayHeight: cloudDisplayH } : {})
        });
        const fallbackWebgpuPolicy = resolveHostWebgpuBlacklistPolicy({
            preset,
            effectiveGpuPreset: geoLocale.effectiveGpuPreset,
            effectiveGpuRenderer: donorTuple[1] || geoLocale.effectiveGpuRenderer,
            webgpuMode,
            canvasNoiseActive: Boolean(canvasNoiseOpt),
            cloudMode: Boolean(cloudMode),
            headless: Boolean(headless)
        });
        const allowedFonts = Array.isArray(OS_FONT_CATALOG[preset.os]) ? OS_FONT_CATALOG[preset.os].join(', ') : '';
        return {
            env: buildSanitizedDesktopBrowserEnv({}, { ...geoLocale, profileTmpDir, display, cloudMode }),
            firefoxUserPrefs: {
                ...baseFirefoxPrefs,
                ...interactiveHistoryAndSessionPrefs,
                'general.cpu_identity': cpuIdentityCode,
                'dom.webgpu.enabled': fallbackWebgpuPolicy.webgpuShouldEnable,
                'gfx.blacklist.webgpu': fallbackWebgpuPolicy.webgpuBlacklistCode,
                'ui.systemUsesDarkTheme': useDarkTheme ? 1 : 0,
                'layout.css.prefers-color-scheme.content-override': useDarkTheme ? 0 : 1,
                'general.useragent.override': fallbackUa,
                'layout.css.devPixelsPerPx': fallbackGeometry.devPixelsPerPx,
                ...(allowedFonts ? { 'font.system.whitelist': allowedFonts } : {})
            },
            effectiveWebglVendor: donorTuple[0] || geoLocale.effectiveGpuVendor,
            effectiveWebglRenderer: donorTuple[1] || geoLocale.effectiveGpuRenderer,
            canvasNoiseActive: Boolean(canvasNoiseOpt),
            geometry: fallbackGeometry
        };
    }

    const stateDirForGpuCache = cachedCanonicalStateDir || ensureStateDirectory();
    const [, { launchOptions }, utilsMod, pycompatMod] = await Promise.all([
        cloudMode ? Promise.resolve() : installPersistentHostGpuCache(stateDirForGpuCache),
        import('camoufox'),
        import('camoufox/dist/utils.js'),
        import('camoufox/dist/pycompat.js')
    ]);
    if (!cloudMode) {
        await installPersistentHostGpuCache(stateDirForGpuCache, utilsMod);
    }

    const osTaskbarReserve = Number(SDK_LAUNCHER_CONSTANTS.baselineTaskbarHeight?.[osShort] ?? (preset.os === 'macos' ? 76 : preset.os === 'windows' ? 48 : 0));
    const baseAvailW = geoLocale.effectiveScreenW;
    const baseAvailH = Math.max(600, geoLocale.effectiveScreenH - osTaskbarReserve);
    let requestedOuterW = Math.min(baseAvailW, Math.max(960, baseAvailW - 40));
    let requestedOuterH = Math.min(baseAvailH, Math.max(680, baseAvailH - 24));
    let requestedScreenX = 20;
    let requestedScreenY = 28;
    let hostScreenMaxKey = headless ? 'headless' : (cloudMode ? `cloud-vnc-${cloudDisplayW}x${cloudDisplayH}` : 'desktop');
    let hostScreenCons = null;
    if (!headless && !cloudMode) {
        try {
            const screenCons = utilsMod.utilsDeps?.getScreenCons?.(false);
            if (screenCons?.maxWidth && screenCons?.maxHeight) {
                hostScreenCons = screenCons;
                hostScreenMaxKey = `${screenCons.maxWidth}x${screenCons.maxHeight}`;
                const hostUsableMaxH = process.platform === 'darwin'
                    ? Math.max(600, screenCons.maxHeight - 122)
                    : screenCons.maxHeight;
                // Avoid clamping window.outerWidth to the exact host display width (e.g. 1728 on a 16" MBP
                // running a 1920x1200 Windows preset): choose a standard realistic desktop window width.
                if (requestedOuterW >= screenCons.maxWidth) {
                    const realisticMaxW = Math.max(960, screenCons.maxWidth - 80);
                    requestedOuterW = Math.min(1440, realisticMaxW);
                }
                requestedOuterH = Math.min(requestedOuterH, hostUsableMaxH);
                requestedScreenX = Math.max(0, Math.min(requestedScreenX, Math.max(0, screenCons.maxWidth - requestedOuterW)));
                requestedScreenY = Math.max(0, Math.min(requestedScreenY, Math.max(0, screenCons.maxHeight - requestedOuterH)));
            }
        } catch {
            // ignore monitor probe failure
        }
    }

    const geometry = buildCoherentBfpGeometry({
        screen: {
            width: geoLocale.effectiveScreenW,
            height: geoLocale.effectiveScreenH,
            devicePixelRatio: geoLocale.effectiveDpr
        },
        window: cloudMode
            ? {}
            : {
                outerWidth: requestedOuterW,
                outerHeight: requestedOuterH,
                screenX: requestedScreenX,
                screenY: requestedScreenY
            },
        targetOs: osShort,
        dpr: geoLocale.effectiveDpr,
        cloudMode: Boolean(cloudMode),
        ...(cloudMode ? { maxDisplayWidth: cloudDisplayW, maxDisplayHeight: cloudDisplayH } : {})
    });

    const geckoAppVersion = preset.os === 'macos'
        ? '5.0 (Macintosh)'
        : preset.os === 'windows'
            ? '5.0 (Windows)'
            : '5.0 (X11)';
    const baseEnvForLaunchOptions = buildSanitizedDesktopBrowserEnv({}, { ...geoLocale, profileTmpDir, display, cloudMode });

    const overridesCacheDigest = profile?.overrides
        ? JSON.stringify(profile.overrides, Object.keys(profile.overrides).sort())
        : '';
    const bundleCoreCacheKey = JSON.stringify([
        'v14',
        process.platform,
        String(profile?.id || ''),
        String(executablePath || ''),
        overridesCacheDigest,
        Boolean(proxy),
        isDynamicProxy,
        Boolean(cloudMode),
        profileAddons.join('|'),
        preset.presetId,
        preset.os,
        cpuArch,
        cpuManufacturer,
        major,
        Boolean(headless),
        hostScreenMaxKey,
        canvasNoiseOpt,
        colorSchemeMode,
        webgpuMode,
        ipv4OnlyProxy,
        profile?.fp_seed ?? '',
        geoLocale.country || '',
        geoLocale.primaryLang || '',
        geoLocale.languages || [],
        geoLocale.timezone || '',
        geoLocale.geolocation,
        effectiveCores,
        geometry.screen.width,
        geometry.screen.height,
        geometry.window.outerWidth,
        geometry.window.outerHeight,
        geometry.window.devicePixelRatio,
        donorTuple[0],
        donorTuple[1],
        (!isDynamicProxy && verifiedExitIpv4) ? verifiedExitIpv4 : ''
    ]);

    let cachedCore = launchBundleCache.get(bundleCoreCacheKey);
    if (!cachedCore) {
        const seedConfig = {
            'navigator.userAgent': fallbackUa,
            'navigator.appVersion': geckoAppVersion,
            'navigator.platform': preset.os === 'macos' ? 'MacIntel' : preset.os === 'windows' ? 'Win32' : 'Linux x86_64',
            'navigator.oscpu': preset.os === 'macos' ? 'Intel Mac OS X 10.15' : preset.os === 'windows' ? 'Windows NT 10.0; Win64; x64' : 'Linux x86_64',
            'navigator.hardwareConcurrency': effectiveCores,
            'navigator.maxTouchPoints': clampedTouchPoints,
            'cpu:arch': cpuArch,
            'cpu:manufacturer': cpuManufacturer,
            'headers.User-Agent': fallbackUa,
            ...geometry.config,
            'AudioContext:sampleRate': 48000,
            'AudioContext:maxChannelCount': 2,
            timezone: geoLocale.timezone,
            'geolocation:latitude': geoLocale.geolocation.latitude,
            'geolocation:longitude': geoLocale.geolocation.longitude,
            'geolocation:accuracy': geoLocale.geolocation.accuracy,
            ...(verifiedExitIpv4 && !isDynamicProxy
                ? {
                      'webrtc:ipv4': verifiedExitIpv4,
                      ...(ipv4OnlyProxy ? { 'network:ipv4Only': true } : {})
                  }
                : (ipv4OnlyProxy ? { 'network:ipv4Only': true } : {}))
        };

        const camouBuiltPrefs = { ...baseFirefoxPrefs };
        // Let Camoufox's handleLocales() compute canonical intl.locale.requested (e.g. km-Khmr-KH)
        // and omit intl.accept_languages so Camoufox C++ derives Accept-Language / navigator.languages
        // cleanly from CAMOU_CONFIG['locale:all'] without collapsing km-KH -> km in ephemeral contexts.
        delete camouBuiltPrefs['intl.locale.requested'];
        delete camouBuiltPrefs['intl.accept_languages'];
        const built = await launchOptions({
            executable_path: executablePath,
            os: preset.os,
            headless: Boolean(headless),
            humanize: true,
            exclude_addons: ['UBO'],
            ...(hostScreenCons ? { screen: hostScreenCons } : {}),
            ...(headless && hasEnabledExtensions ? { addons: profileAddons } : {}),
            canvas_noise: canvasNoiseOpt,
            locale: geoLocale.languages,
            webgl_config: donorTuple,
            cpu: resolvedHardware.cpu,
            config: seedConfig,
            firefox_user_prefs: camouBuiltPrefs,
            env: baseEnvForLaunchOptions,
            i_know_what_im_doing: true
        });

        const rawBlob = utilsMod.camouConfigBlob(built);
        if (!rawBlob) {
            throw new RpcError(500, 'Camoufox 未能生成有效的 CAMOU_CONFIG 配置块', 'camou_config_empty');
        }

        // Parse with Camoufox's Python-compatible parser so integral PyFloats (1.0, 0.0) in WebGL params stay intact
        const parsedCfg = pycompatMod.parsePyJson(rawBlob);
        // Single-path extension loading: persistent profiles load exclusively from browser-data/extensions/*.xpi;
        // ephemeral headless probes load enabled addons via CAMOU_CONFIG.addons.
        if (hasEnabledExtensions) {
            // Camoufox disable-extension-newtab.patch rejects browser.tabs.create() unless allowAddonNewtab is true.
            parsedCfg.allowAddonNewtab = true;
        }
        if (headless && hasEnabledExtensions) {
            parsedCfg.addons = profileAddons;
        } else {
            delete parsedCfg.addons;
        }
        const effectiveWebglVendor = String(parsedCfg['webGl:vendor'] || donorTuple[0]);
        const effectiveWebglRenderer = String(parsedCfg['webGl:renderer'] || donorTuple[1]);
        parsedCfg['navigator.appVersion'] = geckoAppVersion;
        parsedCfg['navigator.maxTouchPoints'] = clampedTouchPoints;
        parsedCfg['navigator.hardwareConcurrency'] = effectiveCores;
        parsedCfg['cpu:arch'] = cpuArch;
        parsedCfg['cpu:manufacturer'] = cpuManufacturer;
        parsedCfg['screen.width'] = geometry.screen.width;
        parsedCfg['screen.height'] = geometry.screen.height;
        parsedCfg['screen.availWidth'] = geometry.screen.availWidth;
        parsedCfg['screen.availHeight'] = geometry.screen.availHeight;
        parsedCfg['screen.availTop'] = 0;
        parsedCfg['screen.availLeft'] = 0;
        parsedCfg['screen.colorDepth'] = geometry.screen.colorDepth;
        parsedCfg['screen.pixelDepth'] = geometry.screen.pixelDepth;
        parsedCfg['window.outerWidth'] = geometry.window.outerWidth;
        parsedCfg['window.outerHeight'] = geometry.window.outerHeight;
        parsedCfg['window.innerWidth'] = geometry.window.innerWidth;
        parsedCfg['window.innerHeight'] = geometry.window.innerHeight;
        parsedCfg['window.screenX'] = geometry.window.screenX;
        parsedCfg['window.screenY'] = geometry.window.screenY;
        parsedCfg['window.devicePixelRatio'] = Number.isInteger(geometry.window.devicePixelRatio)
            ? geometry.window.devicePixelRatio
            : new pycompatMod.PyFloat(Number(geometry.window.devicePixelRatio));
        parsedCfg['AudioContext:sampleRate'] = 48000;
        parsedCfg['AudioContext:maxChannelCount'] = 2;
        // Always omit static AudioContext:outputLatency (both native-OS matches and cross-OS presets)
        // because Camoufox's static C++ override currently returns non-zero outputLatency while
        // AudioContext.state === "suspended" and baseLatency === 0, contradicting stock Gecko.
        let spoofedAudioLatency = null;
        delete parsedCfg['AudioContext:outputLatency'];
        if (ipv4OnlyProxy) {
            parsedCfg['network:ipv4Only'] = true;
        }
        if (isDynamicProxy) {
            delete parsedCfg['webrtc:ipv4'];
        }
        if (preset.os === 'windows') {
            parsedCfg['input:windowsKeyboard'] = true;
        }
        parsedCfg.timezone = geoLocale.timezone;

        // Populate sanitized SKU-coherent MediaDevices & codec return values instead of host hardware
        const mediaSeed = resolveProfileEntropySeed(profile, preset.presetId || 'default-profile');
        const coherentDevices = buildCoherentStudioMediaDevices(
            mediaSeed,
            preset.os,
            { deviceModel: preset.deviceModel, category: preset.category, includeLabels: true }
        );
        const micDevs = coherentDevices.filter((d) => d.kind === 'audioinput');
        const camDevs = coherentDevices.filter((d) => d.kind === 'videoinput');
        const spkDevs = coherentDevices.filter((d) => d.kind === 'audiooutput');
        parsedCfg['mediaDevices:enabled'] = true;
        parsedCfg['mediaDevices:micros'] = micDevs.length;
        parsedCfg['mediaDevices:webcams'] = camDevs.length;
        parsedCfg['mediaDevices:speakers'] = spkDevs.length || 1;
        parsedCfg['mediaDevices:microphoneLabels'] = micDevs.map((d) => d.hardwareLabel || d.label || 'Built-in Microphone');
        parsedCfg['mediaDevices:microphoneGroups'] = micDevs.map((d) => d.groupId);
        parsedCfg['mediaDevices:webcamLabels'] = camDevs.map((d) => d.hardwareLabel || d.label || 'HD Pro Webcam C920');
        parsedCfg['mediaDevices:webcamGroups'] = camDevs.map((d) => d.groupId);
        parsedCfg['mediaDevices:speakerLabels'] = spkDevs.map((d) => d.hardwareLabel || d.label || 'Built-in Output');
        parsedCfg['mediaDevices:speakerGroups'] = spkDevs.map((d) => d.groupId);
        parsedCfg['media:spoof_codecs'] = true;
        const spoofedMediaSummary = {
            webcamLabel: parsedCfg['mediaDevices:webcamLabels'][0] || null,
            micLabel: parsedCfg['mediaDevices:microphoneLabels'][0] || null,
            speakerLabel: parsedCfg['mediaDevices:speakerLabels'][0] || 'Built-in Output',
            fakeMediaStreams: false,
            audioOutputLatency: spoofedAudioLatency
        };

        // Filter out any cross-OS exclusive fonts from Camoufox's optional font-groups draw
        const forbiddenFontSet = CROSS_OS_FORBIDDEN_FONTS[preset.os] || new Set();
        if (Array.isArray(parsedCfg.fonts) && parsedCfg.fonts.length > 0) {
            parsedCfg.fonts = parsedCfg.fonts.filter((f) => !forbiddenFontSet.has(String(f || '').trim().toLowerCase()));
        } else if (Array.isArray(OS_FONT_CATALOG[preset.os])) {
            parsedCfg.fonts = [...OS_FONT_CATALOG[preset.os]];
        }

        // Preserve Camoufox's native Linux `voices:speechd` grid untouched (stock Linux Firefox exposes
        // SpeechDispatcher voices with 0 default=true voices). On Windows, filter foreign language packs
        // and keep 0 default=true voices (stock SapiService). Only macOS sets a single default voice.
        const hasNativeLinuxSpeechd = Boolean(
            preset.os === 'linux' &&
            parsedCfg['voices:speechd'] &&
            Array.isArray(parsedCfg['voices:speechd'].languages) &&
            parsedCfg['voices:speechd'].languages.length > 0
        );
        if (hasNativeLinuxSpeechd) {
            delete parsedCfg.voices;
        } else {
            if (preset.os === 'windows' && Array.isArray(parsedCfg.voices) && parsedCfg.voices.length > 0) {
                const allowedLangPrefixes = new Set(
                    [geoLocale.primaryLang, ...(geoLocale.languages || []), 'en-US']
                        .filter(Boolean)
                        .map((l) => String(l).split('-')[0].toLowerCase())
                );
                const filteredWinVoices = parsedCfg.voices.filter((v) => {
                    const vLangPrefix = String(v?.lang || '').split('-')[0].toLowerCase();
                    return !vLangPrefix || allowedLangPrefixes.has(vLangPrefix);
                });
                if (filteredWinVoices.length > 0) {
                    parsedCfg.voices = filteredWinVoices;
                }
            }
            const mozTtsScheme = preset.os === 'macos'
                ? 'osx'
                : (preset.os === 'windows' ? 'sapi' : 'speechd');
            if (!Array.isArray(parsedCfg.voices) || parsedCfg.voices.length === 0) {
                const fallbackVoices = selectCoherentSpeechVoices(preset.os, geoLocale.primaryLang);
                parsedCfg.voices = fallbackVoices.map((v, idx) => {
                    const rawUri = String(v.voiceURI || v.voiceUri || '');
                    const normalizedUri = rawUri.startsWith('urn:moz-tts:')
                        ? rawUri
                        : `urn:moz-tts:${mozTtsScheme}:${rawUri || v.name || idx}`;
                    return {
                        lang: String(v.lang || geoLocale.primaryLang || 'en-US'),
                        name: String(v.name || 'Default Voice'),
                        voiceUri: normalizedUri,
                        isDefault: false,
                        isLocalService: preset.os === 'linux' ? false : Boolean(v.localService ?? true)
                    };
                });
            }
            if (preset.os === 'macos') {
                parsedCfg.voices = sanitizeMacOsSpeechVoices(parsedCfg.voices, geoLocale);
            } else {
                parsedCfg.voices = normalizeNonMacSpeechVoices(parsedCfg.voices);
            }
        }

        // Persist static fonts & voices per saved profile so reopening never mutates OS font/TTS packs across sessions
        const stableProfileId = String(profile?.id || '').trim();
        if (
            stableProfileId &&
            !stableProfileId.startsWith('probe-') &&
            !stableProfileId.startsWith('coherence-') &&
            !stableProfileId.startsWith('live-diag-')
        ) {
            try {
                const storageInfo = ensureProfileStorage(stableProfileId, getCanonicalProfilesDirectory());
                const staticCatalogPath = path.join(storageInfo.profileDir, 'camou-static-catalog.json');
                const cacheKey = JSON.stringify([
                    'v6',
                    process.platform,
                    preset.presetId,
                    preset.os,
                    geoLocale.country || '',
                    geoLocale.primaryLang || '',
                    geoLocale.languages || [],
                    profile?.fp_seed ?? '',
                    major
                ]);
                let loadedCatalog = null;
                if (fs.existsSync(staticCatalogPath)) {
                    try {
                        const existing = JSON.parse(readPrivateFile(staticCatalogPath, 'utf8'));
                        const hasValidVoices = preset.os === 'linux'
                            ? Boolean(
                                (existing?.voicesSpeechd && Array.isArray(existing.voicesSpeechd.languages) && existing.voicesSpeechd.languages.length > 0) ||
                                (Array.isArray(existing?.voices) && existing.voices.length > 0)
                            )
                            : Boolean(Array.isArray(existing?.voices) && existing.voices.length > 0);
                        if (
                            existing &&
                            existing.cacheKey === cacheKey &&
                            Array.isArray(existing.fonts) &&
                            existing.fonts.length > 0 &&
                            hasValidVoices
                        ) {
                            loadedCatalog = existing;
                        }
                    } catch {}
                }
                if (loadedCatalog) {
                    parsedCfg.fonts = loadedCatalog.fonts;
                    if (preset.os === 'linux' && loadedCatalog.voicesSpeechd) {
                        parsedCfg['voices:speechd'] = loadedCatalog.voicesSpeechd;
                        delete parsedCfg.voices;
                    } else if (preset.os === 'macos') {
                        parsedCfg.voices = sanitizeMacOsSpeechVoices(loadedCatalog.voices, geoLocale);
                    } else {
                        parsedCfg.voices = normalizeNonMacSpeechVoices(loadedCatalog.voices);
                    }
                } else {
                    writePrivateFile(
                        staticCatalogPath,
                        JSON.stringify({
                            cacheKey,
                            updatedAt: new Date().toISOString(),
                            fonts: parsedCfg.fonts,
                            ...(parsedCfg['voices:speechd']
                                ? { voicesSpeechd: parsedCfg['voices:speechd'] }
                                : { voices: parsedCfg.voices })
                        }, null, 2) + '\n',
                        { requireOwner: true }
                    );
                }
            } catch {
                // non-fatal static catalog persistence
            }
        }
        parsedCfg['voices:blockIfNotDefined'] = true;

        // Fail-closed final coherence gate after ALL post-launchOptions mutations
        const finalCoherence = validateFinalCamouConfig(parsedCfg, osShort, {
            devPixelsPerPx: geometry.devPixelsPerPx
        });
        if (!finalCoherence.ok) {
            const detail = finalCoherence.violations.map((v) => `[${v.rule}] ${v.detail}`).join('; ');
            throw new RpcError(
                422,
                `Camoufox 指纹自洽终态校验失败 (${osShort}): ${detail}`,
                'CAMOUFOX_COHERENCE_VIOLATION'
            );
        }

        utilsMod.validateConfig(parsedCfg, executablePath);
        const rechunked = utilsMod.getEnvVars(parsedCfg, osShort, executablePath);
        const stripped = Object.fromEntries(
            Object.entries(built.env || {}).filter(([k]) => !k.startsWith('CAMOU_CONFIG_') && !k.startsWith('CAMOU_PREFS_'))
        );

        cachedCore = {
            rechunked,
            stripped,
            builtPrefs: { ...(built.firefoxUserPrefs || {}) },
            effectiveWebglVendor,
            effectiveWebglRenderer,
            spoofedMediaSummary,
            geometry
        };
        if (launchBundleCache.size >= MAX_LAUNCH_BUNDLE_CACHE) {
            const oldest = launchBundleCache.keys().next().value;
            if (oldest !== undefined) launchBundleCache.delete(oldest);
        }
        launchBundleCache.set(bundleCoreCacheKey, cachedCore);
    }

    const canvasNoiseActive = Boolean(
        canvasNoiseOpt ||
        String(cachedCore.builtPrefs?.['privacy.baselineFingerprintingProtection.overrides'] || '')
            .includes('CanvasImageExtractionPrompt')
    );
    const { webgpuShouldEnable, webgpuBlacklistCode } = resolveHostWebgpuBlacklistPolicy({
        preset,
        effectiveGpuPreset: geoLocale.effectiveGpuPreset,
        effectiveGpuRenderer: cachedCore.effectiveWebglRenderer || geoLocale.effectiveGpuRenderer,
        webgpuMode,
        canvasNoiseActive,
        cloudMode: Boolean(cloudMode),
        headless: Boolean(headless)
    });
    const preservedRequestedLocale = cachedCore.builtPrefs?.['intl.locale.requested'];
    const mergedPrefs = {
        ...cachedCore.builtPrefs,
        ...baseFirefoxPrefs,
        ...(preservedRequestedLocale ? { 'intl.locale.requested': preservedRequestedLocale } : {}),
        ...interactiveHistoryAndSessionPrefs,
        'general.cpu_identity': cpuIdentityCode,
        // Pin OS/content color-scheme deterministically per profile (default light) so host Dark Mode never leaks
        'ui.systemUsesDarkTheme': useDarkTheme ? 1 : 0,
        'layout.css.prefers-color-scheme.content-override': useDarkTheme ? 0 : 1,
        // Keep geolocation permission at default "prompt" (0) instead of Camoufox launchOptions' global "granted" (1)
        'permissions.default.geo': 0,
        // Rely on Camoufox C++ mediaDevices:* spoofing without enabling unprompted fake getUserMedia streams
        'webgl.force-enabled': true,
        'webgl.forbid-software': false,
        'dom.webserial.enabled': false,
        'dom.webgpu.enabled': webgpuShouldEnable,
        'gfx.blacklist.webgpu': webgpuBlacklistCode,
        // Synchronize CSS resolution explicitly with geometry.window.devicePixelRatio
        // (1.0 in 96-DPI cloudMode, exact preset DPR in local desktop / headless modes).
        'layout.css.devPixelsPerPx': cachedCore.geometry?.devPixelsPerPx || geometry.devPixelsPerPx,
        ...(cloudMode
            ? {
                'devtools.policy.disabled': true,
                'browser.aboutConfig.showWarning': false,
                'network.proxy.allow_hijacking_localhost': true,
                'network.proxy.no_proxies_on': '',
                'network.proxy.failover_direct': false
            }
            : {})
    };
    // Omit intl.accept_languages from Camoufox prefs/CAMOU_PREFS_* so Camoufox C++ uses CAMOU_CONFIG['locale:all']
    // without Gecko's ephemeral-context pref handler collapsing non-pack region locales (e.g. km-KH -> km).
    delete mergedPrefs['intl.accept_languages'];

    const finalCamouEnv = {
        ...cachedCore.stripped,
        ...cachedCore.rechunked,
        ...utilsMod.getPrefEnvVars(mergedPrefs)
    };

    return {
        env: buildSanitizedDesktopBrowserEnv(finalCamouEnv, { ...geoLocale, profileTmpDir, display, cloudMode }),
        firefoxUserPrefs: mergedPrefs,
        effectiveWebglVendor: cachedCore.effectiveWebglVendor,
        effectiveWebglRenderer: cachedCore.effectiveWebglRenderer,
        spoofedMediaSummary: cachedCore.spoofedMediaSummary || null,
        canvasNoiseActive,
        geometry: cachedCore.geometry || geometry
    };
}

function writeCloudFirefoxPolicies(executablePath) {
    if (!executablePath) return false;
    try {
        const isMacApp = executablePath.includes('/Contents/MacOS/');
        const appResourcesDir = isMacApp
            ? path.resolve(path.dirname(executablePath), '..', 'Resources')
            : path.dirname(executablePath);
        const distDir = path.join(appResourcesDir, 'distribution');
        const policiesPath = path.join(distDir, 'policies.json');
        // Note: Do NOT put per-profile dynamic relay port into shared `distribution/policies.json`
        // because multiple concurrent profiles share the same Camoufox executable on Linux!
        // Per-profile proxy settings are enforced via per-profile user.js + CAMOU_PREFS + Playwright route guard
        // + OS nftables egress rules, while shared policies.json locks down global UI/tampering surfaces.
        const policiesDoc = {
            policies: {
                BlockAboutConfig: true,
                BlockAboutAddons: true,
                BlockAboutProfiles: true,
                BlockAboutSupport: true,
                DisableDeveloperTools: true,
                DisableFirefoxStudies: true,
                DisableTelemetry: true
            }
        };
        const serialized = JSON.stringify(policiesDoc, null, 2) + '\n';
        if (fs.existsSync(policiesPath)) {
            try {
                if (fs.readFileSync(policiesPath, 'utf8') === serialized) return true;
            } catch {}
        }
        fs.mkdirSync(distDir, { recursive: true });
        writePrivateFile(policiesPath, serialized, { requireOwner: false });
        return true;
    } catch {
        // Non-fatal if browser installation directory is read-only (e.g. root-owned /usr or sandboxed mount)
        return false;
    }
}

function writeFirefoxUserJs(browserDataDir, firefoxUserPrefs = {}, { allowUnsignedExtensions = false } = {}) {
    const lines = [
        '// Generated by Camoufox Studio — per-profile C++ & network isolation prefs'
    ];
    const shouldAllowUnsigned = Boolean(
        allowUnsignedExtensions || firefoxUserPrefs['xpinstall.signatures.required'] === false
    );
    const sanitizedPrefs = { ...firefoxUserPrefs };
    delete sanitizedPrefs['extensions.experiments.enabled'];
    delete sanitizedPrefs['extensions.webextensions.restrictedDomains'];
    delete sanitizedPrefs['extensions.installDistroAddons'];
    if (!shouldAllowUnsigned) {
        delete sanitizedPrefs['xpinstall.signatures.required'];
        delete sanitizedPrefs['extensions.autoDisableScopes'];
        delete sanitizedPrefs['extensions.enabledScopes'];
        delete sanitizedPrefs['extensions.startupScanScopes'];
        delete sanitizedPrefs['extensions.install.requireSecureURI'];
    }
    const enforcedAddonPrefs = shouldAllowUnsigned
        ? {
            'xpinstall.signatures.required': false,
            'extensions.autoDisableScopes': 0,
            'extensions.enabledScopes': 15,
            'extensions.startupScanScopes': 15,
            'extensions.install.requireSecureURI': false
        }
        : {};
    const finalPrefs = {
        ...sanitizedPrefs,
        ...enforcedAddonPrefs
    };
    for (const [k, v] of Object.entries(finalPrefs)) {
        if (v === undefined || v === null) continue;
        lines.push(`user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`);
    }
    writePrivateFile(path.join(browserDataDir, 'user.js'), lines.join('\n') + '\n', { requireOwner: true });
}

function syncDiskProfileMetadata(profilesDir, profile, preset, geoLocale, proxy = undefined) {
    try {
        const location = locateProfile(profile.id, profilesDir, true);
        ensureProfileStorage(profile.id, profilesDir);
        const current = readProfileMetadata(location);
        if (current) {
            const nextMeta = {
                ...current,
                os: preset.os,
                presetId: preset.presetId,
                locale: geoLocale.primaryLang,
                timezoneId: geoLocale.timezone,
                resolvedLocale: geoLocale.primaryLang,
                resolvedLanguages: geoLocale.languages,
                acceptLanguage: buildAcceptLanguageHeader(geoLocale.languages) || current.acceptLanguage,
                resolvedTimezoneId: geoLocale.timezone,
                resolvedGeolocation: geoLocale.geolocation,
                updatedAt: new Date().toISOString()
            };
            if (proxy !== undefined) {
                nextMeta.proxy = proxy && proxy.kind !== 'wireguard' && proxy.host && proxy.port
                    ? {
                        server: `${proxy.kind}://${proxy.host}:${proxy.port}`,
                        username: proxy.username || undefined,
                        password: proxy.password || undefined
                    }
                    : null;
            }
            writeProfileMetadata(path.join(location.profileDir, 'profile.json'), nextMeta);
        }
    } catch {
        // non-fatal metadata sync
    }
}

const DEFAULT_STUDIO_NECKO_MOZ_LOG_MODULES = process.env.CAMOUFOX_NECKO_MOZ_LOG_MODULES || 'timestamp,nsHostResolver:4';
const LIVE_AUDIT_NECKO_MOZ_LOG_MODULES = process.env.CAMOUFOX_NECKO_MOZ_LOG_MODULES || 'timestamp,nsHttp:3,nsHostResolver:4';
const STUDIO_MAX_CAPTURE_BYTES = 128 * 1024 * 1024; // 128 MiB per active ledger generation
const STUDIO_ROTATE_CAPTURE_BYTES = 96 * 1024 * 1024; // Auto-rotate at 75% capacity before launch
const STUDIO_ROTATE_CAPTURE_EVENTS = 16_000; // Auto-rotate at 80% of 20k event ceiling
const STUDIO_ROTATE_NATIVE_BYTES = 64 * 1024 * 1024; // Reclaim oversized .native generations before launch
const STUDIO_ARCHIVE_OVERSIZED_MOZ_LOG_BYTES = 128 * 1024 * 1024;

function resolveProfileAttributionEmail(profile) {
    const explicit = String(profile?.account_email || '').trim();
    if (explicit) return explicit;
    const candidateName = String(profile?.name || '').trim();
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(candidateName) ? candidateName : null;
}

function getRecorderHaltedReason(rec) {
    if (!rec) return null;
    return rec.captureStoppedReason
        || (rec.pendingEventLimitReached ? 'pending-event-limit' : null)
        || (rec.ledgerWriteError ? 'ledger-write-error' : null);
}

function isSessionActivelyRecording(entry) {
    if (!entry?.recordingActive) return false;
    const rec = entry.trafficRecorder;
    if (!rec) return false;
    return !rec.stopped && !getRecorderHaltedReason(rec);
}

function countProfileTrafficArchives(profileDir) {
    try {
        const archRoot = path.join(profileDir, 'traffic-archives');
        if (!fs.existsSync(archRoot)) return 0;
        return fs.readdirSync(archRoot, { withFileTypes: true }).filter((d) => d.isDirectory() && !d.name.startsWith('.')).length;
    } catch {
        return 0;
    }
}

function readProfileCaptureLimits(trafficDir) {
    try {
        const raw = readCaptureFile(trafficDir, 'attribution-index.json', { optional: true, trustedLocal: true });
        if (!raw) return null;
        const parsed = JSON.parse(raw.toString('utf8'));
        return parsed?.captureLimits || null;
    } catch {
        return null;
    }
}

function measureDirectoryTreeBytesNonFollowing(dirPath) {
    let total = 0;
    let fileCount = 0;
    const stack = [dirPath];
    while (stack.length > 0) {
        const cur = stack.pop();
        let entries;
        try {
            const dirStat = fs.lstatSync(cur, { throwIfNoEntry: false });
            if (!dirStat || !dirStat.isDirectory() || dirStat.isSymbolicLink()) continue;
            entries = fs.readdirSync(cur, { withFileTypes: true });
        } catch {
            continue;
        }
        for (const ent of entries) {
            if (ent.name.startsWith('.camoufox-')) continue;
            const child = path.join(cur, ent.name);
            try {
                const st = fs.lstatSync(child, { throwIfNoEntry: false });
                if (!st || st.isSymbolicLink()) continue;
                if (st.isDirectory()) {
                    stack.push(child);
                } else if (st.isFile()) {
                    total += st.size;
                    fileCount += 1;
                }
            } catch {}
        }
    }
    return { bytes: total, fileCount };
}

function rotateProfileTrafficIfNeeded(storageInfo, { force = false, maxArchives = 2 } = {}) {
    if (!storageInfo?.profileDir || !storageInfo?.trafficDir) return { rotated: false, reason: null };
    let shouldRotate = Boolean(force);
    let reason = force ? 'manual-reset' : null;

    const nativeMeasured = measureDirectoryTreeBytesNonFollowing(storageInfo.nativeDir);
    const trafficMeasured = measureDirectoryTreeBytesNonFollowing(storageInfo.trafficDir);
    const nativeBytes = nativeMeasured.bytes;
    const diskTrafficBytes = trafficMeasured.bytes;
    const hasExistingData = nativeMeasured.fileCount > 0 || trafficMeasured.fileCount > 0;

    let parsedIndex = null;
    try {
        const idxPath = storageInfo.attributionIndexPath;
        const idxStat = fs.lstatSync(idxPath, { throwIfNoEntry: false });
        if (idxStat?.isFile() && !idxStat.isSymbolicLink()) {
            parsedIndex = JSON.parse(readPrivateFile(idxPath, 'utf8'));
            const stoppedReason = parsedIndex?.captureLimits?.stoppedReason || null;
            const usedBytes = Math.max(Number(parsedIndex?.captureLimits?.bytes || 0), diskTrafficBytes);
            const evCount = Number(parsedIndex?.integrity?.eventCount || 0);
            if (stoppedReason) {
                shouldRotate = true;
                reason = `stopped:${stoppedReason}`;
            } else if (usedBytes >= STUDIO_ROTATE_CAPTURE_BYTES) {
                shouldRotate = true;
                reason = 'near-byte-limit';
            } else if (evCount >= STUDIO_ROTATE_CAPTURE_EVENTS) {
                shouldRotate = true;
                reason = 'near-event-limit';
            }
        }
    } catch {
        if (trafficMeasured.fileCount > 0) {
            shouldRotate = true;
            reason = 'corrupt-index';
        }
    }

    if (!shouldRotate && diskTrafficBytes >= STUDIO_ROTATE_CAPTURE_BYTES) {
        shouldRotate = true;
        reason = 'near-byte-limit';
    }
    if (!shouldRotate && nativeBytes >= STUDIO_ROTATE_NATIVE_BYTES) {
        shouldRotate = true;
        reason = 'native-log-bloat';
    }
    if (!shouldRotate || !hasExistingData) {
        return { rotated: false, reason: null };
    }

    let profileLease = null;
    let deletionLease = null;
    try {
        const location = locateProfile(path.basename(storageInfo.profileDir), path.dirname(storageInfo.profileDir));
        profileLease = acquireProfileLease(location);
        deletionLease = acquireProfileTrafficDeletionLease(storageInfo.profileDir);
    } catch {
        try { if (deletionLease) releaseProfileLease(deletionLease); } catch {}
        try { if (profileLease) releaseProfileLease(profileLease); } catch {}
        return { rotated: false, reason: 'busy' };
    }

    try {
        const archRoot = path.join(storageInfo.profileDir, 'traffic-archives');
        ensurePrivateDirectory(archRoot, { requireOwner: true });
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        const destDir = path.join(archRoot, `${stamp}-${crypto.randomBytes(3).toString('hex')}`);
        ensurePrivateDirectory(destDir, { requireOwner: true });

        const archivedTraffic = path.join(destDir, 'traffic');
        const archivedNative = path.join(destDir, '.native');
        let trafficMoved = false;
        if (fs.existsSync(storageInfo.trafficDir)) {
            fs.renameSync(storageInfo.trafficDir, archivedTraffic);
            trafficMoved = true;
        }
        if (fs.existsSync(storageInfo.nativeDir)) {
            try {
                fs.renameSync(storageInfo.nativeDir, archivedNative);
            } catch (nativeRenameErr) {
                if (trafficMoved) {
                    try { fs.renameSync(archivedTraffic, storageInfo.trafficDir); } catch {}
                }
                throw nativeRenameErr;
            }
            const declaredMozLogs = new Set();
            const collectDeclaredMozLogs = (node) => {
                if (!node || typeof node !== 'object') return;
                if (typeof node.file === 'string' && node.file) declaredMozLogs.add(node.file);
                if (Array.isArray(node.children)) {
                    for (const ch of node.children) collectDeclaredMozLogs(ch);
                }
                if (Array.isArray(node.previous)) {
                    for (const prev of node.previous) collectDeclaredMozLogs(prev);
                }
            };
            collectDeclaredMozLogs(parsedIndex?.integrity?.nativeArtifacts?.neckoMozLog);
            if (parsedIndex?.integrity?.neckoMozLogSha256) {
                declaredMozLogs.add(parsedIndex?.integrity?.neckoMozLogFile || 'necko-pre-tls.moz_log');
            }
            for (const f of fs.readdirSync(archivedNative)) {
                if (!f.includes('.moz_log') && !f.endsWith('moz_log')) continue;
                if (declaredMozLogs.has(f)) continue;
                const fp = path.join(archivedNative, f);
                try {
                    const st = fs.lstatSync(fp, { throwIfNoEntry: false });
                    if (st?.isFile() && st.size > STUDIO_ARCHIVE_OVERSIZED_MOZ_LOG_BYTES) {
                        fs.rmSync(fp, { force: true });
                    }
                } catch {}
            }
        }

        ensurePrivateDirectory(storageInfo.trafficDir, { requireOwner: true });
        ensurePrivateDirectory(storageInfo.payloadsDir, { requireOwner: true });
        ensurePrivateDirectory(storageInfo.nativeDir, PRIVATE_NATIVE_LOG);
        trafficSummaryTailCache.delete(storageInfo.trafficNdjsonPath || path.join(storageInfo.trafficDir, 'traffic.ndjson'));

        // Prune older archives beyond maxArchives (non-fatal)
        try {
            const archives = fs.readdirSync(archRoot, { withFileTypes: true })
                .filter((d) => d.isDirectory() && !d.name.startsWith('.'))
                .map((d) => d.name)
                .sort();
            while (archives.length > maxArchives) {
                const oldest = archives.shift();
                if (oldest) {
                    fs.rmSync(path.join(archRoot, oldest), { recursive: true, force: true });
                }
            }
        } catch {}

        return { rotated: true, reason, archiveDir: destDir };
    } catch (err) {
        console.warn(`[Camoufox Studio] Traffic archive rotation skipped: ${err?.message || err}`);
        try { ensurePrivateDirectory(storageInfo.trafficDir, { requireOwner: true }); } catch {}
        try { ensurePrivateDirectory(storageInfo.payloadsDir, { requireOwner: true }); } catch {}
        try { ensurePrivateDirectory(storageInfo.nativeDir, PRIVATE_NATIVE_LOG); } catch {}
        return { rotated: false, reason: 'error' };
    } finally {
        try { if (deletionLease) releaseProfileLease(deletionLease); } catch {}
        try { if (profileLease) releaseProfileLease(profileLease); } catch {}
    }
}

const NON_RESTORABLE_EPHEMERAL_TAB_URL_RE =
    /(?:^https?:\/\/accounts\.google\.com(?:\/[^?#]*)?\/(?:(?:v3\/)?signin\/(?:challenge|continue|info\/sessionexpired|rejected|recovery)|uplevelingstep|restart)(?:\/|\?|$)|\/cdn-cgi\/challenge-platform\/|\/sorry\/index\b|^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?\/[^?#]*(?:oauth|callback))/i;

const SESSION_TABS_FILENAME = 'session-tabs.json';
const SESSION_TABS_SCHEMA_VERSION = 2;
const MAX_RESTORABLE_SESSION_TABS = 20;
const MAX_MOZLZ4_UNCOMPRESSED_BYTES = 32 * 1024 * 1024;
const TAB_SAVE_DEBOUNCE_MS = 200;
const TAB_CLOSE_CONFIRM_MS = 700;

export function isRestorableSessionTabUrl(rawUrl) {
    if (typeof rawUrl !== 'string') return false;
    const trimmed = rawUrl.trim();
    if (!trimmed || trimmed.length > 4096) return false;
    if (!/^https?:\/\//i.test(trimmed)) return false;
    if (NON_RESTORABLE_EPHEMERAL_TAB_URL_RE.test(trimmed)) return false;
    return true;
}

export function sanitizeSessionTabUrls(urls, maxCount = MAX_RESTORABLE_SESSION_TABS) {
    const deduped = [];
    const seen = new Set();
    for (const raw of Array.isArray(urls) ? urls : []) {
        if (!isRestorableSessionTabUrl(raw)) continue;
        const normalized = raw.trim();
        if (seen.has(normalized)) continue;
        seen.add(normalized);
        deduped.push(normalized);
        if (deduped.length >= maxCount) break;
    }
    return deduped;
}

/**
 * Decode Firefox MozLz4 (`mozLz40\0` + uint32le uncompressed length + raw LZ4 block).
 * Returns null on invalid magic, bounds violation, or malformed stream.
 */
export function decompressMozLz4Buffer(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 12) return null;
    if (
        buf[0] !== 0x6d || buf[1] !== 0x6f || buf[2] !== 0x7a || buf[3] !== 0x4c ||
        buf[4] !== 0x7a || buf[5] !== 0x34 || buf[6] !== 0x30 || buf[7] !== 0x00
    ) {
        return null;
    }
    const uncompressedLen = buf.readUInt32LE(8);
    if (!Number.isFinite(uncompressedLen) || uncompressedLen <= 0 || uncompressedLen > MAX_MOZLZ4_UNCOMPRESSED_BYTES) {
        return null;
    }
    const out = Buffer.allocUnsafe(uncompressedLen);
    let srcPos = 12;
    const srcLen = buf.length;
    let outPos = 0;

    while (srcPos < srcLen) {
        const token = buf[srcPos++];
        let literalLen = token >>> 4;
        if (literalLen === 15) {
            while (true) {
                if (srcPos >= srcLen) return null;
                const extra = buf[srcPos++];
                literalLen += extra;
                if (extra !== 255) break;
            }
        }
        if (srcPos + literalLen > srcLen || outPos + literalLen > uncompressedLen) {
            return null;
        }
        if (literalLen > 0) {
            buf.copy(out, outPos, srcPos, srcPos + literalLen);
            srcPos += literalLen;
            outPos += literalLen;
        }
        if (srcPos >= srcLen) break;
        if (srcPos + 2 > srcLen) return null;
        const offset = buf[srcPos] | (buf[srcPos + 1] << 8);
        srcPos += 2;
        if (offset <= 0 || offset > outPos) return null;

        let matchLen = (token & 0x0f) + 4;
        if ((token & 0x0f) === 15) {
            while (true) {
                if (srcPos >= srcLen) return null;
                const extra = buf[srcPos++];
                matchLen += extra;
                if (extra !== 255) break;
            }
        }
        if (outPos + matchLen > uncompressedLen) return null;
        for (let k = 0; k < matchLen; k++) {
            out[outPos] = out[outPos - offset];
            outPos++;
        }
    }
    return outPos === uncompressedLen ? out : null;
}

export function extractSessionStoreTabUrls(sessionObj, maxCount = MAX_RESTORABLE_SESSION_TABS) {
    if (!sessionObj || typeof sessionObj !== 'object') return [];
    const collectFromWindow = (win) => {
        const urls = [];
        const tabs = Array.isArray(win?.tabs) ? win.tabs : [];
        for (const tab of tabs) {
            const entries = Array.isArray(tab?.entries) ? tab.entries : [];
            if (entries.length === 0) continue;
            const rawIdx = Number(tab?.index);
            const idx = Number.isInteger(rawIdx) && rawIdx >= 1
                ? Math.min(rawIdx - 1, entries.length - 1)
                : entries.length - 1;
            const url = entries[idx]?.url;
            if (typeof url === 'string' && url.trim()) {
                urls.push(url.trim());
            }
        }
        return urls;
    };

    const openWindows = Array.isArray(sessionObj.windows) ? sessionObj.windows : [];
    if (openWindows.length > 0) {
        const urls = [];
        for (const w of openWindows) {
            urls.push(...collectFromWindow(w));
        }
        return sanitizeSessionTabUrls(urls, maxCount);
    }

    // On macOS, clicking the red window-close button moves Window 0 into `_closedWindows[0]`
    // while leaving `windows: []` before the Firefox process exits.
    const closedWindows = Array.isArray(sessionObj._closedWindows) ? sessionObj._closedWindows : [];
    if (closedWindows.length > 0) {
        return sanitizeSessionTabUrls(collectFromWindow(closedWindows[0]), maxCount);
    }
    return [];
}

export function readFirefoxSessionStoreTabs(browserDataDir, maxCount = MAX_RESTORABLE_SESSION_TABS) {
    if (!browserDataDir) return [];
    const candidates = [
        { file: path.join(browserDataDir, 'sessionstore.jsonlz4'), compressed: true },
        { file: path.join(browserDataDir, 'sessionstore.json'), compressed: false },
        { file: path.join(browserDataDir, 'sessionstore-backups', 'recovery.jsonlz4'), compressed: true }
    ];
    for (const candidate of candidates) {
        try {
            if (!fs.existsSync(candidate.file)) continue;
            let jsonText = '';
            if (candidate.compressed) {
                const rawBuf = fs.readFileSync(candidate.file);
                const decoded = decompressMozLz4Buffer(rawBuf);
                if (!decoded) continue;
                jsonText = decoded.toString('utf8');
            } else {
                jsonText = fs.readFileSync(candidate.file, 'utf8');
            }
            const parsed = JSON.parse(jsonText);
            const urls = extractSessionStoreTabUrls(parsed, maxCount);
            if (urls.length > 0) return urls;
        } catch {
            // try next candidate
        }
    }
    return [];
}

export function readSavedSessionTabs(browserDataDir, legacyProfileRoot = null) {
    // 1. Authoritative synced location inside `browser-data/session-tabs.json`
    //    (travels inside cloud sync `.tar.zst` bundles across client/admin devices).
    if (browserDataDir) {
        try {
            const syncedPath = path.join(browserDataDir, SESSION_TABS_FILENAME);
            if (fs.existsSync(syncedPath)) {
                const parsed = JSON.parse(readPrivateFile(syncedPath, 'utf8'));
                if (Array.isArray(parsed?.urls)) {
                    return sanitizeSessionTabUrls(parsed.urls);
                }
            }
        } catch {
            // fall through to synced sessionstore / legacy recovery
        }
    }

    // 2. Synced Firefox `browser-data/sessionstore.jsonlz4` (including macOS red-X `_closedWindows[0]`).
    //    Checked BEFORE local-only `<profileRoot>/session-tabs.json` so profiles pulled from cloud
    //    (pushed by older clients before v2 `browser-data/session-tabs.json`) always follow the
    //    remote snapshot rather than stale local-only legacy files.
    const sessionStoreTabs = readFirefoxSessionStoreTabs(browserDataDir);
    if (sessionStoreTabs.length > 0) {
        return sessionStoreTabs;
    }

    // 3. Legacy pre-v2 local-only fallback in `<profileRoot>/session-tabs.json`.
    if (legacyProfileRoot && path.resolve(legacyProfileRoot) !== path.resolve(browserDataDir || '')) {
        try {
            const legacyPath = path.join(legacyProfileRoot, SESSION_TABS_FILENAME);
            if (fs.existsSync(legacyPath)) {
                const parsed = JSON.parse(readPrivateFile(legacyPath, 'utf8'));
                if (Array.isArray(parsed?.urls)) {
                    return sanitizeSessionTabUrls(parsed.urls);
                }
            }
        } catch {
            // non-fatal legacy read failure
        }
    }

    return [];
}

export function persistSessionTabs(browserDataDir, urls, legacyProfileRoot = null) {
    try {
        const clean = sanitizeSessionTabUrls(urls);
        const payload = `${JSON.stringify({
            version: SESSION_TABS_SCHEMA_VERSION,
            updatedAt: new Date().toISOString(),
            urls: clean
        }, null, 2)}\n`;
        if (browserDataDir) {
            writePrivateFile(
                path.join(browserDataDir, SESSION_TABS_FILENAME),
                payload,
                { requireOwner: true }
            );
        }
        if (legacyProfileRoot && path.resolve(legacyProfileRoot) !== path.resolve(browserDataDir || '')) {
            writePrivateFile(
                path.join(legacyProfileRoot, SESSION_TABS_FILENAME),
                payload,
                { requireOwner: true }
            );
        }
    } catch {
        // non-fatal session tab persistence
    }
}

export function createSessionTabTracker({
    browserDataDir,
    profileRoot = null,
    initialSavedTabs = [],
    hasAuthoritativeSyncedFile = false,
    getPages,
    isClosing = () => false,
    persistFn = persistSessionTabs,
    nowFn = () => Date.now(),
    saveDebounceMs = TAB_SAVE_DEBOUNCE_MS,
    closeConfirmMs = TAB_CLOSE_CONFIRM_MS
} = {}) {
    let tabPersistTimer = null;
    let pendingRestoreUrls = [];
    const restoredTabFallbackUrls = new Map();
    let lastPageClosedAtMs = 0;
    let lastKnownOpenTabUrls = sanitizeSessionTabUrls(initialSavedTabs);
    let lastPersistedTabKey = hasAuthoritativeSyncedFile || lastKnownOpenTabUrls.length === 0
        ? JSON.stringify(lastKnownOpenTabUrls)
        : null;

    const persistIfChanged = (urls, { force = false } = {}) => {
        const clean = sanitizeSessionTabUrls(urls);
        const key = JSON.stringify(clean);
        if (!force && key === lastPersistedTabKey) return false;
        persistFn(browserDataDir, clean, profileRoot);
        lastPersistedTabKey = key;
        lastKnownOpenTabUrls = clean;
        return true;
    };

    const collectPersistedTabUrls = (livePages) => {
        const collected = [];
        for (const p of Array.isArray(livePages) ? livePages : []) {
            let cur = '';
            try {
                cur = String(p?.url?.() || '').trim();
            } catch {
                cur = '';
            }
            if (isRestorableSessionTabUrl(cur)) {
                collected.push(cur);
            } else if (restoredTabFallbackUrls.has(p)) {
                collected.push(restoredTabFallbackUrls.get(p));
            }
        }
        if (pendingRestoreUrls.length > 0) {
            collected.push(...pendingRestoreUrls);
        }
        return sanitizeSessionTabUrls(collected);
    };

    const clearTimer = () => {
        if (tabPersistTimer) {
            clearTimeout(tabPersistTimer);
            tabPersistTimer = null;
        }
    };

    const isShrinkRelativeToKnown = (urls) => {
        if (urls.length < lastKnownOpenTabUrls.length) return true;
        for (const prev of lastKnownOpenTabUrls) {
            if (!urls.includes(prev)) return true;
        }
        return false;
    };

    const runScheduledSave = () => {
        tabPersistTimer = null;
        if (isClosing()) return;
        let livePages = null;
        try {
            livePages = getPages?.();
        } catch {
            return;
        }
        // When all pages are gone (e.g. macOS red-X window close or Cmd+Q teardown),
        // NEVER overwrite saved tabs with an empty list.
        if (!Array.isArray(livePages) || livePages.length === 0) return;

        const urls = collectPersistedTabUrls(livePages);
        const shrinking = isShrinkRelativeToKnown(urls);
        if (shrinking) {
            const elapsedSinceClose = nowFn() - lastPageClosedAtMs;
            if (lastPageClosedAtMs > 0 && elapsedSinceClose < closeConfirmMs - 50) {
                const remainingWait = Math.max(50, closeConfirmMs - elapsedSinceClose);
                tabPersistTimer = setTimeout(runScheduledSave, remainingWait);
                tabPersistTimer.unref?.();
                return;
            }
            // Window remained alive with >=1 page for the full close-confirm window:
            // user explicitly clicked × on a tab (not the whole browser window).
            persistIfChanged(urls);
            return;
        }

        if (urls.length > 0) {
            persistIfChanged(urls);
        }
    };

    const scheduleSave = ({ reason = 'navigate' } = {}) => {
        if (isClosing()) return;
        clearTimer();
        const isClose = reason === 'close';
        const delayMs = isClose ? closeConfirmMs : saveDebounceMs;
        tabPersistTimer = setTimeout(runScheduledSave, delayMs);
        tabPersistTimer.unref?.();
    };

    const onPageNavigated = (page, navUrl) => {
        if (isRestorableSessionTabUrl(navUrl)) {
            restoredTabFallbackUrls.delete(page);
        }
        scheduleSave({ reason: 'navigate' });
    };

    const onPageOpened = () => {
        scheduleSave({ reason: 'open' });
    };

    const onPageClosed = (page) => {
        lastPageClosedAtMs = nowFn();
        restoredTabFallbackUrls.delete(page);
        scheduleSave({ reason: 'close' });
    };

    const setPendingRestoreUrls = (urls) => {
        pendingRestoreUrls = sanitizeSessionTabUrls(urls);
    };

    const markRestoreTabOpened = (url, page) => {
        pendingRestoreUrls = pendingRestoreUrls.filter((u) => u !== url);
        if (page) {
            let cur = '';
            try { cur = String(page.url?.() || '').trim(); } catch { cur = ''; }
            if (!isRestorableSessionTabUrl(cur)) {
                restoredTabFallbackUrls.set(page, url);
            }
        }
    };

    const flushNow = ({ explicitStop = false, fromCloseEvent = false } = {}) => {
        clearTimer();
        // When triggered by browser/window close events (`pwContext.on('close')` or macOS
        // red-X `remainingPages === 0`), pages are already tearing down. Live navigations
        // were already persisted while open, so never overwrite with partial teardown state.
        if (fromCloseEvent) return false;
        let livePages = null;
        try {
            livePages = getPages?.();
        } catch {
            return false;
        }
        if (!Array.isArray(livePages) || livePages.length === 0) return false;
        const urls = collectPersistedTabUrls(livePages);
        if (explicitStop) {
            return persistIfChanged(urls);
        }
        if (urls.length > 0 && !isShrinkRelativeToKnown(urls)) {
            return persistIfChanged(urls);
        }
        return false;
    };

    const dispose = () => {
        clearTimer();
        restoredTabFallbackUrls.clear();
    };

    return {
        persistIfChanged,
        collectPersistedTabUrls,
        scheduleSave,
        onPageNavigated,
        onPageOpened,
        onPageClosed,
        setPendingRestoreUrls,
        markRestoreTabOpened,
        flushNow,
        dispose,
        getPendingRestoreUrls: () => [...pendingRestoreUrls],
        getLastKnownOpenTabUrls: () => [...lastKnownOpenTabUrls]
    };
}

function openTunnelViaHttpConnectRelay(relayPort, targetHost, targetPort = 443, timeoutMs = 10_000) {
    return new Promise((resolve, reject) => {
        let settled = false;
        const rawSocket = net.connect({ host: '127.0.0.1', port: Number(relayPort), noDelay: true });
        const finishError = (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try { rawSocket.destroy(); } catch {}
            reject(err);
        };
        const timer = setTimeout(() => {
            finishError(new Error('Proxy relay CONNECT timed out'));
        }, timeoutMs);
        timer.unref?.();

        let headerBuf = Buffer.alloc(0);
        const onData = (chunk) => {
            headerBuf = Buffer.concat([headerBuf, chunk]);
            const endIdx = headerBuf.indexOf('\r\n\r\n');
            if (endIdx === -1) {
                if (headerBuf.length > 16384) {
                    finishError(new Error('Oversized proxy CONNECT response'));
                }
                return;
            }
            rawSocket.removeListener('data', onData);
            const statusLine = headerBuf.subarray(0, endIdx).toString('latin1').split('\r\n')[0] || '';
            if (!/^HTTP\/1\.[01]\s+200\b/i.test(statusLine)) {
                finishError(new Error(`Proxy relay CONNECT failed: ${statusLine || 'empty response'}`));
                return;
            }
            const extra = headerBuf.subarray(endIdx + 4);
            if (extra.length > 0) rawSocket.unshift(extra);
            settled = true;
            clearTimeout(timer);
            resolve(rawSocket);
        };

        rawSocket.once('connect', () => {
            rawSocket.on('data', onData);
            rawSocket.write(
                `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\nProxy-Connection: close\r\n\r\n`
            );
        });
        rawSocket.once('end', () => finishError(new Error('Proxy relay closed connection during HTTP CONNECT')));
        rawSocket.once('close', () => finishError(new Error('Proxy relay closed connection during HTTP CONNECT')));
        rawSocket.once('error', (err) => finishError(err));
    });
}

function openTunnelViaSocks5Relay(relayPort, targetHost, targetPort = 443, timeoutMs = 10_000) {
    return new Promise((resolve, reject) => {
        const hostBuf = Buffer.from(String(targetHost || ''), 'utf8');
        if (hostBuf.length === 0 || hostBuf.length > 255) {
            reject(new Error('Invalid target host for SOCKS5 relay'));
            return;
        }
        let settled = false;
        let stage = 'greeting';
        let buf = Buffer.alloc(0);
        const rawSocket = net.connect({ host: '127.0.0.1', port: Number(relayPort), noDelay: true });
        const finishError = (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try { rawSocket.destroy(); } catch {}
            reject(err);
        };
        const timer = setTimeout(() => {
            finishError(new Error('Proxy relay SOCKS5 CONNECT timed out'));
        }, timeoutMs);
        timer.unref?.();

        const onData = (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            if (stage === 'greeting') {
                if (buf.length < 2) return;
                const ver = buf[0];
                const method = buf[1];
                buf = buf.subarray(2);
                if (ver !== 0x05 || method !== 0x00) {
                    finishError(new Error(`Proxy relay SOCKS5 greeting rejected (ver=${ver}, method=${method})`));
                    return;
                }
                stage = 'connect';
                const reqBuf = Buffer.alloc(7 + hostBuf.length);
                reqBuf[0] = 0x05;
                reqBuf[1] = 0x01; // CONNECT
                reqBuf[2] = 0x00;
                reqBuf[3] = 0x03; // DOMAINNAME
                reqBuf[4] = hostBuf.length;
                hostBuf.copy(reqBuf, 5);
                reqBuf.writeUInt16BE(Number(targetPort), 5 + hostBuf.length);
                rawSocket.write(reqBuf);
            }
            if (stage === 'connect') {
                if (buf.length < 4) return;
                if (buf[0] !== 0x05) {
                    finishError(new Error(`Proxy relay SOCKS5 invalid reply version (${buf[0]})`));
                    return;
                }
                if (buf[1] !== 0x00) {
                    finishError(new Error(`Proxy relay SOCKS5 CONNECT failed (rep=${buf[1]})`));
                    return;
                }
                const atyp = buf[3];
                let need = 4;
                if (atyp === 0x01) {
                    need = 4 + 4 + 2;
                } else if (atyp === 0x04) {
                    need = 4 + 16 + 2;
                } else if (atyp === 0x03) {
                    if (buf.length < 5) return;
                    need = 4 + 1 + buf[4] + 2;
                } else {
                    finishError(new Error(`Proxy relay SOCKS5 unsupported ATYP (${atyp})`));
                    return;
                }
                if (buf.length < need) return;
                rawSocket.removeListener('data', onData);
                const extra = buf.subarray(need);
                if (extra.length > 0) rawSocket.unshift(extra);
                settled = true;
                clearTimeout(timer);
                resolve(rawSocket);
            }
        };

        rawSocket.once('connect', () => {
            rawSocket.on('data', onData);
            rawSocket.write(Buffer.from([0x05, 0x01, 0x00]));
        });
        rawSocket.once('end', () => finishError(new Error('Proxy relay closed connection during SOCKS5 handshake')));
        rawSocket.once('close', () => finishError(new Error('Proxy relay closed connection during SOCKS5 handshake')));
        rawSocket.once('error', (err) => finishError(err));
    });
}

function upgradeRawSocketToTls(rawSocket, targetHost, timeoutMs = 10_000) {
    return new Promise((resolve, reject) => {
        let settled = false;
        const tlsSocket = tls.connect({
            socket: rawSocket,
            servername: targetHost
        });
        const finishError = (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            try { tlsSocket.destroy(); } catch {}
            try { rawSocket.destroy(); } catch {}
            reject(err);
        };
        const timer = setTimeout(() => {
            finishError(new Error('TLS handshake via proxy relay timed out'));
        }, timeoutMs);
        timer.unref?.();

        tlsSocket.once('secureConnect', () => {
            if (settled) {
                try { tlsSocket.destroy(); } catch {}
                return;
            }
            settled = true;
            clearTimeout(timer);
            resolve(tlsSocket);
        });
        tlsSocket.once('error', (err) => finishError(err));
        tlsSocket.once('close', () => finishError(new Error('TLS socket closed before secureConnect')));
    });
}

async function openHttpsSocketViaLocalRelay(
    relayPort,
    targetHost,
    targetPort = 443,
    timeoutMs = 10_000,
    { relayKind = null, relayEngine = null } = {}
) {
    const kind = String(relayKind || '').trim().toLowerCase();
    const isSocks5 = kind === 'socks5' || kind === 'socks5h';
    const isMixed = relayEngine === 'xfrpc-netd';
    const protocols = isSocks5
        ? (isMixed ? ['socks5', 'http'] : ['socks5'])
        : (isMixed ? ['http', 'socks5'] : ['http']);

    let lastErr = null;
    for (const proto of protocols) {
        const startedAt = Date.now();
        try {
            const rawSocket = proto === 'socks5'
                ? await openTunnelViaSocks5Relay(relayPort, targetHost, targetPort, timeoutMs)
                : await openTunnelViaHttpConnectRelay(relayPort, targetHost, targetPort, timeoutMs);
            const elapsed = Date.now() - startedAt;
            const remainingMs = Math.max(2500, timeoutMs - elapsed);
            return await upgradeRawSocketToTls(rawSocket, targetHost, remainingMs);
        } catch (err) {
            lastErr = err;
        }
    }
    throw lastErr || new Error('Proxy relay tunnel failed');
}

const GOOGLE_TRANSLATE_ENDPOINTS = [
    {
        host: 'translate.googleapis.com',
        buildPath: (targetLang) => `/translate_a/t?client=gtx&sl=auto&tl=${encodeURIComponent(targetLang)}`
    },
    {
        host: 'clients5.google.com',
        buildPath: (targetLang) => `/translate_a/t?client=dict-chrome-ex&sl=auto&tl=${encodeURIComponent(targetLang)}`
    }
];

async function requestGoogleTranslateEndpoint(
    texts,
    {
        targetLang = 'zh-CN',
        relayPort = null,
        relayKind = null,
        relayEngine = null,
        useProfileRelay = false,
        endpoint = GOOGLE_TRANSLATE_ENDPOINTS[0]
    } = {}
) {
    const formBody = texts.map((t) => `q=${encodeURIComponent(t)}`).join('&');
    const bodyBuf = Buffer.from(formBody, 'utf8');
    const targetHost = endpoint.host;
    const targetPath = endpoint.buildPath(targetLang);
    // Isolate HUD translation from the target profile's residential proxy exit IP by default so
    // Node/OpenSSL TLS traffic never co-mingles with the browser's Gecko TLS fingerprint on the same exit IP.
    const preopenedTls = (useProfileRelay && relayPort)
        ? await openHttpsSocketViaLocalRelay(relayPort, targetHost, 443, 12_000, { relayKind, relayEngine })
        : null;

    let rawJson;
    try {
        rawJson = await new Promise((resolve, reject) => {
            let settled = false;
            const done = (fn, val) => {
                if (settled) return;
                settled = true;
                fn(val);
            };
            const req = https.request(
                {
                    hostname: targetHost,
                    port: 443,
                    path: targetPath,
                    method: 'POST',
                    timeout: 14_000,
                    ...(preopenedTls ? { createConnection: () => preopenedTls, agent: false } : {}),
                    headers: {
                        'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
                        'Content-Length': bodyBuf.length,
                        'Accept': 'application/json,text/plain,*/*',
                        'User-Agent': 'CamoufoxStudioTranslate/1.0',
                        'Connection': 'close'
                    }
                },
                (res) => {
                    const chunks = [];
                    res.on('data', (c) => chunks.push(c));
                    res.on('end', () => {
                        const txt = Buffer.concat(chunks).toString('utf8');
                        if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
                            done(resolve, txt);
                        } else {
                            const err = new Error(`Google Translate HTTP ${res.statusCode || 0}`);
                            err.httpStatus = res.statusCode || 0;
                            done(reject, err);
                        }
                    });
                    res.on('error', (err) => done(reject, err));
                }
            );
            req.on('timeout', () => {
                const err = new Error('Google Translate request timed out');
                err.code = 'translate_timeout';
                req.destroy(err);
            });
            req.on('error', (err) => done(reject, err));
            req.end(bodyBuf);
        });
    } finally {
        if (preopenedTls && !preopenedTls.destroyed) {
            try { preopenedTls.destroy(); } catch {}
        }
    }

    const parsed = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) return texts;
    return texts.map((orig, idx) => {
        const item = parsed[idx];
        if (typeof item === 'string') return item;
        if (Array.isArray(item) && typeof item[0] === 'string') return item[0];
        return orig;
    });
}

async function googleTranslateBatch(texts, { targetLang = 'zh-CN', relayPort = null, relayKind = null, relayEngine = null, useProfileRelay = false } = {}) {
    if (!Array.isArray(texts) || texts.length === 0) return [];
    let lastErr = null;
    for (let attempt = 0; attempt < GOOGLE_TRANSLATE_ENDPOINTS.length; attempt += 1) {
        const endpoint = GOOGLE_TRANSLATE_ENDPOINTS[attempt];
        try {
            return await requestGoogleTranslateEndpoint(texts, {
                targetLang,
                relayPort,
                relayKind,
                relayEngine,
                useProfileRelay,
                endpoint
            });
        } catch (err) {
            lastErr = err;
            if (attempt + 1 < GOOGLE_TRANSLATE_ENDPOINTS.length) {
                await new Promise((r) => setTimeout(r, 250));
            }
        }
    }
    throw lastErr || new Error('Google Translate failed');
}

function withTranslateStepTimeout(promise, ms, label = 'evaluate') {
    let timer = null;
    return Promise.race([
        promise,
        new Promise((_, reject) => {
            timer = setTimeout(() => {
                const err = new Error(`页面响应超时（${label} > ${ms}ms）`);
                err.code = 'translate_page_timeout';
                reject(err);
            }, ms);
            timer.unref?.();
        })
    ]).finally(() => {
        if (timer) clearTimeout(timer);
    });
}

function classifyTranslateError(err) {
    const msg = String(err?.message || err || '');
    const httpStatus = Number(err?.httpStatus || 0);
    if (httpStatus === 429 || /HTTP 429/i.test(msg)) {
        return { code: 'translate_rate_limited', message: '谷歌翻译接口限流（HTTP 429），请稍后重试或切换代理出口' };
    }
    if (httpStatus === 403 || /HTTP 403/i.test(msg)) {
        return { code: 'translate_forbidden', message: '当前代理出口访问谷歌翻译被拒（HTTP 403）' };
    }
    if (err?.code === 'translate_timeout' || /timed out|timeout/i.test(msg)) {
        return { code: 'translate_timeout', message: '谷歌翻译请求超时（代理链路较慢或目标不可达）' };
    }
    if (/SOCKS5|Proxy relay|ECONNREFUSED|ECONNRESET|TLS socket closed/i.test(msg)) {
        return { code: 'translate_proxy_error', message: `代理中继连接谷歌翻译失败：${msg}` };
    }
    return { code: 'translate_upstream_failed', message: `谷歌翻译失败：${msg || '未知错误'}` };
}

async function translateProfileActivePage(state, { profileId, targetLang = 'zh-CN' } = {}) {
    const id = String(profileId || '').trim();
    if (!id) throw new RpcError(400, '缺少环境 ID');
    const session = activeLocalProcesses.get(id);
    if (!session || session.closing) {
        throw new RpcError(409, '请先手动打开该环境的浏览器窗口后再点击翻译', 'window_not_open');
    }
    if (!session.pwContext) {
        throw new RpcError(409, '当前窗口处于降级直启模式，不支持页内无痕翻译', 'direct_launch_unsupported');
    }

    const pages = session.pwContext.pages().filter((p) => {
        try {
            const u = p.url() || '';
            return u && !u.startsWith('about:') && !u.startsWith('moz-extension:');
        } catch {
            return false;
        }
    });
    if (pages.length === 0) {
        return { ok: true, mode: 'empty', translatedCount: 0 };
    }

    const webPages = pages.filter((p) => {
        try {
            const u = p.url() || '';
            return !u.startsWith('file:');
        } catch {
            return true;
        }
    });
    const probeOrder = webPages.length > 0 ? [...webPages, ...pages.filter((p) => !webPages.includes(p))] : pages;
    let targetPage = webPages.length > 0 ? webPages[webPages.length - 1] : pages[pages.length - 1];
    let firstVisibleWebPage = null;
    let firstVisibleAnyPage = null;
    for (let i = probeOrder.length - 1; i >= 0; i -= 1) {
        const candidate = probeOrder[i];
        try {
            const stateInfo = await withTranslateStepTimeout(
                candidate.evaluate(() => ({
                    visible: document.visibilityState === 'visible',
                    focused: typeof document.hasFocus === 'function' ? document.hasFocus() : false
                })),
                1500,
                'probe-visibility'
            );
            const isWeb = !(candidate.url() || '').startsWith('file:');
            if (stateInfo?.visible && stateInfo?.focused) {
                targetPage = candidate;
                firstVisibleWebPage = isWeb ? candidate : firstVisibleWebPage;
                firstVisibleAnyPage = candidate;
                break;
            }
            if (stateInfo?.visible) {
                if (isWeb && !firstVisibleWebPage) firstVisibleWebPage = candidate;
                if (!firstVisibleAnyPage) firstVisibleAnyPage = candidate;
            }
        } catch {
            // Skip stalled or navigating tabs instead of hanging the entire translation
        }
    }
    if (firstVisibleWebPage) {
        targetPage = firstVisibleWebPage;
    } else if (firstVisibleAnyPage) {
        targetPage = firstVisibleAnyPage;
    }

    session.translatedPages ??= new WeakMap();
    const currentUrl = targetPage.url() || '';
    const prevState = session.translatedPages.get(targetPage) || null;
    const activeReversePairs = prevState?.active && prevState.url === currentUrl ? prevState.reversePairs : [];

    // Include the main frame plus live child frames (e.g. embedded Google Account / OAuth / payment iframes)
    const candidateFrames = (() => {
        try {
            const all = typeof targetPage.frames === 'function' ? targetPage.frames() : [targetPage.mainFrame()];
            return all
                .filter((f) => {
                    try {
                        if (!f || (typeof f.isDetached === 'function' && f.isDetached())) return false;
                        const u = f.url() || '';
                        return !u.startsWith('about:') && !u.startsWith('moz-extension:');
                    } catch {
                        return false;
                    }
                })
                .slice(0, 12);
        } catch {
            return [targetPage];
        }
    })();
    const liveFrames = candidateFrames.length > 0 ? candidateFrames : [targetPage];

    const domScanEval = (existingReversePairs) => {
        const reverseLookup = new Map(Array.isArray(existingReversePairs) ? existingReversePairs : []);
        const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'CODE', 'PRE', 'TEXTAREA', 'SVG', 'MATH', 'OPTION']);
        const uniqueForeign = [];
        const seen = new Set();
        let alreadyTranslatedHits = 0;

        const isMostlyCjkOrNonTranslatable = (core) => {
            if (!core || core.length < 2 || core.length > 1600) return true;
            if (/^(?:https?:\/\/|[^\s@]+@[^\s@]+\.[^\s@]+|[\d\s.,:%$€£¥+\-*/=()[\]#@!?;:'"|\\<>~`^&_]+)$/i.test(core)) {
                return true;
            }
            const letters = core.match(/[\p{L}]/gu) || [];
            if (letters.length === 0) return true;
            const cjk = core.match(/[\p{Script=Han}]/gu) || [];
            return cjk.length / letters.length >= 0.65;
        };

        const isElementVisible = (el) => {
            if (!el || el.nodeType !== 1) return false;
            if (el.closest?.('[contenteditable="true"], [translate="no"], .notranslate')) return false;
            let cur = el;
            while (cur && cur.nodeType === 1) {
                const style = window.getComputedStyle?.(cur);
                if (style) {
                    if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse') {
                        return false;
                    }
                    if (style.display === 'contents') {
                        cur = cur.parentElement;
                        continue;
                    }
                }
                if (typeof cur.checkVisibility === 'function') {
                    try {
                        return cur.checkVisibility({ checkOpacity: false, checkVisibilityCSS: true });
                    } catch {}
                }
                return cur.getClientRects?.().length > 0;
            }
            return true;
        };

        const recordString = (core) => {
            if (!core) return;
            if (reverseLookup.has(core)) {
                alreadyTranslatedHits += 1;
                return;
            }
            if (isMostlyCjkOrNonTranslatable(core)) return;
            if (!seen.has(core) && uniqueForeign.length < 320) {
                seen.add(core);
                uniqueForeign.push(core);
            }
        };

        const walkRoot = (root) => {
            if (!root) return;
            const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
            let node;
            while ((node = walker.nextNode())) {
                if (node.nodeType === 1) {
                    if (node.shadowRoot) {
                        walkRoot(node.shadowRoot);
                    }
                    continue;
                }
                const parent = node.parentElement;
                if (!parent || SKIP_TAGS.has(parent.tagName) || !isElementVisible(parent)) continue;
                recordString((node.nodeValue || '').trim());
            }
            if (typeof root.querySelectorAll === 'function') {
                for (const el of root.querySelectorAll('input[placeholder], textarea[placeholder], input[type="submit"][value], input[type="button"][value]')) {
                    if (!isElementVisible(el)) continue;
                    const attrName = el.hasAttribute('placeholder') ? 'placeholder' : 'value';
                    recordString((el.getAttribute(attrName) || '').trim());
                }
            }
        };

        if (document.body) {
            walkRoot(document.body);
        }
        return { uniqueForeign, alreadyTranslatedHits };
    };

    const mergedUniqueForeign = [];
    const mergedSeen = new Set();
    let totalAlreadyTranslatedHits = 0;
    const activeFrames = [];
    for (const frame of liveFrames) {
        try {
            const scan = await withTranslateStepTimeout(
                frame.evaluate(domScanEval, activeReversePairs),
                3500,
                'dom-scan'
            );
            activeFrames.push(frame);
            totalAlreadyTranslatedHits += Number(scan?.alreadyTranslatedHits || 0);
            for (const s of scan?.uniqueForeign || []) {
                if (!mergedSeen.has(s) && mergedUniqueForeign.length < 320) {
                    mergedSeen.add(s);
                    mergedUniqueForeign.push(s);
                }
            }
        } catch {
            // Skip cross-origin / stalled / detached frame
        }
    }

    // Smart Toggle: if already translated on this URL and no meaningful new foreign blocks appeared, restore original text!
    if (
        prevState?.active &&
        prevState.url === currentUrl &&
        totalAlreadyTranslatedHits > 0 &&
        mergedUniqueForeign.length <= 2
    ) {
        const restoreEval = (reversePairs) => {
            const rev = new Map(reversePairs);
            let count = 0;
            const walkRestore = (root) => {
                if (!root) return;
                const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
                let node;
                while ((node = walker.nextNode())) {
                    if (node.nodeType === 1) {
                        if (node.shadowRoot) walkRestore(node.shadowRoot);
                        continue;
                    }
                    const raw = node.nodeValue || '';
                    const core = raw.trim();
                    if (core && rev.has(core)) {
                        const lead = raw.match(/^\s*/)?.[0] || '';
                        const trail = raw.match(/\s*$/)?.[0] || '';
                        node.nodeValue = `${lead}${rev.get(core)}${trail}`;
                        count += 1;
                    }
                }
                if (typeof root.querySelectorAll === 'function') {
                    for (const el of root.querySelectorAll('input[placeholder], textarea[placeholder], input[type="submit"][value], input[type="button"][value]')) {
                        const attrName = el.hasAttribute('placeholder') ? 'placeholder' : 'value';
                        const core = (el.getAttribute(attrName) || '').trim();
                        if (core && rev.has(core)) {
                            el.setAttribute(attrName, rev.get(core));
                            count += 1;
                        }
                    }
                }
            };
            if (document.body) walkRestore(document.body);
            return count;
        };

        let restoredCount = 0;
        for (const frame of activeFrames) {
            try {
                restoredCount += Number(
                    await withTranslateStepTimeout(frame.evaluate(restoreEval, prevState.reversePairs), 3500, 'dom-restore')
                ) || 0;
            } catch {}
        }
        prevState.active = false;
        return { ok: true, mode: 'restored', translatedCount: restoredCount, url: currentUrl };
    }

    const sourceList = mergedUniqueForeign;
    if (sourceList.length === 0) {
        return { ok: true, mode: 'already_zh', translatedCount: 0, url: currentUrl };
    }

    const chunks = [];
    let curChunk = [];
    let curChars = 0;
    for (const str of sourceList) {
        if (curChunk.length >= 45 || (curChars + str.length > 2800 && curChunk.length > 0)) {
            chunks.push(curChunk);
            curChunk = [];
            curChars = 0;
        }
        curChunk.push(str);
        curChars += str.length;
    }
    if (curChunk.length > 0) chunks.push(curChunk);

    const translatedChunks = new Array(chunks.length);
    const chunkErrors = [];
    const concurrency = Math.min(3, chunks.length);
    let cursor = 0;
    await Promise.all(
        Array.from({ length: concurrency }, async () => {
            while (cursor < chunks.length) {
                const idx = cursor++;
                try {
                    // Use neutral server-side translate transport (never route Node/OpenSSL traffic
                    // through the target profile's residential relay exit IP).
                    translatedChunks[idx] = await googleTranslateBatch(chunks[idx], {
                        targetLang,
                        useProfileRelay: false
                    });
                } catch (err) {
                    chunkErrors.push(err);
                    translatedChunks[idx] = null;
                }
            }
        })
    );

    const succeededCount = translatedChunks.filter(Array.isArray).length;
    if (succeededCount === 0 && chunkErrors.length > 0) {
        const classified = classifyTranslateError(chunkErrors[0]);
        throw new RpcError(502, classified.message, classified.code);
    }

    const forwardPairs = [];
    const reverseMap = new Map(prevState?.url === currentUrl ? prevState.reversePairs : []);
    chunks.forEach((chunk, cIdx) => {
        const out = translatedChunks[cIdx] || [];
        chunk.forEach((src, sIdx) => {
            const zh = String(out[sIdx] ?? '').trim();
            if (zh && zh !== src) {
                forwardPairs.push([src, zh]);
                reverseMap.set(zh, src);
            }
        });
    });

    const applyEval = (pairs) => {
        const fwd = new Map(pairs);
        const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'CODE', 'PRE', 'TEXTAREA', 'SVG', 'MATH', 'OPTION']);
        let count = 0;
        const walkApply = (root) => {
            if (!root || fwd.size === 0) return;
            const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
            let node;
            while ((node = walker.nextNode())) {
                if (node.nodeType === 1) {
                    if (node.shadowRoot) walkApply(node.shadowRoot);
                    continue;
                }
                const parent = node.parentElement;
                if (!parent || SKIP_TAGS.has(parent.tagName)) continue;
                if (parent.closest?.('[contenteditable="true"], [translate="no"], .notranslate')) continue;
                const raw = node.nodeValue || '';
                const core = raw.trim();
                if (core && fwd.has(core)) {
                    const lead = raw.match(/^\s*/)?.[0] || '';
                    const trail = raw.match(/\s*$/)?.[0] || '';
                    node.nodeValue = `${lead}${fwd.get(core)}${trail}`;
                    count += 1;
                }
            }
            if (typeof root.querySelectorAll === 'function') {
                for (const el of root.querySelectorAll('input[placeholder], textarea[placeholder], input[type="submit"][value], input[type="button"][value]')) {
                    const attrName = el.hasAttribute('placeholder') ? 'placeholder' : 'value';
                    const core = (el.getAttribute(attrName) || '').trim();
                    if (core && fwd.has(core)) {
                        el.setAttribute(attrName, fwd.get(core));
                        count += 1;
                    }
                }
            }
        };
        if (document.body && fwd.size > 0) walkApply(document.body);
        return count;
    };

    let replacedNodes = 0;
    for (const frame of activeFrames) {
        try {
            replacedNodes += Number(
                await withTranslateStepTimeout(frame.evaluate(applyEval, forwardPairs), 3500, 'dom-apply')
            ) || 0;
        } catch {}
    }

    session.translatedPages.set(targetPage, {
        url: currentUrl,
        reversePairs: [...reverseMap.entries()],
        active: true
    });

    return {
        ok: true,
        mode: 'translated',
        translatedCount: replacedNodes || forwardPairs.length,
        url: currentUrl,
        partial: chunkErrors.length > 0
    };
}

async function debugInspectProfile(state, { profileId, action = null, targetUrl = null } = {}) {
    const id = String(profileId || '').trim();
    if (!id) throw new RpcError(400, '缺少环境 ID');
    const session = activeLocalProcesses.get(id);
    if (!session || !session.pwContext) {
        return { ok: false, error: 'no_pwContext', sessionAlive: Boolean(session) };
    }
    const allPages = session.pwContext.pages();
    if (targetUrl && allPages.length > 0) {
        try {
            await allPages[allPages.length - 1].goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 15000 });
        } catch {}
    }
    let downgradeActionResult = null;
    if (action === 'click_downgrade') {
        downgradeActionResult = await downgradeGoogleQrForProfile(state, { profileId: id });
    }
    const pageReports = [];
    for (let i = 0; i < allPages.length; i++) {
        const p = allPages[i];
        try {
            const url = p.url();
            const title = await p.title().catch(() => '');
            const report = await p.evaluate(() => {
                const images = Array.from(document.querySelectorAll('img')).map((img) => ({
                    src: (img.src || '').slice(0, 100),
                    w: img.clientWidth,
                    h: img.clientHeight,
                    alt: img.alt || ''
                }));
                const canvases = Array.from(document.querySelectorAll('canvas')).map((c) => ({
                    w: c.width,
                    h: c.height,
                    cw: c.clientWidth,
                    ch: c.clientHeight
                }));
                const bodySnippet = (document.body ? document.body.innerText || '' : '').slice(0, 400);

                return {
                    images,
                    canvases,
                    bodySnippet
                };
            });
            pageReports.push({
                pageIndex: i,
                url,
                title,
                qrDowngraded: Boolean(session.downgradedPages?.has(p)),
                actionResult: downgradeActionResult,
                ...report
            });
        } catch (err) {
            pageReports.push({ pageIndex: i, url: p.url(), error: err.message });
        }
    }
    return { ok: true, profileId: id, totalPages: allPages.length, pages: pageReports };
}

function purgeLegacyAppGlobalExtensions(executablePath) {
    if (!executablePath) return;
    try {
        const isMacApp = executablePath.includes('/Contents/MacOS/');
        const appResourcesDir = isMacApp
            ? path.resolve(path.dirname(executablePath), '..', 'Resources')
            : path.dirname(executablePath);
        const browserQrXpi = path.join(appResourcesDir, 'browser', 'extensions', 'google-qr-sms-helper@camoufox.local.xpi');
        const distQrXpi = path.join(appResourcesDir, 'distribution', 'extensions', 'google-qr-sms-helper@camoufox.local.xpi');
        for (const legacyAppXpi of [distQrXpi, browserQrXpi]) {
            try {
                if (fs.existsSync(legacyAppXpi)) {
                    fs.rmSync(legacyAppXpi, { force: true });
                }
            } catch {
                // ignore read-only app bundles or permission errors
            }
        }
    } catch {
        // non-fatal legacy XPI cleanup
    }
}

function resolveRouteInterceptionEnabled({
    blocklists = [],
    qrHelperEnabled = false,
    hasProxyRelay = false,
    trafficRecorder = null,
    envCfgValues = null,
    options = {},
    cloudMode = CLOUD_MODE
} = {}) {
    if (cloudMode) return true;
    if (options?.enableRouteInterception !== undefined) {
        return Boolean(options.enableRouteInterception);
    }
    const envRaw = envCfgValues?.CAMOUFOX_ROUTE_INTERCEPTION ?? process.env.CAMOUFOX_ROUTE_INTERCEPTION;
    if (envRaw === 'true' || envRaw === '1') return true;
    if (envRaw === 'false' || envRaw === '0') return false;
    // On direct (no-proxy) profiles there is no transport-layer proxy relay to block loopback/RFC1918
    // port scans, so keep the Juggler route guard enabled to prevent local daemon/LAN exposure.
    if (!hasProxyRelay) return true;
    const hasBlocklists = Array.isArray(blocklists) && blocklists.some((entry) => String(entry || '').trim().length > 0);
    // On proxied profiles where proxy-relay/netd enforces transport-layer loopback/RFC1918 blocking
    // (with network.proxy.no_proxies_on='' + allow_hijacking_localhost=true), omit global pwContext.route()
    // unless blocklists or qrHelperEnabled require it so Firefox HTTP caching stays enabled!
    return Boolean(hasBlocklists || qrHelperEnabled);
}

async function launchLocalBrowserWindow(profile, preset, proxy, profilesDir, networkConfig = {}, projectName = '', options = {}) {
    const launchKey = String(profile?.id || '');
    if (launchKey && inFlightLaunches.has(launchKey)) {
        return inFlightLaunches.get(launchKey);
    }

    let timeoutTimer = null;
    let promiseSettled = false;
    const abortController = new AbortController();

    const launchPromise = launchLocalBrowserWindowImpl(
        profile,
        preset,
        proxy,
        profilesDir,
        networkConfig,
        projectName,
        { ...options, abortSignal: abortController.signal }
    );

    let promise;
    const timeoutPromise = new Promise((_, reject) => {
        timeoutTimer = setTimeout(() => {
            if (!promiseSettled) {
                console.warn(`[Camoufox Studio] launchLocalBrowserWindow timed out after ${IN_FLIGHT_LAUNCH_TIMEOUT_MS / 1000}s for profile ${launchKey}; aborting and clearing in-flight lock.`);
                try { abortController.abort(); } catch {}
                if (launchKey && inFlightLaunches.get(launchKey) === promise) {
                    inFlightLaunches.delete(launchKey);
                }
                reject(new RpcError(
                    504,
                    `环境 #${profile?.serial_number || profile?.id || launchKey} 启动超时（${IN_FLIGHT_LAUNCH_TIMEOUT_MS / 1000}s），已释放启动锁，请重试。`,
                    'launch_timeout'
                ));
            }
        }, IN_FLIGHT_LAUNCH_TIMEOUT_MS);
        timeoutTimer.unref?.();
    });

    promise = Promise.race([launchPromise, timeoutPromise])
        .finally(() => {
            promiseSettled = true;
            if (timeoutTimer) {
                clearTimeout(timeoutTimer);
                timeoutTimer = null;
            }
            if (launchKey && inFlightLaunches.get(launchKey) === promise) {
                inFlightLaunches.delete(launchKey);
            }
        });
    // Prevent unhandled rejection if launchPromise finishes/throws after timeout cancellation
    void launchPromise.catch(() => {});

    if (launchKey) {
        inFlightLaunches.set(launchKey, promise);
    }
    return promise;
}

function clampXulStoreWindowBounds(browserDataDir, outerW, outerH) {
    if (!browserDataDir || !Number.isFinite(Number(outerW)) || !Number.isFinite(Number(outerH))) return false;
    try {
        const xulStorePath = path.join(browserDataDir, 'xulstore.json');
        if (!fs.existsSync(xulStorePath)) return false;
        const xulRaw = fs.readFileSync(xulStorePath, 'utf8');
        const xulObj = JSON.parse(xulRaw);
        const mainWin = xulObj?.['chrome://browser/content/browser.xhtml']?.['main-window'];
        if (!mainWin || typeof mainWin !== 'object') return false;
        const maxWinW = Math.max(800, Math.floor(Number(outerW)));
        const maxWinH = Math.max(BROWSER_CHROME_HEIGHT + 200, Math.floor(Number(outerH)));
        let xulChanged = false;
        const curW = Number(mainWin.width);
        const curH = Number(mainWin.height);
        if (Number.isFinite(curW) && curW > maxWinW) {
            mainWin.width = String(maxWinW);
            xulChanged = true;
        }
        if (Number.isFinite(curH) && curH > maxWinH) {
            mainWin.height = String(maxWinH);
            xulChanged = true;
        }
        if (mainWin.sizemode === 'maximized' || mainWin.sizemode === 'fullscreen') {
            mainWin.sizemode = 'normal';
            xulChanged = true;
        }
        if (xulChanged) {
            writePrivateFile(xulStorePath, JSON.stringify(xulObj), { requireOwner: true });
        }
        return xulChanged;
    } catch {
        return false;
    }
}

async function launchLocalBrowserWindowImpl(profile, preset, proxy, profilesDir, networkConfig = {}, projectName = '', options = {}) {
    const effectiveStrictNoDirect = options?.strictNoDirectEgress !== undefined
        ? Boolean(options.strictNoDirectEgress)
        : STRICT_NO_DIRECT_EGRESS;
    const effectiveCloudMode = options?.cloudMode !== undefined
        ? Boolean(options.cloudMode)
        : CLOUD_MODE;
    if (effectiveStrictNoDirect && (!proxy || !proxy.host || !proxy.port || proxy.kind === 'wireguard')) {
        throw new RpcError(
            409,
            `服务器已全局禁用直连出口（无直通模式），环境 #${profile?.serial_number || profile?.name || profile?.id} 必须绑定有效代理后才能启动。`,
            'err.noProxy'
        );
    }
    const abortSignal = options?.abortSignal || null;
    const isLaunchCancelled = () => Boolean(abortSignal?.aborted);
    let browser = detectLocalBrowser();
    if (!browser) {
        try {
            browser = await ensureCamoufoxEngineInstalledBackground();
        } catch (err) {
            throw new RpcError(
                503,
                `Camoufox 反检测内核尚未就绪且自动安装失败（${err?.message || err}）。请执行 npm run setup:camoufox 重试。`,
                'no_browser_binary'
            );
        }
    }
    if (browser?.executable) {
        try {
            await ensureBundledFontsHydrated(browser.executable);
        } catch (err) {
            console.warn(`[Camoufox Studio] Proceeding after bundled fonts hydration warning: ${err?.message || err}`);
        }
    }
    if (isLaunchCancelled()) {
        throw new RpcError(504, `环境 #${profile?.serial_number || profile?.id} 启动已超时取消。`, 'launch_timeout');
    }

    const profileRoot = resolveSafeProfilePath(profilesDir, profile.id);
    ensurePrivateDirectory(profileRoot, { requireOwner: true });
    const geoLocale = resolveProfileGeoAndLocale(profile, preset, proxy);
    syncDiskProfileMetadata(profilesDir, profile, preset, geoLocale, proxy);

    // Store Browser-<serial>.app, start.html, and Camoufox browser-data on the INTERNAL boot volume
    // so macOS TCC never triggers "access files on a removable volume" while keeping numbered Dock icons!
    const runtimeRoot = getInternalProfileRuntimeRoot(profile.id, profileRoot);
    const browserDataDir = path.join(runtimeRoot, 'browser-data');
    const profileTmpDir = path.join(runtimeRoot, 'tmp');
    ensurePrivateDirectory(browserDataDir, { requireOwner: true });
    ensurePrivateDirectory(profileTmpDir, { requireOwner: true });
    // Clear any stale prefs.js overrides that could conflict with fresh user.js UA/geo/proxy/WebGPU/DPR/CPU/history settings
    try {
        const prefsJsPath = path.join(browserDataDir, 'prefs.js');
        if (fs.existsSync(prefsJsPath)) {
            const rawPrefs = fs.readFileSync(prefsJsPath, 'utf8');
            const stalePrefRegex = /general\.(?:useragent\.override|cpu_identity|autoScroll)|devtools\.policy\.disabled|media\.libvpx\.realtime_only|media\.navigator\.streams\.fake|media\.navigator\.permission\.disabled|media\.getdisplaymedia\.screencapturekit\.|intl\.locale\.requested|intl\.accept_languages|geo\.(?:enabled|provider\.)|permissions\.default\.(?:geo|camera|microphone)|dom\.(?:enable_performance|reporting\.enabled|webgpu\.enabled|webserial\.enabled|gamepad\.enabled|battery\.enabled|vibrator\.enabled|webmidi\.enabled|vr\.enabled|webxr\.enabled|push\.|private-attribution\.)|device\.sensors\.enabled|layout\.css\.(?:devPixelsPerPx|prefers-color-scheme\.content-override)|layout\.word_select\.eat_space_to_next_word|layout\.scrollbars\.click_and_hold_track\.continue_to_end|gfx\.(?:blacklist\.webgpu|font_rendering\.fallback\.async)|webgl\.(?:force-enabled|forbid-software|enable-webgl2|disabled)|font\.system\.whitelist|javascript\.options\.use_ucrt_math|widget\.non-native-theme\.|layout\.scrollbar\.|ui\.(?:scrollToClick|systemUsesDarkTheme|useOverlayScrollbars)|mousewheel\.system_scroll_override\.enabled|middlemouse\.(?:paste|scrollbarPosition)|full-screen-api\.transition-duration\.(?:enter|leave)|slider\.snapMultiplier|dom\.quotaManager\.temporaryStorage\.fixedLimit|privacy\.(?:resistFingerprinting|reduceTimerPrecision|baselineFingerprintingProtection\.overrides|clearOnShutdown|sanitize\.sanitizeOnShutdown|partition\.network_state|bounceTrackingProtection\.)|places\.history\.enabled|browser\.(?:places\.|urlbar\.|formfill\.enable|startup\.page|startup\.homepage|sessionstore\.|send_pings|discovery\.enabled|ping-centre\.telemetry|safebrowsing\.downloads\.remote\.enabled|tabs\.crashReporting\.sendReport|newtabpage\.activity-stream\..*telemetry)|app\.(?:normandy\.enabled|shield\.optoutstudies\.enabled)|toolkit\.telemetry\.|breakpad\.reportURL|network\.(?:sslkeylog_warning|protocol-handler\.|dns\.disableIPv6|dns\.disablePrefetch|trr\.mode|http\.http3\.|http\.connection-retry-timeout|http\.speculative-parallel-limit|http\.referer\.|prefetch-next|predictor\.|cookie\.cookieBehavior|proxy\.)|media\.peerconnection\.ice\.|extensions\.(?:autoDisableScopes|enabledScopes|startupScanScopes|install\.requireSecureURI|installDistroAddons|experiments\.enabled|webextensions\.restrictedDomains|installedDistroAddon\.)|xpinstall\.signatures\.required/;
            const cleanedPrefs = rawPrefs
                .split(/\r?\n/)
                .filter((line) => !stalePrefRegex.test(line))
                .join('\n');
            if (cleanedPrefs !== rawPrefs) {
                writePrivateFile(prefsJsPath, cleanedPrefs, { requireOwner: true });
            }
        }
    } catch {
        // ignore prefs cleanup error
    }
    // Purge legacy pre-granted geolocation permissions (`geo=1`) from permissions.sqlite so
    // navigator.permissions.query({ name: 'geolocation' }) stays at natural "prompt" instead of "granted"
    try {
        const permsDbPath = path.join(browserDataDir, 'permissions.sqlite');
        if (fs.existsSync(permsDbPath)) {
            const db = new DatabaseSync(permsDbPath);
            try {
                const hasLegacyGeoGrant = db
                    .prepare("SELECT 1 FROM moz_perms WHERE type = 'geo' AND permission = 1 LIMIT 1")
                    .get();
                if (hasLegacyGeoGrant) {
                    db.exec("DELETE FROM moz_perms WHERE type = 'geo' AND permission = 1");
                }
            } finally {
                db.close();
            }
        }
    } catch {
        // ignore permissions.sqlite cleanup error
    }

    // Synchronize profile extensions and clean corrupted/stale addon caches ONLY when addon state changes
    const activeState = loadState();
    const profileAddonsList = activeState.extensions?.[profile.id] || [];
    const enabledExtIds = new Set(profileAddonsList.map((x) => x.id));
    try {
        const extProfileDir = path.join(browserDataDir, 'extensions');
        fs.mkdirSync(extProfileDir, { recursive: true });
        let addonCacheInvalidated = false;

        const catalogueExtIds = readExtensionCatalogue()
            .map((entry) => String(entry?.id || '').trim())
            .filter(Boolean);
        const managedExtIds = [...new Set([...catalogueExtIds, ...enabledExtIds])];
        const managedGeckoEntries = managedExtIds.map((extId) => ({
            extId,
            geckoId: getExtensionGeckoId(extId),
            enabled: enabledExtIds.has(extId)
        }));

        // Deploy enabled extensions directly to profile extensions directory; remove disabled managed XPIs
        for (const { extId, geckoId, enabled } of managedGeckoEntries) {
            const target = path.join(extProfileDir, `${geckoId}.xpi`);
            if (enabled) {
                const xpiSrc = resolveExtensionXpi(extId);
                if (xpiSrc && fs.existsSync(xpiSrc)) {
                    const srcStat = fs.statSync(xpiSrc);
                    let needCopy = true;
                    if (fs.existsSync(target)) {
                        const dstStat = fs.statSync(target);
                        if (srcStat.size === dstStat.size && Math.abs(srcStat.mtimeMs - dstStat.mtimeMs) < 1000) {
                            needCopy = false;
                        }
                    }
                    if (needCopy) {
                        fs.copyFileSync(xpiSrc, target);
                        try {
                            fs.utimesSync(target, srcStat.atime, srcStat.mtime);
                        } catch {}
                        addonCacheInvalidated = true;
                    }
                }
            } else if (fs.existsSync(target)) {
                fs.rmSync(target, { force: true });
                addonCacheInvalidated = true;
            }
        }

        // Ensure enabled extension entries in extensions.json are active and disabled ones are pruned
        const extJsonPath = path.join(browserDataDir, 'extensions.json');
        if (fs.existsSync(extJsonPath)) {
            try {
                const extData = JSON.parse(fs.readFileSync(extJsonPath, 'utf8'));
                let modified = false;
                if (Array.isArray(extData.addons)) {
                    for (const { geckoId, enabled } of managedGeckoEntries) {
                        if (enabled) {
                            // Purge shadowed app-global entries so only app-profile remains active
                            const beforeLen = extData.addons.length;
                            extData.addons = extData.addons.filter(
                                (addon) => !(addon.id === geckoId && addon.location && addon.location !== 'app-profile')
                            );
                            if (extData.addons.length !== beforeLen) modified = true;
                            let foundProfileAddon = false;
                            for (const addon of extData.addons) {
                                if (addon.id === geckoId) {
                                    foundProfileAddon = true;
                                    if (!addon.active || !addon.visible || addon.userDisabled || addon.appDisabled || addon.embedderDisabled || addon.softDisabled) {
                                        addon.active = true;
                                        addon.visible = true;
                                        addon.userDisabled = false;
                                        addon.appDisabled = false;
                                        addon.embedderDisabled = false;
                                        addon.softDisabled = false;
                                        modified = true;
                                    }
                                }
                            }
                            if (!foundProfileAddon) {
                                addonCacheInvalidated = true;
                            }
                        } else {
                            const beforeLen = extData.addons.length;
                            extData.addons = extData.addons.filter((addon) => addon.id !== geckoId);
                            if (extData.addons.length !== beforeLen) modified = true;
                        }
                    }
                }
                if (modified) {
                    writePrivateFile(extJsonPath, JSON.stringify(extData) + '\n', { requireOwner: true });
                    addonCacheInvalidated = true;
                }
            } catch {}
        } else if (enabledExtIds.size > 0) {
            addonCacheInvalidated = true;
        }

        // Only clear Firefox addon startup caches when extension XPI or extensions.json changed,
        // preserving warm Gecko startupCache/webext.sc.lz4 on routine launches
        if (addonCacheInvalidated) {
            for (const staleFile of [
                path.join(browserDataDir, 'addonStartup.json.lz4'),
                path.join(browserDataDir, 'startupCache', 'addonStartup.json.lz4'),
                path.join(browserDataDir, 'startupCache', 'webext.sc.lz4')
            ]) {
                try {
                    if (fs.existsSync(staleFile)) {
                        fs.rmSync(staleFile, { force: true });
                    }
                } catch {}
            }
        }
    } catch {
        // non-fatal profile extensions sync
    }

    const hasSyncedSessionTabsFile = fs.existsSync(path.join(browserDataDir, SESSION_TABS_FILENAME));
    const savedSessionTabs = readSavedSessionTabs(browserDataDir, profileRoot);
    // Migrate legacy/sessionstore-recovered tabs into synced `browser-data/session-tabs.json`
    // immediately so even a short session or cross-device sync preserves them.
    if (!hasSyncedSessionTabsFile && savedSessionTabs.length > 0) {
        persistSessionTabs(browserDataDir, savedSessionTabs, profileRoot);
    }
    const startUrls = Array.isArray(profile.start_urls)
        ? profile.start_urls.map((u) => String(u || '').trim()).filter(Boolean)
        : [];

    if (proxy?.kind === 'wireguard') {
        throw new RpcError(
            502,
            `环境 #${profile.serial_number || profile.id} 配置了 WireGuard 代理，请先将其挂载为本地 SOCKS5/HTTP 入口；已阻止直连启动以防泄漏本地 IP。`,
            'wireguard_unsupported'
        );
    }

    // Check macOS ephemeral port range health once (read-only warning if sysctl portrange.first < 49152)
    checkMacOsEphemeralPortRange();

    const anticipatedStartPageUrl = pathToFileURL(path.join(runtimeRoot, 'start.html')).href;

    // Clean legacy app-global XPIs from the base Camoufox.app BEFORE ensureProfileDockExecutable clones it
    // so profiles with extensions disabled never inherit stale app-global extensions.
    purgeLegacyAppGlobalExtensions(browser.executable);

    // 开关：环境变量或标记文件（Tauri 拉起 bridge 时无法注入 env）
    const pinnedRelayOn = process.env.CAMOUFOX_PINNED_RELAY === '1'
        || fs.existsSync(path.join(os.homedir(), '.camoufox-pinned-relay'));
    const px = activeState.proxies.find((item) => item.id === profile.proxy_id);
    const usePinnedRelayForProfile = Boolean(
        pinnedRelayOn &&
        px &&
        px.kind !== 'wireguard' &&
        px.host &&
        px.port
    );

    // Run UDP STUN precheck + per-profile netd/nexus-doh engine (or pinned relay), macOS Dock .app wrapper,
    // and Camoufox fingerprint bundle generation concurrently instead of sequentially!
    const cloudProtectedPorts = effectiveCloudMode ? getCloudProtectedPorts() : [];
    const studioLocalProtectedPorts = [getBoundServerPort(), PORT, 5274, ...cloudProtectedPorts]
        .filter((p) => Number.isInteger(p) && p > 0);
    const allowLocalLoopbackCallbacks = !effectiveCloudMode;
    profileRuntimeProxyAlerts.delete(profile.id);
    let effectiveNetworkConfig = networkConfig || null;
    const networkTask = (async () => {
        effectiveNetworkConfig = await resolveEffectiveNetworkConfigForProxy(proxy, networkConfig);
        if (usePinnedRelayForProfile) {
            const normalizedNetCfg = normalizeNetworkConfig(effectiveNetworkConfig);
            const shouldBlockUdp = normalizedNetCfg.udp_mode === 'block-udp';
            const existing = pinnedRelays.get(profile.id);
            if (existing && !existing.closed) {
                existing.isPinnedRelay = true;
                existing.setUpstream(px);
                existing.updateTargetPolicy?.({
                    protectedPorts: studioLocalProtectedPorts,
                    allowLoopbackCallbacks: allowLocalLoopbackCallbacks
                });
                return existing;
            }
            if (existing && existing.closed) {
                pinnedRelays.delete(profile.id);
            }
            const created = await startLocalProxyRelay(px, { blockUdp: shouldBlockUdp });
            if (created) {
                created.isPinnedRelay = true;
                created.updateTargetPolicy?.({
                    protectedPorts: studioLocalProtectedPorts,
                    allowLoopbackCallbacks: allowLocalLoopbackCallbacks
                });
                pinnedRelays.set(profile.id, created);
                return created;
            }
        }
        return startProfileNetworkEngine(
            profile.id,
            proxy,
            effectiveNetworkConfig,
            {
                extraProtectedPorts: studioLocalProtectedPorts,
                allowLoopbackCallbacks: allowLocalLoopbackCallbacks,
                onProxyRuntimeError: (errInfo) => recordProfileRuntimeProxyAlert(profile, errInfo),
                onProxyRuntimeRecovered: () => {
                    profileRuntimeProxyAlerts.delete(profile.id);
                }
            }
        );
    })();
    const dockTask = (browser.kind === 'firefox' || browser.kind === 'camoufox')
        ? ensureProfileDockExecutable(runtimeRoot, browser, profile)
        : Promise.resolve({ executable: browser.executable, appPath: null, icnsPath: null });
    const warmBundleTask = browser.kind === 'camoufox'
        ? buildCamoufoxLaunchBundle({
            profile,
            preset,
            proxy,
            relay: null,
            executablePath: browser.executable,
            browserMajor: browser.majorVersion,
            browserKind: browser.kind,
            geoLocale,
            headless: false,
            homepageUrl: anticipatedStartPageUrl,
            profileTmpDir,
            display: options.display,
            cloudMode: effectiveCloudMode,
            isPinnedRelay: usePinnedRelayForProfile
        }).catch(() => null)
        : Promise.resolve(null);

    const ipReputationTask = (proxy && proxy.kind !== 'wireguard' && proxy.host && proxy.port)
        ? ensureProxyIpReputationBeforeLaunch(px || proxy, activeState, {
            expectedTimezone: geoLocale.timezone || null,
            dohEnabled: Boolean(effectiveNetworkConfig?.doh_enabled !== false),
            timeoutSec: 5
        }).catch(() => (px || proxy)?.last_reputation || null)
        : Promise.resolve(null);

    const [relaySettled, brandedSettled, , ipReputationSettled] = await Promise.allSettled([
        networkTask,
        dockTask,
        warmBundleTask,
        ipReputationTask
    ]);
    const ipReputation = ipReputationSettled?.status === 'fulfilled'
        ? (ipReputationSettled.value || (px || proxy)?.last_reputation || null)
        : ((px || proxy)?.last_reputation || null);
    if (relaySettled.status === 'rejected') {
        const relayErr = relaySettled.reason;
        try {
            const errMsg = String(relayErr?.message || relayErr || '');
            const isNetd = effectiveNetworkConfig?.engine === 'xfrpc-netd' || /netd|nexus-doh|doh/i.test(errMsg);
            getAdminTelemetry().capture({
                level: 'error',
                category: isNetd ? 'netd-boot' : 'browser-launch',
                message: errMsg || 'Profile network engine failed to start',
                error: relayErr instanceof Error ? relayErr : null,
                context: {
                    profileId: profile?.id || null,
                    profileName: profile?.name || null,
                    serialNumber: profile?.serial_number ?? null,
                    proxy: sanitizeProxyForTelemetry(proxy),
                    networkConfig: effectiveNetworkConfig || null,
                    exitCode: relayErr?.exitCode ?? null,
                    signal: relayErr?.signal ?? null,
                    netdStderr: relayErr?.netdStderr ?? null,
                    netdBin: relayErr?.netdBin ?? null,
                    pluginsDir: relayErr?.pluginsDir ?? null
                }
            });
            if (relayErr && typeof relayErr === 'object') {
                try { relayErr.__telemetryCaptured = true; } catch {}
            }
        } catch {
            // Telemetry capture must never mask the real launch error
        }
        throw relayErr;
    }
    let relay = relaySettled.value;
    const isPinnedRelayInstance = Boolean(relay && pinnedRelays.get(profile.id) === relay);
    if (isLaunchCancelled()) {
        if (!isPinnedRelayInstance) {
            try { await relay?.close?.(); } catch {}
        }
        throw new RpcError(504, `环境 #${profile?.serial_number || profile?.id} 启动已超时取消。`, 'launch_timeout');
    }
    const branded = brandedSettled.status === 'fulfilled' && brandedSettled.value
        ? brandedSettled.value
        : { executable: browser.executable, appPath: null, icnsPath: null };
    let sessionRegistered = false;
    try {
        // Fail-closed: if this profile is configured with a proxy, NEVER allow a direct fallback that leaks local IP!
        if (proxy && proxy.host && proxy.port && !relay) {
            throw new RpcError(
                502,
                `环境 #${profile.serial_number || profile.id} 的本地代理中继启动失败，已阻止直连启动以防泄漏本地 IP。`,
                'proxy_relay_failed'
            );
        }
        const effectiveProxy = relay || proxy;

        const executable = branded.executable || browser.executable;
        const dockIcnsPath = branded.icnsPath || null;

        // Single-path extension hygiene: purge legacy app-global / distribution copies on the cloned app too
        // so addons load exclusively from per-profile browser-data/extensions/*.xpi when enabled.
        purgeLegacyAppGlobalExtensions(executable);

        const envCfg = readEditableEnv();
        const recordTrafficEnabled = options.recordTraffic !== undefined
            ? Boolean(options.recordTraffic)
            : envCfg.values.CAMOUFOX_RECORD_TRAFFIC !== 'false' && process.env.CAMOUFOX_RECORD_TRAFFIC !== 'false';
        const recordBodiesEnabled = envCfg.values.CAMOUFOX_RECORD_BODIES !== 'false' && process.env.CAMOUFOX_RECORD_BODIES !== 'false';
        const recordWireLogEnabled = envCfg.values.CAMOUFOX_RECORD_WIRE_LOG !== 'false' && process.env.CAMOUFOX_RECORD_WIRE_LOG !== 'false';
        // Default SSLKEYLOGFILE off in interactive Studio windows unless explicitly enabled (CAMOUFOX_SSLKEYLOG=true)
        // so Firefox 159 Services.env.exists("SSLKEYLOGFILE") stays false across #identity-popup, about:preferences & Glean
        const sslKeyLogEnabled = options.sslKeyLog !== undefined
            ? Boolean(options.sslKeyLog)
            : envCfg.values.CAMOUFOX_SSLKEYLOG === 'true' || process.env.CAMOUFOX_SSLKEYLOG === 'true';
        const neckoMozLogEnabled = options.neckoMozLog !== undefined
            ? Boolean(options.neckoMozLog)
            : envCfg.values.CAMOUFOX_NECKO_MOZ_LOG !== 'false' && process.env.CAMOUFOX_NECKO_MOZ_LOG !== 'false';
        const configuredMaxBodyBytes = Number.parseInt(
            String(envCfg.values.CAMOUFOX_TRAFFIC_MAX_BODY_BYTES || process.env.CAMOUFOX_TRAFFIC_MAX_BODY_BYTES || ''),
            10
        );

        const launchBundle = await buildCamoufoxLaunchBundle({
            profile,
            preset,
            proxy,
            relay,
            // Align executablePath with warmBundleTask (`browser.executable`) so bundleCoreCacheKey
            // hits the warmed entry instead of missing on the per-profile cloned Dock .app path.
            executablePath: browser.executable,
            browserMajor: browser.majorVersion,
            browserKind: browser.kind,
            geoLocale,
            headless: false,
            homepageUrl: anticipatedStartPageUrl,
            profileTmpDir,
            display: options.display,
            cloudMode: effectiveCloudMode,
            isPinnedRelay: usePinnedRelayForProfile
        });

        // Clamp persisted xulstore.json window bounds directly against launchBundle's resolved
        // outerWidth/outerHeight (not raw effectiveScreenW) so reopened windows never get innerWidth > outerWidth.
        if (launchBundle.geometry?.window) {
            clampXulStoreWindowBounds(
                browserDataDir,
                launchBundle.geometry.window.outerWidth,
                launchBundle.geometry.window.outerHeight
            );
        }

        // Generate local startup dashboard (`start.html`) with live 18-vector runtime & hardware coherence self-audit as Tab 1
        const effectiveHardwarePresetForAudit = geoLocale.effectiveGpuPreset || preset;
        const willInjectVirtualCamera = Boolean(
            browser.kind === 'camoufox'
            && options.preferNativeOpen !== true
            && isPackageEntryResolvable('playwright-core', import.meta)
            && resolveProfileCameraOptions(profile)
        );
        const startPagePath = writeProfileStartPage(runtimeRoot, {
            profile,
            preset,
            proxy: px || proxy,
            relay,
            projectName,
            ipReputation,
            browserKind: browser.kind,
            browserVersion: browser.version || '',
            expectedSpec: {
                browserKind: browser.kind,
                uaMajor: browser.majorVersion || null,
                os: preset.os,
                cloudMode: Boolean(effectiveCloudMode),
                country: geoLocale.country || null,
                expectedPublicIp: isVerifiedPublicExitIpv4(proxy) ? String(proxy.last_ip).trim() : null,
                ipv4OnlyProxy: launchBundle.firefoxUserPrefs?.['network.dns.disableIPv6'] === true,
                forbidWebSerial: launchBundle.firefoxUserPrefs?.['dom.webserial.enabled'] === false,
                cores: geoLocale.effectiveCores,
                gpuVendor: launchBundle.effectiveWebglVendor || geoLocale.effectiveGpuVendor,
                gpuRenderer: launchBundle.effectiveWebglRenderer || geoLocale.effectiveGpuRenderer,
                screenW: launchBundle.geometry?.screen?.width ?? geoLocale.effectiveScreenW,
                screenH: launchBundle.geometry?.screen?.height ?? geoLocale.effectiveScreenH,
                dpr: launchBundle.geometry?.window?.devicePixelRatio ?? geoLocale.effectiveDpr,
                timezone: geoLocale.timezone,
                primaryLang: geoLocale.primaryLang,
                languages: geoLocale.languages,
                canvasNoiseActive: Boolean(launchBundle.canvasNoiseActive),
                webcamLabel: launchBundle.spoofedMediaSummary?.webcamLabel || null,
                micLabel: launchBundle.spoofedMediaSummary?.micLabel || null,
                ...(launchBundle.spoofedMediaSummary
                    ? {
                        expectWebcam: Boolean(launchBundle.spoofedMediaSummary.webcamLabel),
                        expectMic: Boolean(launchBundle.spoofedMediaSummary.micLabel)
                    }
                    : {}),
                cameraInjected: willInjectVirtualCamera,
                fakeMediaStreams: Boolean(launchBundle.spoofedMediaSummary?.fakeMediaStreams),
                audioOutputLatency: launchBundle.spoofedMediaSummary?.audioOutputLatency ?? null,
                deviceModel: preset.deviceModel || null,
                cpuModel: geoLocale.effectiveCpuModel || effectiveHardwarePresetForAudit.cpuModel || preset.cpuModel || null,
                cpuManufacturer: geoLocale.effectiveCpuManufacturer || null,
                gpuModel: effectiveHardwarePresetForAudit.gpuModel || preset.gpuModel || null,
                ramGb: profile?.overrides?.memory_gb ?? preset.ramGb ?? null,
                storageGb: preset.storageGb ?? null,
                architecture: geoLocale.effectiveArchitecture || effectiveHardwarePresetForAudit.architecture || preset.architecture || null,
                osVersion: preset.osVersion || null,
                maxTouchPoints: typeof geoLocale.resolvedHardware?.maxTouchPoints === 'number'
                    ? geoLocale.resolvedHardware.maxTouchPoints
                    : (typeof preset.maxTouchPoints === 'number' ? preset.maxTouchPoints : null),
                webgpuAdapterInfo: effectiveHardwarePresetForAudit.webgl?.GPUAdapterInfo || preset.webgl?.GPUAdapterInfo || null
            }
        });
        const startPageUrl = pathToFileURL(startPagePath).href;
        const targetUrls = savedSessionTabs.length > 0
            ? [startPageUrl, ...savedSessionTabs]
            : [startPageUrl, ...sanitizeSessionTabUrls(startUrls)];

        // Avoid unnecessary persistent `distribution/policies.json` mutation (which puts Firefox into
        // Enterprise Policy mode) unless explicitly required by cloud kiosk policy (`CAMOUFOX_CLOUD_KIOSK_POLICIES=1`).
        // Per-profile user.js, CAMOU_PREFS, Playwright route/navigation guards, and nftables enforce lockdown.
        if (effectiveCloudMode && process.env.CAMOUFOX_CLOUD_KIOSK_POLICIES === '1') {
            writeCloudFirefoxPolicies(executable);
        }

        if (browser.kind === 'firefox' || browser.kind === 'camoufox') {
            writeFirefoxUserJs(browserDataDir, launchBundle.firefoxUserPrefs, {
                allowUnsignedExtensions: enabledExtIds.size > 0
            });
            writeFirefoxUserChrome(browserDataDir, { profile, projectName });
        }

        // Prepare per-profile Pre-TLS traffic recorder & native SSLKEYLOGFILE / Necko MOZ_LOG paths
        let storageInfo = null;
        let trafficRecorder = null;
        let nativeLogEnv = launchBundle.env;
        try {
            storageInfo = ensureProfileStorage(profile.id, profilesDir);
            if (recordTrafficEnabled && storageInfo) {
                rotateProfileTrafficIfNeeded(storageInfo);
                let nativeLogsClosed = false;
                trafficRecorder = new CamoufoxTrafficRecorder({
                    profileId: profile.id,
                    trafficDir: storageInfo.trafficDir,
                    profileNativeDir: storageInfo.nativeDir,
                    trustedLocal: true,
                    nativeLogsAreClosed: () => nativeLogsClosed,
                    sslKeyLog: sslKeyLogEnabled,
                    sslKeyLogPath: sslKeyLogEnabled ? storageInfo.sslKeyLogPath : null,
                    preTlsWireLogPath: storageInfo.preTlsWireLogPath,
                    neckoMozLog: neckoMozLogEnabled,
                    neckoMozLogPath: neckoMozLogEnabled ? storageInfo.neckoMozLogPath : null,
                    harPath: storageInfo.harPath,
                    os: preset.os,
                    proxyServer: proxy?.host ? `${proxy.kind || 'socks5'}://${proxy.host}:${proxy.port}` : null,
                    accountEmail: resolveProfileAttributionEmail(profile),
                    recordBodies: recordBodiesEnabled,
                    recordWireLog: recordWireLogEnabled,
                    ...(Number.isSafeInteger(configuredMaxBodyBytes) && configuredMaxBodyBytes >= 1
                        ? { maxBodyBytes: configuredMaxBodyBytes }
                        : {}),
                    maxCaptureBytes: STUDIO_MAX_CAPTURE_BYTES
                });
                trafficRecorder._markNativeClosed = () => { nativeLogsClosed = true; };
                prepareNativeLogs(storageInfo, {
                    sslKeyLog: sslKeyLogEnabled,
                    neckoMozLog: neckoMozLogEnabled,
                    harPath: storageInfo.harPath,
                    sslKeyLogPath: trafficRecorder.sslKeyLogPath,
                    neckoMozLogPath: trafficRecorder.neckoMozLogPath
                });
                await trafficRecorder.flushSummary({ nativeLogsClosed: false });
                nativeLogEnv = buildNativeLogEnvironment(launchBundle.env, {
                    sslKeyLogPath: trafficRecorder.sslKeyLogPath,
                    neckoMozLogPath: trafficRecorder.neckoMozLogPath,
                    neckoMozLogModules: DEFAULT_STUDIO_NECKO_MOZ_LOG_MODULES
                });
                // libnss3 _PR_GetEnv("SSLKEYLOGFILE") returns non-NULL "" when SSLKEYLOGFILE='' is in envp!
                // Deleting disabled env keys ensures Services.env.exists("SSLKEYLOGFILE") === false in Firefox 159.
                if (!sslKeyLogEnabled || !trafficRecorder.sslKeyLogPath) {
                    delete nativeLogEnv.SSLKEYLOGFILE;
                }
                if (!neckoMozLogEnabled || !trafficRecorder.neckoMozLogPath) {
                    delete nativeLogEnv.MOZ_LOG_FILE;
                    delete nativeLogEnv.MOZ_LOG;
                }
            }
        } catch (recErr) {
            console.warn(`[Camoufox Studio] TrafficRecorder init warning for ${profile.id}: ${recErr?.message || recErr}`);
            if (trafficRecorder) {
                try { await trafficRecorder.abandon(); } catch {}
            }
            trafficRecorder = null;
        }

        const effectiveDisplay = typeof options?.display === 'string' && /^:[0-9]+(?:\.[0-9]+)?$/.test(options.display.trim())
            ? options.display.trim()
            : null;
        if (effectiveDisplay || effectiveCloudMode) {
            nativeLogEnv = {
                ...nativeLogEnv,
                ...(effectiveDisplay ? { DISPLAY: effectiveDisplay } : {}),
                GDK_BACKEND: 'x11',
                MOZ_ENABLE_WAYLAND: '0'
            };
            delete nativeLogEnv.WAYLAND_DISPLAY;
        }

        const launchedAtMs = Date.now();
        let pollTimer = null;
        let flushTimer = null;
        let closingPromise = null;
        const session = {
            profileId: profile.id,
            profileName: profile.name || '',
            name: profile.name || '',
            profile: { id: profile.id, name: profile.name || '' },
            child: null,
            pid: null,
            hud: null,
            pwContext: null,
            closing: false,
            trafficRecorder,
            recordingActive: Boolean(trafficRecorder),
            engine: browser.label,
            browserKind: browser.kind,
            browserDataDir,
            relay,
            // Effective egress (netd/xfrpc relay or the raw upstream). Needed by the background
            // APIRequestContext used for Google verification RPCs, which does NOT inherit
            // firefoxUserPrefs network.proxy.* settings.
            networkProxy: effectiveProxy,
            launchedAtMs,
            startedAt: new Date().toISOString(),
            cleanupSession: null,
            closeAsync: null
        };

        if (trafficRecorder) {
            flushTimer = setInterval(() => {
                if (session.trafficRecorder && !session.trafficRecorder.stopped) {
                    void session.trafficRecorder.flushSummary({ nativeLogsClosed: false }).catch(() => {});
                }
            }, 30_000);
            flushTimer.unref?.();
        }

        const finalizeTrafficRecorder = async () => {
            if (flushTimer) {
                clearInterval(flushTimer);
                flushTimer = null;
            }
            if (!session.trafficRecorder) return;
            const rec = session.trafficRecorder;
            session.trafficRecorder = null;
            session.recordingActive = false;
            try {
                if (!session.pid) {
                    session.pid = (await refreshRunningProfilePidsAsync(true)).get(profile.id) || null;
                }
                if (!session.pid) {
                    await new Promise((r) => setTimeout(r, 200));
                    session.pid = (await refreshRunningProfilePidsAsync(true)).get(profile.id) || null;
                }
                // Wait up to 1.5s for the Camoufox OS process to flush final NSPR/NSS destructor bytes before sealing
                let processExited = !session.pid || !isPidAlive(session.pid);
                for (let i = 0; i < 15 && !processExited; i++) {
                    await new Promise((r) => setTimeout(r, 100));
                    processExited = !session.pid || !isPidAlive(session.pid);
                }
                if (processExited) {
                    rec._markNativeClosed?.();
                }
                await rec.stop({ nativeLogsClosed: processExited });
            } catch {
                try { await rec.abandon(); } catch {}
            }
        };

        const tabTracker = createSessionTabTracker({
            browserDataDir,
            profileRoot,
            initialSavedTabs: savedSessionTabs,
            hasAuthoritativeSyncedFile: hasSyncedSessionTabsFile || savedSessionTabs.length > 0,
            getPages: () => (session.pwContext ? session.pwContext.pages() : []),
            isClosing: () => Boolean(session.closing || !session.pwContext)
        });
        let tabSyncPollTimer = null;
        const flushLiveSessionTabsNow = (opts = {}) => {
            tabTracker.flushNow(opts);
        };

        const cleanupSession = () => {
            session.closing = true;
            tabTracker.dispose();
            if (tabSyncPollTimer) {
                clearInterval(tabSyncPollTimer);
                tabSyncPollTimer = null;
            }
            if (pollTimer) {
                clearInterval(pollTimer);
                pollTimer = null;
            }
            if (flushTimer) {
                clearInterval(flushTimer);
                flushTimer = null;
            }
            if (activeLocalProcesses.get(profile.id) === session) {
                activeLocalProcesses.delete(profile.id);
            }
            profileRuntimeProxyAlerts.delete(profile.id);
            removeActiveDockStackItem(profile.id);
            try { session.hud?.close(); } catch { /* ignore */ }
            session.hud = null;
            if (!session.__localCloudEndedNotified) {
                session.__localCloudEndedNotified = true;
                notifyLocalProfileSessionEnded(profile.id);
            }
            void finalizeTrafficRecorder().finally(() => {
                if (pendingCodeReloadInfo && activeLocalProcesses.size === 0 && !bridgeShutdownPromise) {
                    void gracefulBridgeRestart('deferred-code-update', pendingCodeReloadInfo);
                }
            });
            if (relay && pinnedRelays.get(profile.id) === relay) {
                pinnedRelays.delete(profile.id);
            }
            try { relay?.close(); } catch { /* ignore */ }
        };

        session.flushLiveSessionTabsNow = flushLiveSessionTabsNow;
        session.cleanupSession = () => {
            if (session.postLaunchCameraTimer) {
                clearTimeout(session.postLaunchCameraTimer);
                session.postLaunchCameraTimer = null;
            }
            if (session.selfCheckTimer) {
                clearInterval(session.selfCheckTimer);
                session.selfCheckTimer = null;
            }
            cleanupSession();
        };
        session.closeAsync = async (opts = {}) => {
            flushLiveSessionTabsNow(opts);
            session.closing = true;
            if (closingPromise) return closingPromise;
            closingPromise = (async () => {
                if (session.pwContext) {
                    const ctx = session.pwContext;
                    session.pwContext = null;
                    try {
                        await ctx.close();
                    } catch {
                        // ignore close error
                    }
                }
                await finalizeTrafficRecorder();
                cleanupSession();
            })();
            return closingPromise;
        };
        if (isLaunchCancelled()) {
            await session.closeAsync();
            throw new RpcError(504, `环境 #${profile?.serial_number || profile?.id} 启动已超时取消。`, 'launch_timeout');
        }
        activeLocalProcesses.set(profile.id, session);
        sessionRegistered = true;
        if (abortSignal && typeof abortSignal.addEventListener === 'function') {
            abortSignal.addEventListener('abort', () => {
                void session.closeAsync();
            }, { once: true });
        }

        // Keep Playwright Juggler security guard active even when CAMOUFOX_RECORD_TRAFFIC=false
        const canUsePlaywrightContext = Boolean(
            browser.kind === 'camoufox' &&
            options.preferNativeOpen !== true &&
            isPackageEntryResolvable('playwright-core', import.meta)
        );
        const requiresProxyIsolation = Boolean(
            STRICT_NO_DIRECT_EGRESS ||
            (proxy && proxy.host && proxy.port) ||
            profile.allow_no_proxy === false
        );

        const resolvedCameraOptions = resolveProfileCameraOptions(profile);
        if (!canUsePlaywrightContext && resolvedCameraOptions) {
            cameraLaunchState.set(profile?.id, { injected: false, at: new Date().toISOString(), error: 'playwright-context-unavailable' });
            emitCameraTelemetry('camera_launch_inject', { mode: String(resolvedCameraOptions?.mode || 'kernel').toLowerCase(), injected: false, armed_ms: null }, profile?.id || profile?.name);
        }
        if (canUsePlaywrightContext) {
            try {
                const { firefox } = await import('playwright-core');
                const geoPermissionPref = launchBundle.firefoxUserPrefs?.['permissions.default.geo'];
                const shouldPassPlaywrightGeo = geoPermissionPref !== 0;
                // 内核级摄像头注入：启动前仅快速落盘 config.json（零网络等待、零大文件阻塞）；
                // 素材帧包拉取/校验/热落盘与启动自检一律放到浏览器启动完成后异步执行，绝不阻塞或拖垮启动。
                const cameraLaunchStartMs = Date.now();
                const cameraProfileKey = String(profile?.id || profile?.name || 'default');
                let cameraOptions = resolvedCameraOptions;
                const cameraMode = String(cameraOptions?.mode || 'kernel').toLowerCase();
                let cameraDiskSeed = null;
                if (cameraOptions) {
                    try {
                        cameraDiskSeed = prepareFacecamDiskConfig(
                            cameraProfileKey,
                            cameraOptions,
                            {
                                preset,
                                os: preset?.os || profile?.os || null,
                                kycExternalWebcam: process.env.CAMERA_KYC_EXTERNAL_WEBCAM !== '0'
                            }
                        );
                    } catch (error) {
                        console.error('[camera.kernel.seed.failed]', JSON.stringify({ profile: profile?.name, error: error?.message }));
                    }
                }
                // 摄像头注入通过内核层 JSWindowActor + 页面 realm canvas.captureStream() 拦截 getUserMedia，禁止写入全局
                // media.navigator.permission.disabled=true / permissions.default.camera=1
                // （否则会破坏 WebRTC mDNS 隐藏导致宿主机内网/TUN IPv6 泄漏并触发未授权权限异常）。
                // 不开摄像头时保持 canvas.capturestream.enabled 默认加固状态，并显式写入 mode=off / enabled=false。
                const mergedPrefs = {
                    ...launchBundle.firefoxUserPrefs,
                    ...(cameraDiskSeed
                        ? {
                            // Camoufox 加固默认关闭 canvas.captureStream —— 仅在启用虚拟摄像头时打开
                            'canvas.capturestream.enabled': true,
                            'camoufox.camera.enabled': Boolean(cameraDiskSeed.mode === 'live' || cameraDiskSeed.hasDiskPack),
                            'camoufox.camera.mode': String(cameraDiskSeed.mode || 'pack'),
                            'camoufox.camera.liveCapture': String(cameraDiskSeed.liveCapture || 'daemon'),
                            'camoufox.camera.liveUrl': String(cameraDiskSeed.liveUrl || 'http://127.0.0.1:18765/stream.bin'),
                            'camoufox.camera.swapUrl': String(cameraDiskSeed.swapUrl || 'http://127.0.0.1:18765/swap'),
                            'camoufox.camera.dir': cameraDiskSeed.dir,
                            'camoufox.camera.profile': cameraProfileKey,
                            'camoufox.camera.width': cameraDiskSeed.width,
                            'camoufox.camera.height': cameraDiskSeed.height,
                            'camoufox.camera.fps': cameraDiskSeed.fps,
                            'camoufox.camera.label': String(cameraDiskSeed.label || cameraOptions?.label || 'FaceTime HD Camera'),
                            'camoufox.camera.deviceId': String(cameraDiskSeed.deviceId || cameraOptions?.deviceId || 'default'),
                            'camoufox.camera.groupId': String(cameraDiskSeed.groupId || cameraDiskSeed.deviceId || ''),
                            'camoufox.camera.maxWidth': cameraDiskSeed.maxWidth || 1280,
                            'camoufox.camera.maxHeight': cameraDiskSeed.maxHeight || 720,
                            'camoufox.camera.maxFps': cameraDiskSeed.maxFps || 30,
                            'camoufox.camera.videoInputCount': Number.isInteger(cameraDiskSeed.videoInputCount) ? cameraDiskSeed.videoInputCount : 1,
                            'camoufox.camera.realProbe': process.env.CAMERA_REAL_PROBE !== '0'
                        }
                        : {
                            'camoufox.camera.enabled': false,
                            'camoufox.camera.mode': 'off',
                            'camoufox.camera.dir': ''
                        })
                };
                const launchEnv = cameraDiskSeed
                    ? {
                        ...nativeLogEnv,
                        CAMOUFOX_FACECAM_DIR: cameraDiskSeed.dir,
                        CAMOUFOX_FACECAM_PROFILE: cameraProfileKey
                    }
                    : nativeLogEnv;
                const pwContext = await firefox.launchPersistentContext(browserDataDir, {
                    executablePath: executable,
                    headless: false,
                    timeout: 40_000,
                    args: ['--no-remote'],
                    env: launchEnv,
                    firefoxUserPrefs: mergedPrefs,
                    viewport: null,
                    colorScheme: null,
                    reducedMotion: null,
                    forcedColors: null,
                    contrast: null,
                    ...(browser.kind !== 'camoufox' ? { locale: geoLocale.primaryLang } : {}),
                    timezoneId: geoLocale.timezone,
                    ...(shouldPassPlaywrightGeo ? { geolocation: geoLocale.geolocation } : {})
                });
                session.pwContext = pwContext;
                if (cameraOptions) {
                    // 仅记录初始启动状态，素材校验与自检在启动返回后由 postLaunchCameraTimer 异步完成
                    const seedArmed = Boolean(cameraDiskSeed?.mode === 'live' || cameraDiskSeed?.hasDiskPack);
                    session.cameraInjected = seedArmed;
                    cameraLaunchState.set(profile?.id, {
                        injected: seedArmed,
                        pendingPackSync: true,
                        mode: 'kernel',
                        dir: cameraDiskSeed?.dir || null,
                        idleCount: 0,
                        actions: [],
                        cameraModel: cameraDiskSeed?.cameraModel || null,
                        packError: null,
                        startup: null,
                        selfcheck: null,
                        at: new Date().toISOString(),
                        options: {
                            w: cameraDiskSeed?.width || cameraOptions.width,
                            h: cameraDiskSeed?.height || cameraOptions.height,
                            fps: cameraDiskSeed?.fps || cameraOptions.fps
                        }
                    });
                }
                if (isLaunchCancelled()) {
                    await session.closeAsync();
                    throw new RpcError(504, `环境 #${profile?.serial_number || profile?.id} 启动已超时取消。`, 'launch_timeout');
                }

                const collectInternalProtectedPorts = () => {
                    const dynamicRelayPorts = typeof relay?.getProtectedPorts === 'function'
                        ? relay.getProtectedPorts()
                        : relay?.protectedPorts;
                    return [
                        getBoundServerPort(),
                        PORT,
                        5274,
                        ...cloudProtectedPorts,
                        relay?.port,
                        relay?.dnsStubPort,
                        relay?.dohPort,
                        relay?.tcp2udpPort,
                        ...(Array.isArray(dynamicRelayPorts) ? dynamicRelayPorts : [])
                    ].filter((p) => Number.isInteger(p) && p > 0);
                };
                const internalProtectedPorts = collectInternalProtectedPorts();
                const hasActiveProxyRelay = Boolean(
                    relay && relay.host && relay.port && relay.kind !== 'wireguard'
                );
                const routeInterceptionEnabled = resolveRouteInterceptionEnabled({
                    blocklists: profile.blocklists || [],
                    qrHelperEnabled: enabledExtIds.has('google-qr-sms-helper'),
                    hasProxyRelay: hasActiveProxyRelay,
                    trafficRecorder,
                    envCfgValues: envCfg.values,
                    options,
                    cloudMode: effectiveCloudMode
                });
                const { downgradedPages } = await attachStandardStudioContextHooks(pwContext, {
                    profileId: profile.id,
                    geoLocale,
                    trafficRecorder,
                    allowedPorts: [],
                    protectedPorts: internalProtectedPorts,
                    getProtectedPorts: collectInternalProtectedPorts,
                    allowSameOriginLocalDev: effectiveCloudMode ? false : true,
                    allowInteractiveLoopbackNavigation: effectiveCloudMode ? false : true,
                    allowedFileUrls: [startPageUrl],
                    blocklists: profile.blocklists || [],
                    qrHelperEnabled: enabledExtIds.has('google-qr-sms-helper'),
                    enableRouteInterception: routeInterceptionEnabled,
                    cloudMode: effectiveCloudMode,
                    onBlockedAttempt: (blockedEvent) => {
                        try {
                            trafficRecorder?.recordSecurityBlock?.(blockedEvent);
                        } catch {
                            // ignore
                        }
                    }
                });
                session.downgradedPages = downgradedPages;
                if (trafficRecorder) {
                    trafficRecorder.setStep('session-open');
                }

                const wirePassivePageAttribution = (p) => {
                    p.on('framenavigated', (frame) => {
                        try {
                            if (frame !== p.mainFrame()) return;
                            const navUrl = frame.url() || '';
                            tabTracker.onPageNavigated(p, navUrl);
                            if (!navUrl || navUrl.startsWith('about:') || navUrl.startsWith('file:')) return;
                            const u = new URL(navUrl);
                            trafficRecorder?.setStep?.(`browse:${u.hostname}`);
                            trafficRecorder?.recordTriggerAction?.('page.navigate', `${u.hostname}${u.pathname}`, {}, frame);
                        } catch {
                            // ignore malformed navigation URL
                        }
                    });
                    p.on('close', () => {
                        tabTracker.onPageClosed(p);
                        // On macOS, clicking the red window-close button closes all pages while leaving
                        // the Firefox process alive windowless in the Dock. For tracked cloud-local sessions,
                        // cleanly exit the context once all pages are closed so auto-sync triggers reliably.
                        if (
                            process.platform === 'darwin' &&
                            !session.closing &&
                            _localCloudSync?.isTrackedSession?.(profile.id)
                        ) {
                            setTimeout(() => {
                                try {
                                    if (session.closing || !session.pwContext) return;
                                    const remainingPages = session.pwContext.pages();
                                    if (Array.isArray(remainingPages) && remainingPages.length === 0) {
                                        void session.closeAsync({ fromCloseEvent: true });
                                    }
                                } catch {}
                            }, 450).unref?.();
                        }
                    });
                };
                pwContext.on('page', (newTab) => {
                    try {
                        trafficRecorder?.recordTriggerAction?.('tab.open', newTab.url() || 'new-tab', {}, newTab);
                        wirePassivePageAttribution(newTab);
                        if (trafficRecorder) {
                            void trafficRecorder.attachPage(newTab).catch(() => {});
                        }
                        tabTracker.onPageOpened();
                    } catch {}
                });

                const existingPages = pwContext.pages();
                for (const ep of existingPages) {
                    wirePassivePageAttribution(ep);
                    if (trafficRecorder) {
                        await trafficRecorder.attachPage(ep);
                    }
                }
                const alreadyOpenUrls = new Set(
                    existingPages.map((ep) => {
                        try { return String(ep.url() || '').trim(); } catch { return ''; }
                    }).filter(Boolean)
                );

                // Ensure Tab 1 in Window 0 is ALWAYS `start.html` (IP & fingerprint dashboard)
                let startTab = existingPages.find((ep) => {
                    try {
                        const cur = String(ep.url() || '').trim();
                        return cur === startPageUrl || cur.startsWith(`${startPageUrl}#`) || cur.startsWith(`${startPageUrl}?`);
                    } catch {
                        return false;
                    }
                }) || existingPages.find((ep) => {
                    try {
                        const cur = String(ep.url() || '').trim();
                        return !cur || cur === 'about:blank' || cur === 'about:home' || cur === 'about:newtab';
                    } catch {
                        return false;
                    }
                }) || existingPages[0] || null;

                if (!startTab) {
                    startTab = await pwContext.newPage();
                    wirePassivePageAttribution(startTab);
                    if (trafficRecorder) {
                        await trafficRecorder.attachPage(startTab);
                    }
                }

                const curStartTabUrl = (() => {
                    try { return String(startTab.url() || '').trim(); } catch { return ''; }
                })();
                if (curStartTabUrl !== startPageUrl) {
                    await startTab.goto(startPageUrl, { waitUntil: 'domcontentloaded' }).catch((err) => {
                        console.warn(`[Camoufox Studio] start.html navigation error: ${err?.message || err}`);
                    });
                }

                // Always keep Tab 1 (`start.html` IP + fingerprint dashboard) active in the foreground on open
                await startTab.bringToFront().catch(() => {});

                // 浏览器启动返回后再异步执行：摄像头素材包拉取/校验/热落盘 + 自检页与 30s 周期自检。
                // 全程脱离 launchLocalBrowserWindowImpl 的返回链与超时锁，绝不阻塞或影响启动。
                if (cameraOptions) {
                    const selfTestUrl = String(process.env.CAMERA_SELFTEST_URL || 'http://127.0.0.1:18080/').trim() || 'http://127.0.0.1:18080/';
                    const selfTestPrefix = selfTestUrl.replace(/\/+$/, '');
                    const logPath = '/tmp/facecam/selftest.log';
                    const appendSelftestLog = (msg) => {
                        try {
                            fs.mkdirSync('/tmp/facecam', { recursive: true });
                            fs.appendFileSync(logPath, `${new Date().toISOString()} [${profile.id}] ${msg}\n`);
                        } catch { /* ignore */ }
                    };
                    const postLaunchCameraTimer = setTimeout(async () => {
                        session.postLaunchCameraTimer = null;
                        if (session.closing || activeLocalProcesses.get(profile.id) !== session || !session.pwContext) {
                            appendSelftestLog('skipped: session closed or replaced');
                            return;
                        }
                        let kernelCameraFeed = null;
                        let cameraPackError = null;
                        let wroteFreshDiskPack = false;
                        try {
                            const pack = await loadCameraPack(profile?.name || profile?.id, profile?.id);
                            if (session.closing || activeLocalProcesses.get(profile.id) !== session || !session.pwContext) {
                                appendSelftestLog('skipped: session closed during pack sync');
                                return;
                            }
                            cameraPackError = pack?._packError || null;
                            const effectiveCameraOpts = cameraPackError
                                ? { ...cameraOptions, image: null }
                                : cameraOptions;
                            if (
                                !cameraPackError
                                && cameraDiskSeed?.hasDiskPack
                                && pack?._fromDiskDir
                                && path.resolve(pack._fromDiskDir) === path.resolve(cameraDiskSeed.dir)
                            ) {
                                const { idleCount, actionNames } = normalizeCameraPack(pack);
                                kernelCameraFeed = {
                                    ...cameraDiskSeed,
                                    ok: idleCount > 0 && actionNames.length > 0,
                                    idleCount,
                                    actionNames
                                };
                            } else {
                                kernelCameraFeed = writeFacecamDiskPack(
                                    cameraProfileKey,
                                    effectiveCameraOpts,
                                    pack,
                                    {
                                        preset,
                                        os: preset?.os || profile?.os || null,
                                        kycExternalWebcam: process.env.CAMERA_KYC_EXTERNAL_WEBCAM !== '0',
                                        preserveAction: true,
                                        ...(pack?._packSource ? { packSource: pack._packSource } : {})
                                    }
                                );
                                wroteFreshDiskPack = Boolean(kernelCameraFeed?.ok);
                            }
                            if (kernelCameraFeed?.ok && (!Array.isArray(kernelCameraFeed.actionNames) || kernelCameraFeed.actionNames.length === 0)) {
                                const errDoc = cameraPackError || {
                                    at: new Date().toISOString(),
                                    profile: profile?.name || null,
                                    profileId: profile?.id || null,
                                    reason: 'empty_actions_after_write',
                                    attempts: []
                                };
                                writeCameraPackError(errDoc);
                                cameraPackError = errDoc;
                                kernelCameraFeed = { ...kernelCameraFeed, ok: false, packError: errDoc };
                            }
                        } catch (error) {
                            console.error('[camera.kernel.disk.failed]', JSON.stringify({ profile: profile?.name, error: error?.message }));
                            cameraPackError = cameraPackError || {
                                at: new Date().toISOString(),
                                profile: profile?.name || null,
                                profileId: profile?.id || null,
                                reason: error?.message || 'disk_write_failed',
                                attempts: []
                            };
                        }

                        if (session.closing || activeLocalProcesses.get(profile.id) !== session || !session.pwContext) {
                            appendSelftestLog('skipped: session closed after pack sync');
                            return;
                        }

                        const armed = Boolean(kernelCameraFeed?.ok);
                        session.cameraInjected = armed;
                        let initialSelfcheck = null;
                        if (!armed) {
                            const failDir = kernelCameraFeed?.dir || cameraDiskSeed?.dir || getFacecamDir(cameraProfileKey);
                            const failCheckPath = path.join(failDir, 'startup-check.json');
                            const checkedAt = new Date().toISOString();
                            const failReport = {
                                ok: false,
                                checkedAt,
                                trigger: 'startup',
                                durationMs: 0,
                                profileId: profile?.id || '',
                                profileName: profile?.name || '',
                                cameraModel: kernelCameraFeed?.cameraModel || cameraDiskSeed?.cameraModel || null,
                                packError: cameraPackError || { reason: 'empty_pack_or_actions' },
                                checks: {
                                    actionsLoaded: false
                                },
                                failures: ['actionsLoaded', '动作帧未加载'],
                                history: [{
                                    checkedAt,
                                    trigger: 'startup',
                                    ok: false,
                                    failures: ['actionsLoaded', '动作帧未加载']
                                }]
                            };
                            try {
                                fs.mkdirSync(failDir, { recursive: true });
                                writeFileAtomicSync(failCheckPath, JSON.stringify(failReport, null, 2));
                            } catch { /* ignore */ }
                            initialSelfcheck = {
                                ok: false,
                                checkedAt,
                                trigger: 'startup',
                                durationMs: 0,
                                failures: failReport.failures,
                                detail: {
                                    checks: failReport.checks,
                                    cameraModel: failReport.cameraModel,
                                    packError: failReport.packError
                                },
                                historyCount: 1,
                                path: failCheckPath
                            };
                        }
                        cameraLaunchState.set(profile?.id, {
                            injected: armed,
                            pendingPackSync: false,
                            mode: 'kernel',
                            dir: kernelCameraFeed?.dir || cameraDiskSeed?.dir || null,
                            idleCount: kernelCameraFeed?.idleCount || 0,
                            actions: kernelCameraFeed?.actionNames || [],
                            cameraModel: kernelCameraFeed?.cameraModel || cameraDiskSeed?.cameraModel || null,
                            packError: cameraPackError || null,
                            startup: initialSelfcheck,
                            selfcheck: initialSelfcheck,
                            at: new Date().toISOString(),
                            options: {
                                w: kernelCameraFeed?.width || cameraDiskSeed?.width || cameraOptions.width,
                                h: kernelCameraFeed?.height || cameraDiskSeed?.height || cameraOptions.height,
                                fps: kernelCameraFeed?.fps || cameraDiskSeed?.fps || cameraOptions.fps
                            }
                        });
                        const cameraArmedMs = Math.max(0, Date.now() - cameraLaunchStartMs);
                        emitCameraTelemetry('camera_launch_inject', {
                            mode: cameraMode,
                            injected: armed,
                            armed_ms: cameraArmedMs
                        }, profile?.id || profile?.name);
                        if (!armed) {
                            emitCameraTelemetry('camera_selfcheck', {
                                mode: cameraMode,
                                ok: false,
                                duration_ms: 0,
                                fail_count: 1,
                                fail_codes: ['actionsLoaded']
                            }, profile?.id || profile?.name);
                        }
                        console.log('[camera.inject]', JSON.stringify({
                            profile: profile?.name,
                            profileId: profile?.id,
                            armed,
                            mode: 'kernel',
                            dir: kernelCameraFeed?.dir || cameraDiskSeed?.dir || null,
                            idleCount: kernelCameraFeed?.idleCount || 0,
                            actions: kernelCameraFeed?.actionNames || [],
                            packError: cameraPackError?.reason || null
                        }));

                        if (!armed || process.env.CAMERA_SELFTEST === '0') {
                            return;
                        }

                        // 等待窗口稳定及 bootstrap.sys.mjs 200ms 轮询消化刚落盘的帧包
                        const settleMs = wroteFreshDiskPack ? 600 : 1200;
                        await new Promise((r) => setTimeout(r, settleMs));
                        if (session.closing || activeLocalProcesses.get(profile.id) !== session || !session.pwContext) {
                            appendSelftestLog('skipped: session closed or replaced');
                            return;
                        }
                        try {
                            const ctx = session.pwContext;
                            const beforePages = ctx.pages().filter((p) => !p.isClosed?.());
                            const existing = beforePages.find((p) => {
                                try { return String(p.url() || '').replace(/\/+$/, '') === selfTestPrefix; } catch { return false; }
                            });
                            let existingOk = false;
                            if (existing) {
                                existingOk = await existing.evaluate(() => Boolean(window.__CAMERA_KERNEL__?.ok)).catch(() => false);
                            }
                            let probePage = null;
                            if (existing && existingOk) {
                                appendSelftestLog(`reusing live ${selfTestUrl} pagesBefore=${beforePages.length} kernelOk=true`);
                                await existing.bringToFront().catch(() => {});
                                probePage = existing;
                            } else {
                                appendSelftestLog(`opening fresh ${selfTestUrl} pagesBefore=${beforePages.length} staleExisting=${Boolean(existing)}`);
                                const pg = await ctx.newPage();
                                await pg.goto(selfTestUrl, { waitUntil: 'domcontentloaded', timeout: 15000 });
                                await pg.bringToFront().catch(() => {});
                                if (existing && !existing.isClosed?.()) {
                                    await existing.close().catch(() => {});
                                }
                                probePage = pg;
                            }
                            const afterPages = ctx.pages().filter((p) => !p.isClosed?.());
                            const urls = afterPages.map((p) => { try { return p.url(); } catch { return ''; } });
                            appendSelftestLog(`opened ok pagesAfter=${afterPages.length} urls=${JSON.stringify(urls)}`);

                            // ---- 全环境指纹 + 摄像头定时自检（启动立即跑一次，此后每 CAMERA_SELFCHECK_INTERVAL_MS=30s 复用同一检查函数；保留最近 10 次历史） ----
                            if (probePage && !probePage.isClosed?.()) {
                                const startupCheckPath = path.join(kernelCameraFeed.dir, 'startup-check.json');
                                const selfcheckHistory = [];
                                let cameraFirstFrameEmitted = false;
                                const appResDir = executable.includes('/Contents/MacOS/')
                                    ? path.resolve(path.dirname(executable), '..', 'Resources')
                                    : path.dirname(executable);
                                const actorInjectDir = path.join(appResDir, 'camera-inject');
                                const baseOfficialRoot = path.join(path.dirname(__dirname), 'runtime', 'camoufox', 'browsers', 'official');
                                const checkActorFilesPresent = () => {
                                    const localOk = fs.existsSync(path.join(actorInjectDir, 'child.sys.mjs'))
                                        && fs.existsSync(path.join(actorInjectDir, 'bootstrap.sys.mjs'));
                                    if (!localOk) return false;
                                    try {
                                        if (fs.existsSync(baseOfficialRoot)) {
                                            for (const ver of fs.readdirSync(baseOfficialRoot)) {
                                                const baseInject = path.join(baseOfficialRoot, ver, 'Camoufox.app', 'Contents', 'Resources', 'camera-inject');
                                                if (fs.existsSync(baseInject)) {
                                                    if (!fs.existsSync(path.join(baseInject, 'child.sys.mjs')) || !fs.existsSync(path.join(baseInject, 'bootstrap.sys.mjs'))) {
                                                        return false;
                                                    }
                                                }
                                            }
                                        }
                                    } catch { /* ignore */ }
                                    return true;
                                };

                                let lastGeometryGateTs = 0;
                                const runEnvironmentSelfCheck = async (trigger = 'startup') => {
                                    if (session.closing || activeLocalProcesses.get(profile.id) !== session || !session.pwContext) return;
                                    const checkStartedAt = Date.now();
                                    const deadline = checkStartedAt + 5800;
                                    const isProbeUrl = (p) => {
                                        try {
                                            return !p.isClosed?.() && String(p.url() || '').replace(/\/+$/, '') === selfTestPrefix;
                                        } catch {
                                            return false;
                                        }
                                    };
                                    const activeProbePage = (probePage && isProbeUrl(probePage) ? probePage : null)
                                        || session.pwContext.pages().find(isProbeUrl)
                                        || null;
                                    const fallbackEnvPage = activeProbePage
                                        || session.pwContext.pages().find((p) => {
                                            try {
                                                return !p.isClosed?.() && /^https?:\/\//i.test(String(p.url() || ''));
                                            } catch {
                                                return false;
                                            }
                                        })
                                        || null;

                                    const readMainWorldState = async () => {
                                        if (!activeProbePage || activeProbePage.isClosed?.()) return null;
                                        return activeProbePage.evaluate(() => {
                                            const el = document.getElementById('cfx-probe-state');
                                            if (el && el.textContent && el.textContent.trim().startsWith('{')) {
                                                try {
                                                    const parsed = JSON.parse(el.textContent);
                                                    if (parsed && typeof parsed === 'object' && Object.keys(parsed).length > 0) {
                                                        return parsed;
                                                    }
                                                } catch {}
                                            }
                                            return null;
                                        }).catch((e) => ({ evalError: String(e?.message || e) }));
                                    };

                                    let t0 = null;
                                    while (Date.now() < deadline - 1600) {
                                        if (session.closing || !activeProbePage || activeProbePage.isClosed?.()) break;
                                        t0 = await readMainWorldState();
                                        if (t0?.gumErr) break;
                                        if (!cameraFirstFrameEmitted && Number(t0?.kernel?.framesDrawn || 0) >= 1) {
                                            cameraFirstFrameEmitted = true;
                                            emitCameraTelemetry('camera_first_frame', {
                                                latency_ms: Math.max(0, Date.now() - cameraLaunchStartMs),
                                                mode: cameraMode
                                            }, profile.id);
                                        }
                                        if (t0?.kernel?.streamIssued && t0?.kernel?.framesDrawn > 0 && t0?.settings && Array.isArray(t0?.enumDevs) && t0.enumDevs.length > 0) {
                                            break;
                                        }
                                        await new Promise((r) => setTimeout(r, 250));
                                    }
                                    await new Promise((r) => setTimeout(r, 1500));
                                    const s1 = await readMainWorldState();
                                    const t1 = s1?.kernel
                                        ? {
                                            framesDrawn: Number(s1.kernel.framesDrawn || 0),
                                            ok: Boolean(s1.kernel.ok),
                                            realProbe: s1.kernel.realProbe || null,
                                            lastRealProbe: s1.kernel.lastRealProbe || null,
                                            realStreamIsolated: s1.kernel.realStreamIsolated ?? null,
                                            shadowCameraActive: s1.kernel.shadowCameraActive ?? null
                                        }
                                        : null;

                                    let fallbackEnv = null;
                                    if (!activeProbePage && fallbackEnvPage && !fallbackEnvPage.isClosed?.()) {
                                        fallbackEnv = await fallbackEnvPage.evaluate(() => ({
                                            platform: navigator.platform || '',
                                            userAgent: navigator.userAgent || '',
                                            webdriver: navigator.webdriver,
                                            hardwareConcurrency: navigator.hardwareConcurrency || 0,
                                            screenW: window.screen?.width || 0,
                                            screenH: window.screen?.height || 0,
                                            dpr: window.devicePixelRatio || 1
                                        })).catch(() => null);
                                    }

                                    const k0 = t0?.kernel || null;
                                    const frames0 = Number(k0?.framesDrawn || 0);
                                    const frames1 = Number(t1?.framesDrawn || 0);
                                    if (!cameraFirstFrameEmitted && (frames0 >= 1 || frames1 >= 1)) {
                                        cameraFirstFrameEmitted = true;
                                        emitCameraTelemetry('camera_first_frame', {
                                            latency_ms: Math.max(0, Date.now() - cameraLaunchStartMs),
                                            mode: cameraMode
                                        }, profile.id);
                                    }
                                    const videoDevs = (t0?.enumDevs || []).filter((d) => d.kind === 'videoinput');
                                    const v0 = videoDevs[0] || null;
                                    const st = t0?.settings || null;
                                    const cp = t0?.caps || null;
                                    const cm = kernelCameraFeed?.cameraModel || {};
                                    const expectedVideoCount = Number.isInteger(cm.videoInputCount) ? cm.videoInputCount : 1;
                                    const realProbeVal = t1?.realProbe || k0?.realProbe || null;
                                    const lastRealProbeVal = t1?.lastRealProbe || k0?.lastRealProbe || (realProbeVal && realProbeVal !== 'skipped' ? realProbeVal : null);
                                    const probeClosedReuseCamera = !activeProbePage && trigger === 'periodic' && Boolean(session.lastVerifiedCameraChecks);
                                    const rawEnv = s1?.env || t0?.env || fallbackEnv || null;
                                    const hasLiveEnv = Boolean(rawEnv && typeof rawEnv === 'object' && rawEnv.platform && rawEnv.userAgent);
                                    if (
                                        hasLiveEnv &&
                                        rawEnv.webdriver === false &&
                                        Number(rawEnv.hardwareConcurrency) > 0 &&
                                        Number(rawEnv.screenW) > 0 &&
                                        Number(rawEnv.screenH) > 0
                                    ) {
                                        session.lastVerifiedEnv = { ...rawEnv };
                                    }
                                    const env = hasLiveEnv
                                        ? rawEnv
                                        : (probeClosedReuseCamera && session.lastVerifiedEnv ? session.lastVerifiedEnv : (rawEnv || {}));
                                    const targetOs = String(preset?.os || cm.os || '').toLowerCase();
                                    const actorFilesOk = checkActorFilesPresent();

                                    const platformMatchesOs = !env.platform || !targetOs
                                        ? false
                                        : targetOs.includes('mac') ? env.platform.includes('Mac')
                                            : targetOs.includes('win') ? env.platform.includes('Win')
                                                : targetOs.includes('lin') ? env.platform.includes('Linux') : true;
                                    const uaMatchesOs = !env.userAgent || !targetOs
                                        ? false
                                        : targetOs.includes('mac') ? env.userAgent.includes('Macintosh')
                                            : targetOs.includes('win') ? env.userAgent.includes('Windows')
                                                : targetOs.includes('lin') ? env.userAgent.includes('Linux') : true;

                                    // 内核采集链固定 720p@30 上限且派生 64 位小写 hex deviceId/groupId（与 bootstrap/child 对齐）
                                    const expectedCapMaxW = Math.min(1280, cm.maxWidth || kernelCameraFeed.maxWidth || 1280);
                                    const expectedCapMaxH = Math.min(720, cm.maxHeight || kernelCameraFeed.maxHeight || 720);
                                    const expectedCapMaxFps = Math.min(30, cm.maxFps || kernelCameraFeed.maxFps || 30);
                                    const isValidKernelHex64 = (id) => typeof id === 'string' && /^[0-9a-f]{64}$/.test(id);

                                    const cameraChecks = probeClosedReuseCamera
                                        ? session.lastVerifiedCameraChecks
                                        : {
                                            kernelOk: Boolean(k0?.ok === true),
                                            framesGrowing: frames0 > 0 && frames1 > frames0,
                                            gumLengthOk: t0?.gumLength === 1,
                                            ownPropOnInstanceFalse: t0?.ownPropOnInstance === false,
                                            ownPropOnEnumerateFalse: t0?.ownPropOnEnumerate === false,
                                            enumLengthOk: t0?.enumLength === 0,
                                            enumNoError: !t0?.enumErr,
                                            deviceSettingsMatch: expectedVideoCount === 0
                                                ? videoDevs.length === 0
                                                : Boolean(
                                                    videoDevs.length === 1 &&
                                                    v0 && st &&
                                                    v0.deviceId === st.deviceId &&
                                                    v0.groupId === st.groupId &&
                                                    v0.deviceId !== v0.groupId &&
                                                    v0.deviceId !== 'default' &&
                                                    v0.label === t0.trackLabel &&
                                                    (v0.deviceId === kernelCameraFeed.deviceId || isValidKernelHex64(v0.deviceId))
                                                ),
                                            capabilitiesMatchModel: expectedVideoCount === 0
                                                ? true
                                                : Boolean(
                                                    cp &&
                                                    cp.width?.max === expectedCapMaxW &&
                                                    cp.height?.max === expectedCapMaxH &&
                                                    cp.frameRate?.max === expectedCapMaxFps
                                                ),
                                            realProbeValid: Boolean(
                                                realProbeVal === 'ok' ||
                                                (realProbeVal === 'skipped' && Boolean(lastRealProbeVal) && lastRealProbeVal !== 'denied' && lastRealProbeVal !== 'notfound')
                                            ),
                                            shadowCameraActive: process.env.CAMERA_REAL_PROBE === '0' || expectedVideoCount === 0
                                                ? true
                                                : Boolean((t1?.shadowCameraActive ?? k0?.shadowCameraActive) === true),
                                            realStreamIsolated: Boolean((t1?.realStreamIsolated ?? k0?.realStreamIsolated) === true),
                                            actionsLoaded: expectedVideoCount === 0
                                                ? true
                                                : Boolean(Array.isArray(k0?.actionNames) && k0.actionNames.length >= 1)
                                        };
                                    if (activeProbePage && Object.values(cameraChecks).every(Boolean)) {
                                        session.lastVerifiedCameraChecks = { ...cameraChecks };
                                    }

                                    const checks = {
                                        actorFilesPresent: actorFilesOk,
                                        ...cameraChecks,
                                        webdriverFalse: env.webdriver === false,
                                        platformMatchesOs,
                                        uaMatchesOs,
                                        cameraOsMatchesPreset: !preset?.os || !cm.os || String(cm.os).toLowerCase() === String(preset.os).toLowerCase(),
                                        coresAndScreenValid: Number(env.hardwareConcurrency) > 0 && Number(env.screenW) > 0 && Number(env.screenH) > 0
                                    };
                                    const failures = Object.entries(checks).filter(([, ok]) => !ok).map(([name]) => name);
                                    if (checks.actionsLoaded === false && !failures.includes('动作帧未加载')) {
                                        failures.push('动作帧未加载');
                                    }
                                    const checkedAt = new Date().toISOString();
                                    const historyItem = {
                                        checkedAt,
                                        trigger,
                                        ok: failures.length === 0,
                                        failures,
                                        framesDrawn: { t0: frames0, t1: frames1, delta: frames1 - frames0 },
                                        realProbe: realProbeVal,
                                        lastRealProbe: lastRealProbeVal
                                    };
                                    selfcheckHistory.push(historyItem);
                                    if (selfcheckHistory.length > 10) selfcheckHistory.shift();

                                    const report = {
                                        ok: failures.length === 0,
                                        checkedAt,
                                        trigger,
                                        durationMs: Date.now() - checkStartedAt,
                                        profileId: profile.id,
                                        profileName: profile.name || '',
                                        cameraModel: cm,
                                        environment: env,
                                        permissions: s1?.cameraPermission ?? t0?.cameraPermission ?? null,
                                        gumErr: s1?.gumErr ?? t0?.gumErr ?? null,
                                        framesDrawn: { t0: frames0, t1: frames1, delta: frames1 - frames0 },
                                        realProbe: realProbeVal,
                                        lastRealProbe: lastRealProbeVal,
                                        shadowCameraActive: t1?.shadowCameraActive ?? k0?.shadowCameraActive ?? null,
                                        realStreamIsolated: t1?.realStreamIsolated ?? k0?.realStreamIsolated ?? null,
                                        fingerprint: {
                                            gumToString: t0?.gumToString || '',
                                            gumLength: t0?.gumLength ?? -1,
                                            ownPropOnInstance: t0?.ownPropOnInstance ?? null,
                                            ownPropOnEnumerate: t0?.ownPropOnEnumerate ?? null,
                                            enumLength: t0?.enumLength ?? -1,
                                            enumErr: t0?.enumErr || null
                                        },
                                        videoInput: v0,
                                        trackLabel: t0?.trackLabel || '',
                                        trackSettings: st,
                                        trackCapabilities: cp,
                                        checks,
                                        failures,
                                        history: selfcheckHistory.slice(-10)
                                    };
                                    try {
                                        writeFileAtomicSync(startupCheckPath, JSON.stringify(report, null, 2));
                                    } catch { /* ignore */ }
                                    const summary = {
                                        ok: report.ok,
                                        checkedAt: report.checkedAt,
                                        trigger,
                                        durationMs: report.durationMs,
                                        framesDrawn: report.framesDrawn,
                                        realProbe: report.realProbe,
                                        lastRealProbe: report.lastRealProbe,
                                        permissions: report.permissions,
                                        gumErr: report.gumErr,
                                        failures: report.failures,
                                        detail: {
                                            checks: report.checks,
                                            environment: report.environment,
                                            cameraModel: report.cameraModel
                                        },
                                        historyCount: selfcheckHistory.length,
                                        path: startupCheckPath
                                    };
                                    const prevState = cameraLaunchState.get(profile.id) || {};
                                    cameraLaunchState.set(profile.id, {
                                        ...prevState,
                                        startup: summary,
                                        selfcheck: summary
                                    });
                                    const telemetryFailCodes = Object.entries(checks)
                                        .filter(([, pass]) => !pass)
                                        .map(([name]) => name);
                                    emitCameraTelemetry('camera_selfcheck', {
                                        mode: cameraMode,
                                        ok: Boolean(report.ok),
                                        duration_ms: report.durationMs,
                                        fail_count: telemetryFailCodes.length,
                                        fail_codes: telemetryFailCodes
                                    }, profile.id);
                                    if (activeProbePage && !activeProbePage.isClosed?.()) {
                                        const geomSnap = await activeProbePage.evaluate(() => {
                                            const el = document.getElementById('cfx-metrics');
                                            if (!el || !el.textContent || !el.textContent.trim().startsWith('{')) return null;
                                            try {
                                                const parsed = JSON.parse(el.textContent);
                                                if (parsed && parsed.geometryGate && typeof parsed.geometryGate === 'object') {
                                                    return { ts: Number(parsed.ts || 0), gate: parsed.geometryGate };
                                                }
                                            } catch {}
                                            return null;
                                        }).catch(() => null);
                                        const g = geomSnap?.gate;
                                        if (
                                            g
                                            && geomSnap.ts > lastGeometryGateTs
                                            && typeof g.backgroundDiff === 'number'
                                            && typeof g.backgroundEdgeShiftPx === 'number'
                                            && typeof g.faceGradientP95 === 'number'
                                        ) {
                                            lastGeometryGateTs = geomSnap.ts;
                                            emitCameraTelemetry('camera_geometry_gate', {
                                                backgroundDiff: g.backgroundDiff,
                                                edgeShiftPx: g.backgroundEdgeShiftPx,
                                                faceP95: g.faceGradientP95,
                                                ok: Boolean(g.pass)
                                            }, profile.id);
                                        }
                                    }
                                    if (report.gumErr) {
                                        emitCameraTelemetry('camera_gum_error', {
                                            err_name: normalizeErrCode(report.gumErr),
                                            phase: trigger === 'periodic' ? 'periodic' : 'startup'
                                        }, profile.id);
                                    }
                                    if (!report.ok) {
                                        console.error('[camera.selfcheck.failed]', JSON.stringify({
                                            profileId: profile.id,
                                            trigger,
                                            failures: report.failures,
                                            framesDrawn: report.framesDrawn,
                                            realProbe: report.realProbe,
                                            lastRealProbe: report.lastRealProbe,
                                            gumErr: report.gumErr,
                                            fingerprint: report.fingerprint
                                        }));
                                        appendSelftestLog(`selfcheck(${trigger}) FAILED failures=${JSON.stringify(report.failures)}`);
                                    } else {
                                        appendSelftestLog(`selfcheck(${trigger}) PASS frames=${frames0}->${frames1} realProbe=${report.realProbe} lastRealProbe=${report.lastRealProbe}`);
                                    }
                                };

                                const runWithTimeout = (trigger) => Promise.race([
                                    runEnvironmentSelfCheck(trigger),
                                    new Promise((resolve) => setTimeout(() => {
                                        const cur = cameraLaunchState.get(profile.id);
                                        if (trigger === 'startup' && !cur?.selfcheck) {
                                            const timeoutReport = {
                                                ok: false,
                                                checkedAt: new Date().toISOString(),
                                                trigger,
                                                profileId: profile.id,
                                                failures: ['selfcheck_timeout']
                                            };
                                            try { writeFileAtomicSync(startupCheckPath, JSON.stringify(timeoutReport, null, 2)); } catch {}
                                            cameraLaunchState.set(profile.id, { ...(cur || {}), startup: timeoutReport, selfcheck: timeoutReport });
                                            emitCameraTelemetry('camera_selfcheck', {
                                                mode: cameraMode,
                                                ok: false,
                                                duration_ms: 6000,
                                                fail_count: 1,
                                                fail_codes: ['selfcheck_timeout']
                                            }, profile.id);
                                            console.error('[camera.selfcheck.failed]', JSON.stringify(timeoutReport));
                                        }
                                        resolve();
                                    }, 6000))
                                ]).catch(() => {});

                                await runWithTimeout('startup');

                                const intervalMs = Math.max(
                                    3000,
                                    Number(process.env.CAMERA_SELFCHECK_INTERVAL_MS || 30_000) || 30_000
                                );
                                if (!session.closing && activeLocalProcesses.get(profile.id) === session) {
                                    let tickInFlight = false;
                                    session.selfCheckTimer = setInterval(() => {
                                        if (session.closing || activeLocalProcesses.get(profile.id) !== session || tickInFlight) return;
                                        tickInFlight = true;
                                        void runWithTimeout('periodic').finally(() => { tickInFlight = false; });
                                    }, intervalMs);
                                    session.selfCheckTimer.unref?.();
                                }
                            }
                        } catch (error) {
                            appendSelftestLog(`failed: ${error?.message || String(error)}`);
                            console.error('[camera.selftest.failed]', error?.message || error);
                        }
                    }, 0);
                    postLaunchCameraTimer.unref?.();
                    session.postLaunchCameraTimer = postLaunchCameraTimer;
                }

                // Non-blocking background capture of the 18-vector `start.html` live self-audit -> cloud telemetry
                if (!effectiveCloudMode) {
                    void (async () => {
                        const deadline = Date.now() + 12_000;
                        let auditPayload = null;
                        while (Date.now() < deadline) {
                            if (session.closing || activeLocalProcesses.get(profile.id) !== session) return;
                            try {
                                const cur = String(startTab.url() || '').trim();
                                if (!cur || (!cur.startsWith(startPageUrl))) return;
                                const rawJson = await startTab.evaluate(() => {
                                    const g = document.getElementById('audit-checks-grid');
                                    return g && g.dataset && g.dataset.auditDone === '1' ? (g.dataset.auditJson || '') : '';
                                });
                                if (rawJson) {
                                    auditPayload = JSON.parse(rawJson);
                                    break;
                                }
                            } catch {
                                return;
                            }
                            await new Promise((r) => setTimeout(r, 350));
                        }
                        if (!auditPayload || typeof auditPayload !== 'object') return;
                        const passed = Number(auditPayload.passedCount ?? 0);
                        const total = Number(auditPayload.totalCount ?? 0);
                        const failedChecks = Array.isArray(auditPayload.failedChecks) ? auditPayload.failedChecks : [];
                        const summaryMsg = failedChecks.length === 0
                            ? `Self-audit ${passed}/${total} PASS (${preset.presetId}, ${geoLocale.country || 'direct'}/${geoLocale.primaryLang})`
                            : `Self-audit ${passed}/${total} FAIL (${failedChecks.length}异常): ${failedChecks.map((f) => `${f.name}: ${f.detail}`).join(' | ')}`;
                        if (failedChecks.length > 0) {
                            console.warn(`[self-audit] [${profile.id}] ${summaryMsg}`);
                        } else {
                            console.log(`[self-audit] [${profile.id}] ${summaryMsg}`);
                        }
                        try {
                            const tel = getAdminTelemetry();
                            tel.capture({
                                level: failedChecks.length > 0 ? 'warn' : 'info',
                                category: 'self-audit',
                                message: summaryMsg,
                                context: {
                                    profileId: profile.id,
                                    profileName: profile.name || '',
                                    presetId: preset.presetId,
                                    os: preset.os,
                                    country: geoLocale.country || null,
                                    timezone: geoLocale.timezone || null,
                                    primaryLang: geoLocale.primaryLang || null,
                                    languages: geoLocale.languages || [],
                                    browserKind: browser.kind,
                                    browserVersion: browser.version || null,
                                    netdEngine: relay?.engine || null,
                                    passedCount: passed,
                                    totalCount: total,
                                    allPassed: Boolean(auditPayload.allPassed),
                                    failedChecks
                                }
                            });
                            if (failedChecks.length > 0) {
                                void tel.flush?.().catch(() => {});
                            }
                        } catch {}
                    })();
                }

                // Restore extra tabs asynchronously in the background INSIDE Window 0
                // (browser.link.open_newwindow=3 + browser.tabs.loadDivertedInBackground=true).
                // IMPORTANT: In Playwright Firefox/Camoufox, `pwContext.newPage()` ALWAYS spawns a
                // second top-level OS window instead of a tab in Window 0! Only open extra tabs via
                // a trusted click (or Juggler-permitted window.open fallback) on our local `start.html`.
                const extraUrls = targetUrls
                    .filter((u) => u && /^https?:\/\//i.test(u) && u !== startPageUrl && !alreadyOpenUrls.has(u));
                if (extraUrls.length > 0) {
                    tabTracker.setPendingRestoreUrls(extraUrls);
                    void (async () => {
                        const isStillOnStartPage = () => {
                            try {
                                const cur = String(startTab.url() || '').trim();
                                return cur === startPageUrl || cur.startsWith(`${startPageUrl}#`) || cur.startsWith(`${startPageUrl}?`);
                            } catch {
                                return false;
                            }
                        };
                        try {
                            for (const extraUrl of extraUrls) {
                                if (session.closing || activeLocalProcesses.get(profile.id) !== session) break;
                                if (!isStillOnStartPage()) break;
                                let openedPage = null;
                                try {
                                    const popupPromise = pwContext.waitForEvent('page', { timeout: 3000 }).catch(() => null);
                                    await startTab.evaluate((href) => {
                                        let el = document.getElementById('cfx-restore-tab-anchor');
                                        if (!el) {
                                            el = document.createElement('a');
                                            el.id = 'cfx-restore-tab-anchor';
                                            el.target = '_blank';
                                            el.rel = 'noopener noreferrer';
                                            el.style.cssText = 'position:fixed;left:0;top:0;width:2px;height:2px;opacity:0;z-index:2147483647;pointer-events:auto;';
                                            document.body?.appendChild(el);
                                        }
                                        el.href = href;
                                    }, extraUrl);
                                    if (!isStillOnStartPage()) break;
                                    await startTab.click('#cfx-restore-tab-anchor', { force: true, noWaitAfter: true, timeout: 3000 });
                                    openedPage = await popupPromise;
                                    if (!openedPage && !session.closing && isStillOnStartPage()) {
                                        const retryPopupPromise = pwContext.waitForEvent('page', { timeout: 3500 }).catch(() => null);
                                        await startTab.evaluate((href) => {
                                            window.open(href, '_blank', 'noopener,noreferrer');
                                        }, extraUrl).catch(() => {});
                                        openedPage = await retryPopupPromise;
                                    }
                                    if (openedPage) {
                                        tabTracker.markRestoreTabOpened(extraUrl, openedPage);
                                    } else {
                                        console.warn(`[Camoufox Studio] Session tab restore did not open page for ${extraUrl}`);
                                    }
                                } catch (restoreErr) {
                                    console.warn(`[Camoufox Studio] Session tab restore failed for ${extraUrl}: ${restoreErr?.message || restoreErr}`);
                                }
                            }
                            if (isStillOnStartPage()) {
                                await startTab.evaluate(() => {
                                    document.getElementById('cfx-restore-tab-anchor')?.remove();
                                }).catch(() => {});
                            }
                            if (!session.closing && activeLocalProcesses.get(profile.id) === session) {
                                if (isStillOnStartPage()) {
                                    await startTab.bringToFront().catch(() => {});
                                }
                            }
                        } finally {
                            if (!session.closing) {
                                tabTracker.scheduleSave({ reason: 'restore-done' });
                            }
                        }
                    })();
                } else {
                    tabTracker.scheduleSave({ reason: 'launch' });
                }

                // Periodic lightweight sync catches any SPA URL transitions or UI-opened tabs
                // without rewriting disk unless the normalized URL list actually changed.
                tabSyncPollTimer = setInterval(() => {
                    if (!session.closing && session.pwContext) {
                        tabTracker.scheduleSave({ reason: 'poll' });
                    }
                }, 10_000);
                tabSyncPollTimer.unref?.();

                pwContext.on('close', () => {
                    void session.closeAsync({ fromCloseEvent: true });
                });

                // Bind OS PID asynchronously (non-blocking ps) for macOS Dock stack & floating 2FA + Google Translate HUD
                void (async () => {
                    for (let i = 0; i < 16; i++) {
                        if (session.closing || activeLocalProcesses.get(profile.id) !== session) return;
                        const pidMap = await refreshRunningProfilePidsAsync(true);
                        if (session.closing || activeLocalProcesses.get(profile.id) !== session) return;
                        const live = pidMap.get(profile.id);
                        if (live) {
                            session.pid = live;
                            addActiveDockStackItem({ profile, pid: live, icnsPath: dockIcnsPath });
                            void ensureDockFanStackPinned();
                            if (!session.hud && !session.closing) {
                                const hudOnTelemetry = CLOUD_MODE
                                    ? null
                                    : (ev) => {
                                        try { getAdminTelemetry().capture(ev); } catch {}
                                    };
                                session.hud = spawnBrowserAccountHud({
                                    profile,
                                    pid: live,
                                    runtimeRoot,
                                    rpcPort: getBoundServerPort(),
                                    rpcToken: STUDIO_INTERNAL_TOKEN,
                                    onTelemetry: hudOnTelemetry
                                });
                                if (!session.hud && process.platform === 'darwin') {
                                    void ensureHudPyObjcInstalledBackground({ onTelemetry: hudOnTelemetry }).then((res) => {
                                        if (res?.ok && !session.hud && !session.closing && activeLocalProcesses.get(profile.id) === session) {
                                            session.hud = spawnBrowserAccountHud({
                                                profile,
                                                pid: live,
                                                runtimeRoot,
                                                rpcPort: getBoundServerPort(),
                                                rpcToken: STUDIO_INTERNAL_TOKEN,
                                                onTelemetry: hudOnTelemetry
                                            });
                                        }
                                    }).catch(() => {});
                                }
                            }
                            break;
                        }
                        await new Promise((r) => setTimeout(r, 180));
                    }
                })();

                return {
                    pid: session.pid,
                    engine: browser.label,
                    recording: Boolean(trafficRecorder),
                    networkEngine: relay?.engine || 'direct',
                    relayPort: relay?.port || null,
                    dnsStubPort: relay?.dnsStubPort || null,
                    dohPort: relay?.dohPort || null,
                    dnsMode: relay?.dnsMode || null,
                    tcp2udpPort: relay?.tcp2udpPort || null,
                    udpProxied: Boolean(relay?.udpSupported)
                };
            } catch (pwErr) {
                if (isLaunchCancelled() || pwErr?.code === 'launch_timeout') {
                    await session.closeAsync();
                    throw pwErr;
                }
                if (requiresProxyIsolation) {
                    await session.closeAsync();
                    throw new RpcError(
                        502,
                        `环境 #${profile.serial_number || profile.id} 的受控浏览器上下文启动失败（${pwErr?.message || pwErr}），已拒绝降级为无保护直连进程。`,
                        'playwright_launch_failed_closed'
                    );
                }
                console.warn(`[Camoufox Studio] Playwright recorded context fallback to direct spawn: ${pwErr?.message || pwErr}`);
                await finalizeTrafficRecorder();
                nativeLogEnv = launchBundle.env;
            }
        }

        let args;
        if (browser.kind === 'firefox' || browser.kind === 'camoufox') {
            args = ['--no-remote', '--profile', browserDataDir, '--new-window', ...targetUrls];
        } else {
            args = [
                `--user-data-dir=${browserDataDir}`,
                '--no-first-run',
                '--no-default-browser-check',
                '--new-window'
            ];
            if (effectiveProxy && effectiveProxy.host && effectiveProxy.port && effectiveProxy.kind !== 'wireguard') {
                args.push(`--proxy-server=${effectiveProxy.kind}://${effectiveProxy.host}:${effectiveProxy.port}`);
                args.push('--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1');
                args.push('--force-webrtc-ip-handling-policy=disable_non_proxied_udp');
            }
            args.push(...targetUrls);
        }

        // Spawn the Mach-O binary inside Browser-<serial>.app/Contents/MacOS/ directly with full envve()
        // so 32KB+ CAMOU_CONFIG_1/CAMOU_PREFS_1 chunks are NEVER truncated by LaunchServices XPC `open --env`!
        if (isLaunchCancelled()) {
            await session.closeAsync();
            throw new RpcError(504, `环境 #${profile?.serial_number || profile?.id} 启动已超时取消。`, 'launch_timeout');
        }
        const child = spawn(executable, args, {
            detached: false,
            stdio: 'ignore',
            env: nativeLogEnv
        });
        const browserPid = child.pid;
        session.child = child;
        session.pid = browserPid;
        if (browserPid && !session.closing) {
            addActiveDockStackItem({ profile, pid: browserPid, icnsPath: dockIcnsPath });
            void ensureDockFanStackPinned();
            session.hud = spawnBrowserAccountHud({
                profile,
                pid: browserPid,
                runtimeRoot,
                rpcPort: getBoundServerPort(),
                rpcToken: STUDIO_INTERNAL_TOKEN,
                onTelemetry: CLOUD_MODE ? null : (ev) => { try { getAdminTelemetry().capture(ev); } catch {} }
            });
        }
        child.once('exit', cleanupSession);
        child.once('error', cleanupSession);

        return {
            pid: browserPid,
            engine: browser.label,
            recording: false,
            networkEngine: relay?.engine || 'direct',
            relayPort: relay?.port || null,
            dnsStubPort: relay?.dnsStubPort || null,
            dohPort: relay?.dohPort || null,
            dnsMode: relay?.dnsMode || null,
            tcp2udpPort: relay?.tcp2udpPort || null,
            udpProxied: Boolean(relay?.udpSupported)
        };
    } catch (err) {
        if (!err?.__telemetryCaptured) {
            try {
                const errMsg = String(err?.message || err || '');
                const isNetd = /netd|nexus-doh/i.test(errMsg);
                getAdminTelemetry().capture({
                    level: 'error',
                    category: isNetd ? 'netd-boot' : 'browser-launch',
                    message: errMsg || 'Local browser launch failed',
                    error: err instanceof Error ? err : null,
                    context: {
                        profileId: profile?.id || null,
                        profileName: profile?.name || null,
                        serialNumber: profile?.serial_number ?? null,
                        browser: browser?.label || browser?.kind || null,
                        executable: browser?.executable || null,
                        proxy: sanitizeProxyForTelemetry(proxy),
                        networkConfig: effectiveNetworkConfig || null,
                        exitCode: err?.exitCode ?? null,
                        signal: err?.signal ?? null,
                        netdStderr: err?.netdStderr ?? null,
                        netdBin: err?.netdBin ?? null,
                        pluginsDir: err?.pluginsDir ?? null
                    }
                });
                if (err && typeof err === 'object') {
                    try { err.__telemetryCaptured = true; } catch {}
                }
            } catch {
                // Telemetry capture must never mask the real launch error
            }
        }
        if (!sessionRegistered) {
            try { relay?.close(); } catch { /* ignore */ }
        }
        throw err;
    }
}

async function gracefulTerminateMacPids(pids) {
    if (process.platform !== 'darwin' || pids.length === 0) return false;
    const pyCode = [
        'import AppKit, sys',
        'for arg in sys.argv[1:]:',
        '    try:',
        '        app = AppKit.NSRunningApplication.runningApplicationWithProcessIdentifier_(int(arg))',
        '        if app:',
        '            app.terminate()',
        '    except Exception:',
        '        pass'
    ].join('\n');
    for (const py of ['/usr/bin/python3', '/opt/homebrew/bin/python3', 'python3']) {
        try {
            await execFileAsync(py, ['-c', pyCode, ...pids.map(String)], { timeout: 3000 });
            return true;
        } catch {
            // try next python
        }
    }
    return false;
}

async function stopManyLocalBrowserWindows(profileIds) {
    const ids = [...new Set((Array.isArray(profileIds) ? profileIds : []).map((x) => String(x || '')).filter(Boolean))];
    if (ids.length === 0) return { stopped: 0, total: 0 };

    const liveMap = await refreshRunningProfilePidsAsync(true);
    const pidsToWait = [];
    let stopped = 0;

    for (const id of ids) {
        if (inFlightLaunches.has(id)) {
            inFlightLaunches.delete(id);
        }
        const entry = activeLocalProcesses.get(id);
        const targetPid = entry?.child?.pid || entry?.pid || liveMap.get(id) || null;
        try { entry?.flushLiveSessionTabsNow?.({ explicitStop: true }); } catch {}
        if (entry?.closeAsync) {
            await entry.closeAsync({ explicitStop: true });
        } else if (entry?.cleanupSession) {
            entry.cleanupSession();
        } else {
            activeLocalProcesses.delete(id);
            removeActiveDockStackItem(id);
            try { entry?.relay?.close(); } catch { /* ignore */ }
        }
        if (targetPid && isPidAlive(targetPid)) {
            pidsToWait.push(targetPid);
            stopped++;
        } else if (entry) {
            stopped++;
        }
    }

    if (pidsToWait.length > 0) {
        // Send graceful macOS NSRunningApplication.terminate() (native Cmd+Q -> exit 0, ZERO crash dialogs!)
        const usedGraceful = await gracefulTerminateMacPids(pidsToWait);
        if (!usedGraceful) {
            for (const pid of pidsToWait) {
                try { process.kill(pid, 'SIGTERM'); } catch { /* ignore */ }
            }
        }
        // Wait up to 3.0s in parallel (all windows typically exit cleanly within ~400-800ms)
        for (let i = 0; i < 30; i++) {
            const remaining = pidsToWait.filter((pid) => isPidAlive(pid));
            if (remaining.length === 0) break;
            // After 1.5s, nudge any window that ignored Cmd+Q with SIGTERM
            if (i === 15) {
                for (const pid of remaining) {
                    try { process.kill(pid, 'SIGTERM'); } catch { /* ignore */ }
                }
            }
            await new Promise((r) => setTimeout(r, 100));
        }
        // Only SIGKILL genuinely hung processes after 3.0s
        for (const pid of pidsToWait) {
            if (isPidAlive(pid)) {
                try { process.kill(pid, 'SIGKILL'); } catch { /* ignore */ }
            }
        }
    }

    cachedOsProfilePids.at = 0;
    return { stopped, total: ids.length };
}

async function stopLocalBrowserWindow(profileId) {
    const res = await stopManyLocalBrowserWindows([profileId]);
    return res.stopped > 0;
}
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const _parentDir = path.resolve(__dirname, '..');
const _grandParentDir = path.resolve(__dirname, '..', '..');
const REPO_ROOT = (!fs.existsSync(path.join(_parentDir, 'package.json')) && fs.existsSync(path.join(_grandParentDir, 'package.json')))
    ? _grandParentDir
    : _parentDir;
const DIST_DIR = path.join(__dirname, 'dist');
const STUDIO_VERSION = (() => {
    for (const candidate of [
        path.join(__dirname, 'package.json'),
        path.join(REPO_ROOT, 'package.json')
    ]) {
        try {
            if (!fs.existsSync(candidate)) continue;
            const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8'));
            if (parsed?.version && (parsed.name === 'camoufox-studio-ui' || parsed.name === 'camoufox-studio-runtime')) {
                return String(parsed.version).trim();
            }
        } catch {
            // continue
        }
    }
    return '1.1.0';
})();
const HOST = process.env.CAMOUFOX_UI_HOST || '127.0.0.1';
const CLOUD_MODE = process.env.CAMOUFOX_CLOUD_MODE === '1';
const IS_CLIENT_EDITION = !CLOUD_MODE && String(process.env.CAMOUFOX_EDITION || '').trim().toLowerCase() === 'client';
const EFFECTIVE_EDITION = IS_CLIENT_EDITION ? 'client' : 'admin';
const STRICT_NO_DIRECT_EGRESS = process.env.CAMOUFOX_DISABLE_DIRECT_EGRESS === '1' || CLOUD_MODE;
const STUDIO_INTERNAL_TOKEN = String(process.env.STUDIO_INTERNAL_TOKEN || '').trim();

let _localCloudSync = null;
function getLocalCloudSyncManager() {
    if (!_localCloudSync) {
        let resolvedStateDir = null;
        try {
            resolvedStateDir = ensureStateDirectory();
        } catch {
            try { resolvedStateDir = getStateDirectory(); } catch {}
        }
        _localCloudSync = createLocalCloudSyncManager({
            stateDir: resolvedStateDir,
            getCloudConfig: () => normalizeCloudConfig(loadState().cloudConfig || {}),
            getSessionCookie: (serverUrl) => getCloudSyncSessionCookie(serverUrl),
            setSessionCookie: (serverUrl, cookiePair) => setCloudSyncSessionCookie(serverUrl, cookiePair),
            loadStudioState: () => loadState(),
            saveStudioState: (nextState, opts) => saveState(nextState, opts),
            resolveProfileDir: (profile, opts) => resolveProfileDataDir(profile, opts),
            isProfileRunning: isProfileRunningForSync,
            getSyncDuplex: () => getSyncDuplexManager(),
            buildZstdAcceptHeaders: (duplex) => buildSyncZstdAcceptHeaders(duplex),
            syncServerDictFromHeaders: (headers, duplex) => maybeSyncServerDictFromSyncHeaders(headers, duplex),
            pushClientTxDict: (cfg, dictEntry, duplex) => pushClientTxDictForSync(cfg, dictEntry, duplex),
            onEvent: (ev) => {
                if (ev?.status === 'error') {
                    try {
                        getAdminTelemetry().capture({
                            level: 'warn',
                            category: 'local-cloud-sync',
                            message: `Local-cloud ${ev.direction} sync failed for ${ev.profileName || ev.profileId}: ${ev.error}`,
                            context: ev
                        });
                    } catch {}
                }
            }
        });
    }
    return _localCloudSync;
}

function notifyLocalProfileSessionEnded(profileId) {
    if (CLOUD_MODE || !_localCloudSync || bridgeShutdownPromise) return;
    void _localCloudSync.handleProfileSessionEnded(profileId, { asyncUpload: true }).catch((err) => {
        console.warn(`[local-cloud-sync] Auto sync on close failed for ${profileId}: ${err?.message || err}`);
    });
}

let _adminAppUpdater = null;
function getAdminAppUpdater() {
    if (!_adminAppUpdater) {
        _adminAppUpdater = createDesktopAppUpdater({
            edition: EFFECTIVE_EDITION,
            currentVersion: STUDIO_VERSION,
            getCloudConfig: () => normalizeCloudConfig(loadState().cloudConfig || {}),
            baseDir: __dirname,
            getActiveProfilesCount: () => activeLocalProcesses.size
        });
    }
    return _adminAppUpdater;
}

let _adminTelemetry = null;
function getAdminTelemetry() {
    if (!_adminTelemetry) {
        const directEntry =
            Boolean(process.argv[1]) &&
            (path.resolve(process.argv[1]) === fileURLToPath(import.meta.url) ||
                process.argv[1].endsWith('desktop/server.mjs') ||
                process.argv[1].endsWith('desktop/local-server.mjs'));
        const enabled =
            !CLOUD_MODE &&
            process.env.CAMOUFOX_TELEMETRY_DISABLED !== '1' &&
            (directEntry ||
                process.env.CAMOUFOX_STUDIO_FORCE_LISTEN === '1' ||
                process.env.CAMOUFOX_TELEMETRY_ENABLED === '1');
        let resolvedStateDir = null;
        try {
            resolvedStateDir = enabled ? ensureStateDirectory() : getStateDirectory();
        } catch {
            resolvedStateDir = null;
        }
        _adminTelemetry = createDesktopTelemetry({
            edition: EFFECTIVE_EDITION,
            appVersion: STUDIO_VERSION,
            getCloudConfig: () => normalizeCloudConfig(loadState().cloudConfig || {}),
            baseDir: __dirname,
            stateDir: resolvedStateDir,
            collectLogs: enabled,
            enabled
        });
    }
    return _adminTelemetry;
}

function verifyInternalTokenHeader(req, expectedToken = STUDIO_INTERNAL_TOKEN) {
    const expected = String(expectedToken || '').trim();
    if (!expected) return true;
    const rawHeader = req?.headers?.['x-camoufox-internal-token'];
    const supplied = typeof rawHeader === 'string'
        ? rawHeader.trim()
        : (Array.isArray(rawHeader) && rawHeader.length > 0 ? String(rawHeader[0] || '').trim() : '');
    if (!supplied) return false;
    const a = Buffer.from(expected, 'utf8');
    const b = Buffer.from(supplied, 'utf8');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
}

async function assertPublicProxyHostForCloud(rawHost, {
    strictMode = STRICT_NO_DIRECT_EGRESS || CLOUD_MODE,
    dnsLookupFn = dns.lookup,
    label = 'Proxy host',
    allowUnresolvedDns = false
} = {}) {
    if (!strictMode) return null;
    const host = String(rawHost || '').trim();
    if (!host) {
        throw new RpcError(400, `${label} is required.`, 'ssrf_blocked');
    }
    const literalCategory = classifyPrivateOrLoopbackHost(host);
    if (literalCategory) {
        throw new RpcError(
            403,
            `${label} "${host}" is blocked in strict/cloud egress mode (${literalCategory}).`,
            'ssrf_blocked'
        );
    }
    const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
    if (net.isIP(bare)) {
        return { host: bare, addresses: [bare] };
    }
    let resolvedEntries;
    try {
        const res = await dnsLookupFn(bare, { all: true });
        resolvedEntries = Array.isArray(res) ? res : (res && res.address ? [res] : []);
    } catch (err) {
        if (allowUnresolvedDns) return { host: bare, addresses: [] };
        throw new RpcError(
            400,
            `Could not resolve ${label.toLowerCase()} "${host}": ${err?.message || err}`,
            'dns_failed'
        );
    }
    const addresses = [];
    for (const entry of resolvedEntries) {
        const addr = typeof entry === 'string' ? entry : entry?.address;
        if (!addr) continue;
        const resolvedCat = classifyPrivateOrLoopbackHost(addr);
        if (resolvedCat) {
            throw new RpcError(
                403,
                `${label} "${host}" resolved to blocked address ${addr} (${resolvedCat}) in strict/cloud egress mode.`,
                'ssrf_blocked'
            );
        }
        addresses.push(addr);
    }
    return { host: bare, addresses };
}

async function assertPublicHttpUrlForCloud(rawUrl, {
    strictMode = STRICT_NO_DIRECT_EGRESS || CLOUD_MODE,
    dnsLookupFn = dns.lookup,
    label = 'URL'
} = {}) {
    if (!strictMode) return null;
    const trimmed = String(rawUrl || '').trim();
    if (!trimmed) return null;
    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new RpcError(400, `Invalid ${label}: must be a valid http(s) URL.`, 'ssrf_blocked');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new RpcError(403, `${label} protocol "${parsed.protocol}" is forbidden; only http(s) is allowed.`, 'ssrf_blocked');
    }
    await assertPublicProxyHostForCloud(parsed.hostname, {
        strictMode,
        dnsLookupFn,
        label
    });
    return parsed;
}

const parsedEnvPort = Number.parseInt(process.env.CAMOUFOX_UI_PORT ?? '5274', 10);
const PORT = Number.isInteger(parsedEnvPort) && parsedEnvPort >= 0 && parsedEnvPort <= 65535 ? parsedEnvPort : 5274;
let boundServerPort = PORT > 0 ? PORT : 5274;
function getBoundServerPort() {
    return boundServerPort;
}

const ALL_LOCAL_PERMS = [
    'view', 'launch', 'edit_profile', 'edit_fingerprint', 'edit_proxy',
    'reveal_secrets', 'export_cookies', 'create_profile', 'delete_profile',
    'manage_access'
];

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.mjs': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.ico': 'image/x-icon',
    '.woff2': 'font/woff2',
    '.woff': 'font/woff',
    '.txt': 'text/plain; charset=utf-8'
};

const EDITABLE_ENV_KEYS = [
    'PROFILE_SERVICE',
    'CAMOUFOX_OS',
    'CAMOUFOX_PRESET_ID',
    'CAMOUFOX_COUNTRY',
    'CAMOUFOX_HEADLESS',
    'CAMOUFOX_HUMANIZE',
    'CAMOUFOX_GEOIP',
    'CAMOUFOX_CANVAS_NOISE',
    'CAMOUFOX_PORT_SCAN_MODE',
    'CAMOUFOX_ALLOW_DIRECT',
    'CAMOUFOX_AUDIT_ON_START',
    'CAMOUFOX_RECORD_TRAFFIC',
    'CAMOUFOX_RECORD_BODIES',
    'CAMOUFOX_RECORD_WIRE_LOG',
    'CAMOUFOX_SSLKEYLOG',
    'CAMOUFOX_NECKO_MOZ_LOG',
    'CAMOUFOX_RECORD_HAR',
    'CAMOUFOX_TRAFFIC_MAX_BODY_BYTES',
    'GPM_API_URL',
    'DOLPHIN_API_URL',
    'ACCOUNTS_COUNT',
    'THREADS_COUNT',
    'LOG_LEVEL'
];

const SECRET_ENV_KEYS = [
    { key: 'SMS_VERIFY_API_KEY', label: 'SMS Verification API Key', group: 'SMS', secret: true, placeholder: 'sms_verify_...' },
    { key: 'DOLPHIN_API_KEY', label: 'Dolphin Anty Authorization', group: 'Dolphin', secret: true, placeholder: 'Bearer <token>' },
    { key: 'DOLPHIN_FOLDER_ID', label: 'Dolphin Folder ID', group: 'Dolphin', secret: false, placeholder: 'optional folder id' },
    { key: 'DOLPHIN_TRUSTED_HTTP_API_URL', label: 'Dolphin Trusted Loopback HTTP URL', group: 'Dolphin', secret: false, placeholder: 'http://127.0.0.1:30898' },
    { key: 'GPM_TRUSTED_HTTP_API_URL', label: 'GPM Trusted Loopback HTTP URL', group: 'GPM', secret: false, placeholder: 'http://127.0.0.1:14517' },
    { key: 'GOLOGIN_API_KEY', label: 'GoLogin API Key', group: 'GoLogin', secret: true, placeholder: 'eyJhbGci...' },
    { key: 'OMOCAPTCHA_KEY', label: 'OMO Captcha Key', group: 'Captcha', secret: true, placeholder: 'optional extension key' }
];

function generateLocalApiKey() {
    return `cfx_live_${crypto.randomBytes(20).toString('hex')}`;
}

class RpcError extends Error {
    constructor(status, message, code = null, body = null) {
        super(message);
        this.status = status;
        this.code = code;
        this.body = body;
    }
}

// ---------------------------------------------------------------------------
// State storage (0600 private JSON under app state directory)
// ---------------------------------------------------------------------------

function stateFilePath() {
    const dir = ensureStateDirectory();
    return path.join(dir, 'desktop-state.json');
}

function proxiesFilePath() {
    const dir = ensureStateDirectory();
    ensurePrivateDirectory(path.join(dir, 'config'), { requireOwner: true });
    return path.join(dir, 'config', 'proxies.txt');
}

function envFilePath() {
    const dir = ensureStateDirectory();
    return path.join(dir, '.env');
}

function readExtensionCatalogue() {
    const candidatePaths = [
        path.join(__dirname, 'vendor', 'extensions', 'catalogue.json'),
        path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions', 'catalogue.json'),
        path.join(REPO_ROOT, 'shared', 'extensions', 'catalogue.json'),
        path.join(__dirname, '..', 'shared', 'extensions', 'catalogue.json')
    ];
    for (const p of candidatePaths) {
        if (fs.existsSync(p)) {
            try {
                return JSON.parse(fs.readFileSync(p, 'utf8'));
            } catch {}
        }
    }
    return [
        {
            id: 'google-qr-sms-helper',
            name: 'Google QR 短信验证助手',
            summary: {
                en: "Switches Google's mandatory cross-device QR code verification back to standard 6-digit SMS verification on desktop browsers.",
                ru: 'Переключает обязательную QR-верификацию Google обратно на ввод 6-значного SMS-кода.',
                zh: '将 Google 扫码验证一键降级回传统的 6 位短信验证码。'
            },
            category: 'Authentication',
            homepage: 'https://github.com/havenicec/google-qr-sms-helper',
            licence: 'MIT',
            added_by: 'havenicec',
            added_on: '2026-11-29'
        },
        {
            id: 'gemini-auth-helper',
            name: 'gemini 授权助手',
            summary: {
                en: 'Verifies the active Google account, connects to Gemini customer pages, and relays native Google OAuth callbacks (Camoufox XPI port).',
                ru: 'Проверяет активный аккаунт Google, подключается к клиентским страницам Gemini и передает callback авторизации Google (порт XPI для Camoufox).',
                zh: '核对 Google 邮箱，连接 Gemini 客户页面并完成 Google 授权（Camoufox 兼容 XPI 移植版）。'
            },
            category: 'Authentication',
            homepage: 'https://aiaiaiaiaiai.lol',
            licence: 'Proprietary',
            added_by: 'local',
            added_on: '2026-12-09'
        }
    ];
}

function getCustomExtensionsRoot() {
    return path.join(ensureStateDirectory(), 'extensions');
}

function resolveExtensionDir(extId) {
    const safeId = String(extId || '').trim();
    if (!safeId || safeId.includes('/') || safeId.includes('\\') || safeId.includes('..')) return null;
    const candidates = [
        path.join(__dirname, 'vendor', 'extensions', safeId),
        path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions', safeId),
        path.join(__dirname, '..', 'desktop', 'vendor', 'extensions', safeId),
        path.join(getCustomExtensionsRoot(), safeId)
    ];
    for (const c of candidates) {
        if (fs.existsSync(path.join(c, 'manifest.json'))) {
            return c;
        }
    }
    return null;
}

function resolveExtensionXpi(extId) {
    const safeId = String(extId || '').trim();
    if (!safeId || safeId.includes('/') || safeId.includes('\\') || safeId.includes('..')) return null;
    const candidates = [
        path.join(__dirname, 'vendor', 'extensions', `${safeId}.xpi`),
        path.join(REPO_ROOT, 'desktop', 'vendor', 'extensions', `${safeId}.xpi`),
        path.join(__dirname, '..', 'desktop', 'vendor', 'extensions', `${safeId}.xpi`),
        path.join(getCustomExtensionsRoot(), `${safeId}.xpi`),
        (() => {
            const dir = resolveExtensionDir(safeId);
            return dir ? path.join(path.dirname(dir), `${safeId}.xpi`) : null;
        })()
    ].filter(Boolean);
    for (const c of candidates) {
        if (fs.existsSync(c)) {
            return c;
        }
    }
    return null;
}

function getExtensionGeckoId(extId) {
    const dir = resolveExtensionDir(extId);
    if (dir) {
        try {
            const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
            const geckoId = manifest.browser_specific_settings?.gecko?.id || manifest.applications?.gecko?.id;
            if (geckoId) return geckoId;
        } catch {}
    }
    if (extId === 'google-qr-sms-helper') return 'google-qr-sms-helper@camoufox.local';
    return `${extId}@camoufox.local`;
}

function findBundledExtensionIdByGeckoId(geckoId) {
    const normalized = String(geckoId || '').trim().toLowerCase();
    if (!normalized) return null;
    for (const entry of readExtensionCatalogue()) {
        const id = String(entry?.id || '').trim();
        if (!id) continue;
        if (getExtensionGeckoId(id).toLowerCase() === normalized) {
            return id;
        }
    }
    return null;
}

function sanitizeExtensionSlug(raw) {
    const cleaned = String(raw || '')
        .trim()
        .toLowerCase()
        .replace(/@camoufox\.local$/i, '')
        .replace(/[^a-z0-9._-]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 64);
    return cleaned || 'custom-extension';
}

function normalizeRelativeUploadPath(rawPath) {
    const normalized = String(rawPath || '').replace(/\\/g, '/').replace(/^\/+/, '');
    if (!normalized || normalized.includes('\0')) return null;
    const parts = normalized.split('/').filter(Boolean);
    if (parts.length === 0 || parts.some((p) => p === '.' || p === '..')) return null;
    return parts.join('/');
}

function importUploadedExtensionEntries(fileEntries) {
    if (!Array.isArray(fileEntries) || fileEntries.length === 0) {
        throw new RpcError(400, 'no_manifest');
    }

    const normalizedEntries = [];
    let totalBytes = 0;
    const MAX_BYTES = 100 * 1024 * 1024;

    for (const entry of fileEntries) {
        const rel = normalizeRelativeUploadPath(entry?.path);
        if (!rel) continue;
        const buf = Buffer.isBuffer(entry.buf)
            ? entry.buf
            : Buffer.from(String(entry?.b64 || ''), 'base64');
        totalBytes += buf.length;
        if (totalBytes > MAX_BYTES) {
            throw new RpcError(413, 'too_big');
        }
        normalizedEntries.push({ rel, buf });
    }

    if (normalizedEntries.length === 0) {
        throw new RpcError(400, 'no_manifest');
    }

    // Strip a single common top-level wrapper folder (standard webkitRelativePath / zipped folder layout)
    const firstSegments = new Set(normalizedEntries.map((e) => e.rel.split('/')[0]));
    const hasTopManifest = normalizedEntries.some((e) => e.rel === 'manifest.json');
    let strippedEntries = normalizedEntries;
    if (!hasTopManifest && firstSegments.size === 1) {
        const prefix = `${[...firstSegments][0]}/`;
        if (normalizedEntries.every((e) => e.rel.startsWith(prefix))) {
            strippedEntries = normalizedEntries.map((e) => ({
                rel: e.rel.slice(prefix.length),
                buf: e.buf
            }));
        }
    }

    const manifestMatches = strippedEntries.filter(
        (e) => e.rel === 'manifest.json' || e.rel.endsWith('/manifest.json')
    );
    const rootManifestEntry = strippedEntries.find((e) => e.rel === 'manifest.json');
    if (manifestMatches.length === 0 || !rootManifestEntry) {
        throw new RpcError(400, 'no_manifest');
    }
    if (manifestMatches.length > 1) {
        throw new RpcError(400, 'several_manifests');
    }

    let manifest;
    try {
        manifest = JSON.parse(rootManifestEntry.buf.toString('utf8'));
    } catch {
        throw new RpcError(400, 'not_a_package');
    }
    if (!manifest || typeof manifest !== 'object') {
        throw new RpcError(400, 'not_a_package');
    }

    const rawGeckoId = manifest.browser_specific_settings?.gecko?.id || manifest.applications?.gecko?.id || '';
    if (!rawGeckoId && (manifest.minimum_chrome_version || manifest.background?.service_worker)) {
        throw new RpcError(
            400,
            '该插件是 Chrome/Chromium MV3 扩展，Camoufox（Firefox/Gecko）无法直接加载；请选择已移植的 Firefox/Camoufox 扩展目录或 .xpi/.zip 包。'
        );
    }

    const bundledMatch = findBundledExtensionIdByGeckoId(rawGeckoId);
    if (bundledMatch) {
        const bundledDir = resolveExtensionDir(bundledMatch);
        if (bundledDir) {
            return {
                id: bundledMatch,
                name: manifest.name || bundledMatch,
                version: manifest.version || '1.0.0',
                path: bundledDir,
                key_source: 'saved'
            };
        }
    }

    const hash = crypto.createHash('sha256').update(rootManifestEntry.buf).digest('hex').slice(0, 8);
    const baseSlug = sanitizeExtensionSlug(rawGeckoId || manifest.name || `ext-${hash}`);
    const extId = rawGeckoId ? baseSlug : `${baseSlug}-${hash}`;
    const effectiveGeckoId = rawGeckoId || `${extId}@camoufox.local`;

    if (!rawGeckoId) {
        manifest.browser_specific_settings = {
            ...(manifest.browser_specific_settings || {}),
            gecko: {
                ...(manifest.browser_specific_settings?.gecko || {}),
                id: effectiveGeckoId
            }
        };
    }

    const customRoot = getCustomExtensionsRoot();
    fs.mkdirSync(customRoot, { recursive: true });
    const stageDir = path.join(customRoot, `.stage-${extId}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`);
    const finalDir = path.join(customRoot, extId);
    const outXpi = path.join(customRoot, `${extId}.xpi`);

    try {
        fs.mkdirSync(stageDir, { recursive: true });
        for (const item of strippedEntries) {
            const dest = path.resolve(stageDir, item.rel);
            if (!dest.startsWith(stageDir + path.sep)) continue;
            fs.mkdirSync(path.dirname(dest), { recursive: true });
            if (item.rel === 'manifest.json' && !rawGeckoId) {
                fs.writeFileSync(dest, JSON.stringify(manifest, null, 2) + '\n');
            } else {
                fs.writeFileSync(dest, item.buf);
            }
        }
        const tmpXpi = `${outXpi}.tmp-${Date.now()}`;
        execFileSync('/usr/bin/zip', ['-q', '-r', '-9', tmpXpi, '.'], { cwd: stageDir, stdio: 'pipe' });
        if (fs.existsSync(finalDir)) {
            fs.rmSync(finalDir, { recursive: true, force: true });
        }
        fs.renameSync(stageDir, finalDir);
        fs.renameSync(tmpXpi, outXpi);
    } catch (err) {
        try { fs.rmSync(stageDir, { recursive: true, force: true }); } catch {}
        throw new RpcError(400, `not_a_package: ${err?.message || err}`);
    }

    return {
        id: extId,
        name: manifest.name || extId,
        version: manifest.version || '1.0.0',
        path: finalDir,
        key_source: rawGeckoId ? 'saved' : 'generated'
    };
}

function extractZipToEntries(zipBuf) {
    if (!Buffer.isBuffer(zipBuf) || zipBuf.length < 4) {
        throw new RpcError(400, 'not_a_package');
    }
    // Reject Chrome CRX2/CRX3 binaries explicitly
    if (zipBuf.subarray(0, 4).toString('ascii') === 'Cr24') {
        throw new RpcError(
            400,
            '检测到 Chrome .crx 扩展包，Camoufox（Firefox/Gecko）仅支持 Firefox .xpi / .zip 或解压后的扩展目录。'
        );
    }
    if (zipBuf[0] !== 0x50 || zipBuf[1] !== 0x4b) {
        throw new RpcError(400, 'not_a_package');
    }

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-ext-pkg-'));
    const zipPath = path.join(tmpRoot, 'pkg.zip');
    const unpackDir = path.join(tmpRoot, 'unpacked');
    try {
        fs.writeFileSync(zipPath, zipBuf);
        fs.mkdirSync(unpackDir, { recursive: true });
        execFileSync('/usr/bin/unzip', ['-q', '-o', zipPath, '-d', unpackDir], { stdio: 'pipe' });
        const entries = [];
        const walk = (dir, prefix = '') => {
            for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
                if (entry.name === '__MACOSX' || entry.name.startsWith('.')) continue;
                const full = path.join(dir, entry.name);
                const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
                if (entry.isDirectory()) {
                    walk(full, rel);
                } else if (entry.isFile()) {
                    entries.push({ path: rel, buf: fs.readFileSync(full) });
                }
            }
        };
        walk(unpackDir);
        return entries;
    } catch (err) {
        if (err instanceof RpcError) throw err;
        throw new RpcError(400, 'not_a_package');
    } finally {
        try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
    }
}

function resolveManualExtensionPackage(params) {
    if (Array.isArray(params?.files) && params.files.length > 0) {
        return importUploadedExtensionEntries(params.files);
    }
    if (typeof params?.packageB64 === 'string' && params.packageB64.trim().length > 0) {
        const zipBuf = Buffer.from(params.packageB64, 'base64');
        const entries = extractZipToEntries(zipBuf);
        return importUploadedExtensionEntries(entries);
    }
    const extId = String(params?.extId || '').trim();
    if (!extId) {
        throw new RpcError(400, 'Extension id or package is required.');
    }
    const extDir = resolveExtensionDir(extId);
    if (!extDir) {
        throw new RpcError(404, `Extension "${extId}" not found.`);
    }
    const catalogue = readExtensionCatalogue();
    const catEntry = catalogue.find((c) => c.id === extId);
    const extMeta = {
        id: extId,
        name: catEntry?.name || extId,
        version: '1.0.0',
        path: extDir,
        key_source: 'saved'
    };
    try {
        const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
        extMeta.name = manifest.name || extMeta.name;
        extMeta.version = manifest.version || extMeta.version;
    } catch {}
    return extMeta;
}

function defaultState() {
    return {
        version: 1,
        apiKey: generateLocalApiKey(),
        apiKeyCreatedAt: new Date().toISOString(),
        projects: [],
        profiles: [],
        trash: [],
        proxies: [],
        credentials: {},
        bookmarks: [],
        templates: [],
        blocklists: {},
        extensions: {},
        cookies: {},
        audit: [],
        lastCoherence: null,
        uiPrefs: {},
        networkDefaults: { ...DEFAULT_NETWORK_CONFIG }
    };
}

function ensureProfileSerialNumbers(state) {
    let changed = false;
    const used = new Set();
    const all = [...(state.profiles || []), ...(state.trash || [])];
    for (const p of all) {
        if (Number.isInteger(p?.serial_number) && p.serial_number > 0) {
            used.add(p.serial_number);
        }
    }
    const nextFree = () => {
        let n = used.size ? Math.max(...used) + 1 : 1;
        while (used.has(n)) n++;
        used.add(n);
        return n;
    };
    for (const p of (state.profiles || [])) {
        if (Number.isInteger(p?.serial_number) && p.serial_number > 0) continue;
        const m = String(p?.notes || '').match(/UserId\s*#(\d+)/i)
            || String(p?.name || '').match(/#(\d+)/);
        const parsed = m ? Number.parseInt(m[1], 10) : 0;
        if (parsed > 0 && !used.has(parsed)) {
            p.serial_number = parsed;
            used.add(parsed);
        } else {
            p.serial_number = nextFree();
        }
        changed = true;
    }
    return changed;
}

let cachedStateSingleton = null;
let cachedStateFileSig = null;
let pendingStateWriteTimer = null;
let pendingStateSnapshot = null;

function readFileStatSig(file) {
    try {
        const st = fs.lstatSync(file, { throwIfNoEntry: false });
        if (!st || !st.isFile()) return null;
        return `${st.dev}:${st.ino}:${st.mtimeMs}:${st.size}`;
    } catch {
        return null;
    }
}

function flushPendingStateSync() {
    if (pendingStateWriteTimer) {
        clearTimeout(pendingStateWriteTimer);
        pendingStateWriteTimer = null;
    }
    if (!pendingStateSnapshot) return;
    const stateToWrite = pendingStateSnapshot;
    pendingStateSnapshot = null;
    const file = stateFilePath();
    writePrivateFile(file, JSON.stringify(stateToWrite, null, 2) + '\n', { requireOwner: true });
    cachedStateSingleton = stateToWrite;
    cachedStateFileSig = readFileStatSig(file);
}

process.on('beforeExit', () => { try { flushPendingStateSync(); } catch {} });
process.on('exit', () => { try { flushPendingStateSync(); } catch {} });

function loadState() {
    const file = stateFilePath();
    if (cachedStateSingleton) {
        if (pendingStateSnapshot) {
            return cachedStateSingleton;
        }
        const curSig = readFileStatSig(file);
        if (curSig && curSig === cachedStateFileSig) {
            return cachedStateSingleton;
        }
    }
    try {
        const raw = readPrivateFile(file, 'utf8', { requireOwner: true });
        const parsed = JSON.parse(raw);
        const merged = { ...defaultState(), ...parsed };
        let dirty = false;
        if (!parsed.apiKey) {
            merged.apiKey = generateLocalApiKey();
            merged.apiKeyCreatedAt = new Date().toISOString();
            dirty = true;
        }
        if (ensureProfileSerialNumbers(merged)) {
            dirty = true;
        }
        // One-time migration: switch legacy default 'dot-cloudflare' (without custom servers) to our own private encrypted DNS
        if (
            !merged.privateDnsDefaultMigrated
            && merged.networkDefaults
            && merged.networkDefaults.dns_disguise === 'dot-cloudflare'
            && !String(merged.networkDefaults.dns_custom_servers || '').trim()
        ) {
            merged.networkDefaults = normalizeNetworkConfig({
                ...merged.networkDefaults,
                dns_disguise: 'xfrpc-private-dns'
            });
            merged.privateDnsDefaultMigrated = true;
            dirty = true;
        } else if (!merged.privateDnsDefaultMigrated) {
            merged.privateDnsDefaultMigrated = true;
            dirty = true;
        }
        // Backfill account_totp from profile credential vault if already stored there
        for (const p of (merged.profiles || [])) {
            if (!p.account_totp) {
                const creds = merged.credentials?.[p.id];
                const match = Array.isArray(creds) ? creds.find((c) => c?.totp) : null;
                if (match?.totp) {
                    p.account_totp = String(match.totp).trim();
                    dirty = true;
                }
            }
        }
        cachedStateSingleton = merged;
        cachedStateFileSig = readFileStatSig(file);
        if (dirty) saveState(merged, { immediate: true });
        return merged;
    } catch (error) {
        if (error?.code === 'ENOENT') {
            const fresh = defaultState();
            if (IS_CLIENT_EDITION) {
                try {
                    const legacyClientStateFile = path.join(path.dirname(file), 'cloud-client-state.json');
                    if (fs.existsSync(legacyClientStateFile)) {
                        const legacy = JSON.parse(fs.readFileSync(legacyClientStateFile, 'utf8'));
                        if (legacy?.cloudConfig && typeof legacy.cloudConfig === 'object') {
                            fresh.cloudConfig = normalizeCloudConfig(legacy.cloudConfig);
                        }
                        if (legacy?.uiPrefs && typeof legacy.uiPrefs === 'object') {
                            fresh.uiPrefs = { ...legacy.uiPrefs };
                        }
                    }
                } catch {
                    // ignore unreadable legacy client state
                }
            }
            hydrateFromDisk(fresh);
            ensureProfileSerialNumbers(fresh);
            cachedStateSingleton = fresh;
            saveState(fresh, { immediate: true });
            return fresh;
        }
        throw error;
    }
}

function saveState(state, { immediate = false } = {}) {
    cachedStateSingleton = state;
    pendingStateSnapshot = state;
    if (immediate) {
        flushPendingStateSync();
        return;
    }
    if (!pendingStateWriteTimer) {
        pendingStateWriteTimer = setTimeout(() => {
            try {
                flushPendingStateSync();
            } catch (err) {
                console.warn(`[Camoufox Studio] Deferred state flush failed: ${err?.message || err}`);
            }
        }, 80);
        pendingStateWriteTimer.unref?.();
    }
}

function appendAudit(state, action, targetId = null, detail = null) {
    const nextId = (state.audit[0]?.id ?? 0) + 1;
    state.audit.unshift({
        id: nextId,
        actor: os.userInfo().username || 'local',
        action,
        target_id: targetId,
        detail,
        at: new Date().toISOString()
    });
    if (state.audit.length > 300) state.audit.length = 300;
}

function hydrateFromDisk(state) {
    // Import existing proxies from config/proxies.txt if present
    try {
        const raw = readPrivateFile(proxiesFilePath(), 'utf8', { requireOwner: true });
        const existingKeys = new Set(state.proxies.map((p) => `${p.kind}://${p.host}:${p.port}`));
        let idx = state.proxies.length + 1;
        for (const line of raw.split(/\r?\n/)) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;
            try {
                const parsed = parseProxyAddress(trimmed);
                const kind = parsed.type || 'http';
                const key = `${kind}://${parsed.ip}:${parsed.port}`;
                if (existingKeys.has(key)) continue;
                existingKeys.add(key);
                state.proxies.push({
                    id: crypto.randomUUID(),
                    name: `Proxy ${idx++}`,
                    kind,
                    host: parsed.ip,
                    port: Number(parsed.port),
                    username: parsed.username || null,
                    password: parsed.password || null,
                    last_country: null,
                    last_ip: null,
                    last_timezone: null,
                    rotate_url: null,
                    checker_url: null
                });
            } catch {
                // Ignore malformed lines during hydration
            }
        }
    } catch {
        // proxies.txt absent
    }

    // Discover existing Camoufox profiles on disk
    try {
        const profilesDir = getDefaultProfilesDirectory();
        const diskProfiles = listCamoufoxProfiles(profilesDir);
        const knownIds = new Set([
            ...state.profiles.map((p) => p.id),
            ...state.trash.map((p) => p.id)
        ]);
        for (const dp of diskProfiles) {
            if (!dp?.id || knownIds.has(dp.id)) continue;
            const presetId = dp.presetId || dp.deviceProfile?.presetId || defaultPresetForOs(dp.os);
            state.profiles.push({
                id: dp.id,
                origin: 'local',
                shared_with: 0,
                project_id: null,
                name: dp.name || dp.id,
                notes: '',
                start_urls: [],
                status: '',
                tags: ['camoufox'],
                persona_id: presetId,
                fp_seed: seedFromId(dp.id),
                proxy_id: null,
                allow_no_proxy: true,
                timezone: dp.timezoneId || null,
                languages: dp.locale ? [dp.locale] : null,
                overrides: {},
                blocklists: [],
                last_opened_at: dp.lastStartedAt || null,
                coherence_score: 100
            });
        }
    } catch {
        // profiles dir absent or empty
    }
}

function syncProxiesTxt(state) {
    const lines = ['# Proxy format: ip:port:username:password (synced by Camoufox Studio UI)'];
    for (const p of state.proxies) {
        if (!p.host || !p.port || p.kind === 'wireguard') continue;
        const kind = p.kind || 'http';
        const auth = p.username
            ? `${encodeURIComponent(p.username)}:${encodeURIComponent(p.password || '')}@`
            : '';
        const host = p.host.includes(':') && !p.host.startsWith('[') ? `[${p.host}]` : p.host;
        lines.push(`${kind}://${auth}${host}:${p.port}`);
    }
    writePrivateFile(proxiesFilePath(), lines.join('\n') + '\n', { requireOwner: true });
}

// ---------------------------------------------------------------------------
// Device Presets <-> Fury Persona & Preview mapping
// ---------------------------------------------------------------------------

function seedFromId(id) {
    const hash = crypto.createHash('sha256').update(String(id)).digest();
    return hash.readUInt32BE(0) || 1;
}

function presetOsLabel(preset) {
    if (preset.os === 'macos') return `macOS ${preset.osVersion}`;
    if (preset.os === 'windows') {
        const verStr = String(preset.osVersion || '');
        const buildNum = Number.parseInt(verStr.split('.')[2], 10);
        const winLabel = Number.isFinite(buildNum)
            ? (buildNum >= 22000 ? '11' : '10')
            : (verStr.startsWith('10') ? '10' : '11');
        return `Windows ${winLabel}`;
    }
    return `Linux ${preset.osVersion}`;
}

const STUDIO_UNSUPPORTED_WIN_ARM_PRESET_ID = 'win-snapdragon-x-elite-12c-32g';
const STUDIO_WIN_ARM_REMAPPED_PRESET_ID = 'win-lunar-lake-ultra7-258v-32g';

function getStudioUsablePresets() {
    return USABLE_DEVICE_PRESET_CATALOG.filter(
        (p) => p && p.supportedByCamoufox !== false && p.presetId !== STUDIO_UNSUPPORTED_WIN_ARM_PRESET_ID
    );
}

function getStudioRandomPresetPool({
    targetOs = null,
    cloudMode = CLOUD_MODE,
    headless = false,
    hostPlatform = process.platform,
    hostArch = process.arch,
    hostCpuModel = undefined
} = {}) {
    const usable = getStudioUsablePresets();
    const affinityPool = selectHostAffinityPresetPool(usable, {
        ...(targetOs ? { targetOs } : {}),
        hostPlatform,
        hostArch,
        hostCpuModel: hostCpuModel !== undefined ? hostCpuModel : (hostPlatform === process.platform ? String(os.cpus()?.[0]?.model || '') : ''),
        cloudMode: Boolean(cloudMode),
        headless: Boolean(headless)
    });
    if (Array.isArray(affinityPool) && affinityPool.length > 0) {
        return affinityPool;
    }
    if (targetOs) {
        const byOs = usable.filter((p) => p.os === String(targetOs).toLowerCase() && !p.excludeFromRandomPool);
        if (byOs.length > 0) return byOs;
    }
    const nonExcluded = usable.filter((p) => !p.excludeFromRandomPool);
    return nonExcluded.length > 0 ? nonExcluded : usable;
}

if (!getStudioUsablePresets().some((p) => p.presetId === STUDIO_WIN_ARM_REMAPPED_PRESET_ID)) {
    throw new Error(`Invalid STUDIO_WIN_ARM_REMAPPED_PRESET_ID: ${STUDIO_WIN_ARM_REMAPPED_PRESET_ID} not found in USABLE_DEVICE_PRESET_CATALOG`);
}

function defaultPresetForOs(osName = 'macos', { cloudMode = CLOUD_MODE, headless = false } = {}) {
    const norm = String(osName || '').toLowerCase();
    const pool = getStudioRandomPresetPool({
        targetOs: norm || null,
        cloudMode,
        headless
    });
    const match = pool.find((p) => !norm || p.os === norm);
    return (match || pool[0] || getStudioUsablePresets()[0]).presetId;
}

function findPreset(presetId, { cloudMode = CLOUD_MODE, headless = false } = {}) {
    const studioPresets = getStudioUsablePresets();
    if (!presetId) {
        const defaultPool = getStudioRandomPresetPool({ cloudMode, headless });
        return defaultPool[0] || studioPresets[0];
    }
    const effectiveId = presetId === STUDIO_UNSUPPORTED_WIN_ARM_PRESET_ID
        ? STUDIO_WIN_ARM_REMAPPED_PRESET_ID
        : presetId;
    return studioPresets.find((p) => p.presetId === effectiveId) || getStudioRandomPresetPool({ cloudMode, headless })[0] || studioPresets[0];
}

function getPersonasList() {
    const studioPresets = getStudioUsablePresets();
    const weight = Number((1 / studioPresets.length).toFixed(4));
    return studioPresets.map((preset) => {
        const [, donorRenderer] = selectFpgenDonorWebglTuple(
            preset.os,
            preset.webgl.unmaskedVendor,
            preset.webgl.unmaskedRenderer
        );
        return {
            id: preset.presetId,
            os: presetOsLabel(preset),
            gpu: donorRenderer || preset.webgl.unmaskedRenderer,
            screen: `${preset.screen.width}×${preset.screen.height}${preset.screen.devicePixelRatio > 1 ? ` @${preset.screen.devicePixelRatio}x` : ''}`,
            weight,
            source: `${preset.deviceModel} · ${preset.cpuModel} · ${preset.ramGb}GB RAM`,
            own: false
        };
    });
}

function buildPreview(spec) {
    const preset = findPreset(spec?.persona_id);
    const seed = Number(spec?.fp_seed) || 1;
    const overrides = spec?.overrides || {};
    const hintCountry = spec?.country
        ? String(spec.country).trim().toUpperCase()
        : (spec?.timezone ? (TZ_COUNTRY_MAP[String(spec.timezone).trim()] || null) : null);
    const countryGeo = hintCountry ? resolveCountryGeoProfile(hintCountry, spec?.timezone || null) : null;
    const primaryLang = Array.isArray(spec?.languages) && spec.languages.length > 0
        ? spec.languages[0]
        : (overrides.ui_locale || countryGeo?.primaryLang || 'en-US');
    const expandedLangs = Array.isArray(spec?.languages) && spec.languages.length > 0
        ? spec.languages
        : expandCompatibleLanguages(primaryLang);
    const timeZone = spec?.timezone || countryGeo?.timeZone || 'America/New_York';

    const resolved = resolveDeterministicDeviceProfile(`preview-${preset.presetId}-${seed}`, {
        os: preset.os,
        presetId: preset.presetId,
        language: primaryLang,
        timeZone
    });

    const studioPresets = getStudioUsablePresets();
    const problems = [];
    const gpuOverride = overrides.gpu
        ? studioPresets.find((p) => p.presetId === overrides.gpu) || null
        : null;
    if (overrides.gpu && !gpuOverride) {
        problems.push(`Unsupported or unknown GPU override "${overrides.gpu}" (excluded from Camoufox supported catalog).`);
    }

    let resolvedHw = null;
    try {
        resolvedHw = resolveEffectiveHardwareSpec(
            preset,
            {
                ...overrides,
                ...(gpuOverride ? { gpuPreset: gpuOverride } : {}),
                ...(overrides.gpu && !gpuOverride ? { gpu: undefined } : {}),
                presetCatalog: studioPresets
            },
            preset.os
        );
    } catch (err) {
        problems.push(String(err?.message || err));
        resolvedHw = resolveEffectiveHardwareSpec(preset, { presetCatalog: studioPresets }, preset.os);
    }

    const effectiveHardwarePreset = gpuOverride || preset;
    const rawPreviewVendor = effectiveHardwarePreset.webgl.unmaskedVendor;
    const rawPreviewRenderer = effectiveHardwarePreset.webgl.unmaskedRenderer;
    const donorVendor = resolvedHw.webglDonor.vendor;
    const donorRenderer = resolvedHw.webglDonor.renderer;
    const effectiveCores = resolvedHw.cores;
    const effectiveMem = overrides.memory_gb ?? preset.ramGb;
    const rawEffectiveScreen = overrides.screen
        ? {
            width: overrides.screen.width,
            height: overrides.screen.height,
            devicePixelRatio: overrides.screen.device_pixel_ratio ?? preset.screen.devicePixelRatio
        }
        : preset.screen;
    const effectiveVendor = rawPreviewVendor;
    const effectiveRenderer = rawPreviewRenderer;
    const effectiveWebGpu = effectiveHardwarePreset.webgl.GPUAdapterInfo;
    const effectiveCpuModel = resolvedHw.cpuModel || effectiveHardwarePreset.cpuModel || preset.cpuModel;
    const effectiveArchitecture = resolvedHw.architecture || effectiveHardwarePreset.architecture || preset.architecture;
    const previewMaxTouchPoints = resolvedHw.maxTouchPoints;

    const targetOsShort = resolvedHw.shortOs || (preset.os === 'macos' ? 'mac' : preset.os === 'windows' ? 'win' : 'lin');
    const platformStr = preset.os === 'macos' ? 'MacIntel' : preset.os === 'windows' ? 'Win32' : 'Linux x86_64';

    const previewGeometry = buildCoherentBfpGeometry({
        screen: rawEffectiveScreen,
        targetOs: targetOsShort,
        dpr: rawEffectiveScreen.devicePixelRatio,
        cloudMode: Boolean(CLOUD_MODE),
        ...(CLOUD_MODE
            ? {
                maxDisplayWidth: Number.parseInt(process.env.CAMOUFOX_CLOUD_DISPLAY_WIDTH || '1440', 10) || 1440,
                maxDisplayHeight: Number.parseInt(process.env.CAMOUFOX_CLOUD_DISPLAY_HEIGHT || '900', 10) || 900
            }
            : {})
    });

    const telemetry = {
        navigator: {
            platform: platformStr,
            hardwareConcurrency: effectiveCores,
            maxTouchPoints: previewMaxTouchPoints
        },
        webgl: {
            unmaskedVendor: effectiveVendor,
            unmaskedRenderer: effectiveRenderer,
            GPUAdapterInfo: effectiveWebGpu
        },
        screen: {
            width: previewGeometry.screen.width,
            height: previewGeometry.screen.height,
            devicePixelRatio: previewGeometry.window.devicePixelRatio
        },
        hardwareProfile: {
            deviceModel: preset.deviceModel,
            cpuModel: effectiveCpuModel,
            gpuModel: gpuOverride ? gpuOverride.gpuModel : preset.gpuModel,
            ramGb: effectiveMem,
            storageGb: preset.storageGb,
            architecture: effectiveArchitecture,
            osVersion: preset.osVersion,
            webgpuAdapterInfo: effectiveWebGpu
        }
    };

    const skuCheck = validateHardwareModelSpec(telemetry, targetOsShort);
    if (!skuCheck.passed && Array.isArray(skuCheck.issues)) {
        for (const issue of skuCheck.issues) {
            problems.push(typeof issue === 'string' ? issue : (issue.message || issue.code || JSON.stringify(issue)));
        }
    }
    if (gpuOverride && gpuOverride.os !== preset.os) {
        problems.push(`GPU "${gpuOverride.gpuModel}" (${gpuOverride.os}) conflicts with target OS (${preset.os}).`);
    }

    const sameOsStudioPresets = studioPresets.filter((p) => p.os === preset.os);
    const screenSet = new Map();
    for (const p of sameOsStudioPresets) {
        screenSet.set(`${p.screen.width}x${p.screen.height}`, [p.screen.width, p.screen.height]);
    }
    const coreSet = [...new Set(sameOsStudioPresets.map((p) => p.hardwareConcurrency))].sort((a, b) => a - b);
    const memSet = [...new Set(sameOsStudioPresets.map((p) => p.ramGb))].sort((a, b) => a - b);
    const dprSet = [...new Set(sameOsStudioPresets.map((p) => p.screen.devicePixelRatio))].sort((a, b) => a - b);
    const voices = selectCoherentSpeechVoices(preset.os, primaryLang);
    const media = buildCoherentStudioMediaDevices(`preview-${seed}`, preset.os, {
        deviceModel: preset.deviceModel,
        category: preset.category,
        includeLabels: true
    });

    const detectedBrowser = detectLocalBrowser();
    const realMajor = detectedBrowser?.majorVersion || String(getInstalledCamoufoxMajorVersion());
    const isRealCamoufox = detectedBrowser?.kind === 'camoufox';
    if (!isRealCamoufox) {
        problems.push(
            baselineInstallState.status === 'installing'
                ? 'Camoufox C++ 反检测内核正在后台下载安装中，安装完成后将自动启用全量硬件隔离。'
                : '当前尚未检出 Camoufox C++ 内核可执行程序，请等待自动安装完成或执行 npm run setup:camoufox。'
        );
    }

    const uaByOs = {
        macos: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:${realMajor}.0) Gecko/20100101 Firefox/${realMajor}.0`,
        windows: `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:${realMajor}.0) Gecko/20100101 Firefox/${realMajor}.0`,
        linux: `Mozilla/5.0 (X11; Linux x86_64; rv:${realMajor}.0) Gecko/20100101 Firefox/${realMajor}.0`
    };
    const resolvedUa = uaByOs[preset.os] || (resolved.userAgent ? resolved.userAgent.replace(/135\.0/g, `${realMajor}.0`) : uaByOs.macos);

    const explicitPreviewCanvasMode = overrides.canvas === 'noise'
        ? 'noise'
        : overrides.canvas === 'real'
            ? 'real'
            : undefined;
    const resolvedCanvasNoise = resolveStudioCanvasNoise({
        targetOs: preset.os,
        webglDonor: resolvedHw.webglDonor,
        cloudMode: Boolean(CLOUD_MODE),
        headless: Boolean(spec?.headless),
        explicitCanvasMode: explicitPreviewCanvasMode
    });
    const rawPreviewWebgpuMode = String(overrides.webgpu || '').trim().toLowerCase();
    const previewWebgpuMode = rawPreviewWebgpuMode === 'enabled' || rawPreviewWebgpuMode === 'disabled'
        ? rawPreviewWebgpuMode
        : 'auto';
    const previewWebgpuPolicy = resolveHostWebgpuBlacklistPolicy({
        preset,
        effectiveGpuPreset: gpuOverride,
        effectiveGpuRenderer: donorRenderer || effectiveRenderer,
        webgpuMode: previewWebgpuMode,
        canvasNoiseActive: resolvedCanvasNoise,
        cloudMode: Boolean(CLOUD_MODE),
        headless: Boolean(spec?.headless)
    });
    const previewWebgpuLabel = previewWebgpuPolicy.webgpuShouldEnable
        ? (previewWebgpuPolicy.webgpuBlacklistCode === 1 && effectiveWebGpu
            ? `${effectiveWebGpu.vendor} (${effectiveWebGpu.architecture})`
            : 'Blocked (host/OS isolation)')
        : 'Disabled';

    return {
        user_agent: resolvedUa,
        platform: platformStr,
        languages: expandedLangs,
        timezone: timeZone,
        hardware_concurrency: effectiveCores,
        device_memory: effectiveMem,
        screen: `${previewGeometry.screen.width}×${previewGeometry.screen.height}`,
        gpu_vendor: donorVendor || effectiveVendor,
        gpu_renderer: donorRenderer || effectiveRenderer,
        client_hints_platform: presetOsLabel(preset),
        chrome_version: isRealCamoufox
            ? `Camoufox Gecko/${realMajor} (${detectedBrowser.version || realMajor})`
            : (detectedBrowser ? `⚠️ 降级 ${detectedBrowser.label}` : '⏳ Camoufox 安装中'),
        client_hints: isRealCamoufox
            ? `Camoufox C++ Patched Firefox v${detectedBrowser.version || realMajor} · ${preset.deviceModel}`
            : `等待 Camoufox C++ 内核就绪 · 目标预设 ${preset.deviceModel}`,
        avail: `${previewGeometry.screen.availWidth}×${previewGeometry.screen.availHeight}`,
        device_pixel_ratio: previewGeometry.window.devicePixelRatio,
        color_depth: previewGeometry.screen.colorDepth,
        max_touch_points: previewMaxTouchPoints,
        webgpu: previewWebgpuLabel,
        webgl_extensions: preset.os === 'macos' ? 32 : 38,
        audio_sample_rate: 48000,
        voices: Array.isArray(voices) ? voices.length : null,
        media_devices: Array.isArray(media) ? `${media.length} devices` : '1 device',
        ui_locale: overrides.ui_locale || primaryLang,
        webrtc: 'proxy-aligned (Ziniao/Camoufox ICE guard)',
        js_heap_gb: Math.min(4, Math.max(1, Math.round(effectiveMem / 4))),
        persona_source: `${preset.deviceModel} (${effectiveCpuModel})`,
        persona_weight: Number((1 / studioPresets.length).toFixed(4)),
        fonts: Array.isArray(resolved.fonts) ? resolved.fonts.length : 48,
        noise: {
            canvas: resolvedCanvasNoise,
            audio: false,
            client_rects: false
        },
        problems,
        options: {
            screens: [...screenSet.values()],
            device_pixel_ratios: dprSet,
            cores: coreSet,
            memory_gb: memSet,
            gpus: sameOsStudioPresets.map((p) => {
                const [, r] = selectFpgenDonorWebglTuple(p.os, p.webgl.unmaskedVendor, p.webgl.unmaskedRenderer);
                return { id: p.presetId, renderer: r || p.webgl.unmaskedRenderer };
            }),
            ui_locales: [
                'en-US', 'en-GB', 'zh-CN', 'de-DE', 'fr-FR', 'ja-JP', 'ko-KR', 'es-ES', 'ru-RU',
                'km-KH', 'th-TH', 'vi-VN', 'id-ID', 'ms-MY'
            ]
        },
        base: {
            screen: [preset.screen.width, preset.screen.height],
            device_pixel_ratio: preset.screen.devicePixelRatio,
            cores: preset.hardwareConcurrency,
            memory_gb: preset.ramGb,
            gpu: donorRenderer || preset.webgl.unmaskedRenderer
        },
        geolocation: overrides.geolocation || null
    };
}

// ---------------------------------------------------------------------------
// Profile serialization for UI
// ---------------------------------------------------------------------------

function proxySummaryOf(proxy) {
    if (!proxy) return null;
    return {
        id: proxy.id,
        name: proxy.name,
        kind: proxy.kind,
        display: `${proxy.kind}://${proxy.host}:${proxy.port}`,
        has_rotation: Boolean(proxy.rotate_url),
        country: proxy.last_country || null,
        last_ip: proxy.last_ip || null,
        last_timezone: proxy.last_timezone || null,
        last_reputation: proxy.last_reputation || null
    };
}

function serializeProfile(state, p, activeSet) {
    const project = p.project_id ? state.projects.find((x) => x.id === p.project_id) : null;
    const proxy = p.proxy_id ? state.proxies.find((x) => x.id === p.proxy_id) : null;
    return {
        id: p.id,
        origin: 'local',
        shared_with: 0,
        project_id: project ? project.id : null,
        project_name: project ? project.name : null,
        serial_number: Number.isInteger(p.serial_number) ? p.serial_number : undefined,
        name: p.name,
        account_email: p.account_email ?? '',
        account_password: p.account_password ?? '',
        account_totp: p.account_totp ?? '',
        notes: p.notes ?? '',
        start_urls: p.start_urls ?? [],
        status: p.status ?? '',
        tags: Array.isArray(p.tags) ? p.tags : [],
        persona_id: p.persona_id || defaultPresetForOs('macos'),
        fp_seed: Number(p.fp_seed) || seedFromId(p.id),
        proxy: proxySummaryOf(proxy),
        proxy_id: proxy ? proxy.id : null,
        network: p.network ?? null,
        allow_no_proxy: p.allow_no_proxy ?? true,
        timezone: p.timezone ?? null,
        languages: p.languages ?? null,
        overrides: p.overrides ?? {},
        blocklists: p.blocklists ?? [],
        lock: null,
        permissions: ALL_LOCAL_PERMS,
        running: activeSet.has(p.id),
        last_opened_at: p.last_opened_at ?? null
    };
}

// ---------------------------------------------------------------------------
// Proxy parsing, TCP sniffing & diagnostics
// ---------------------------------------------------------------------------

function normalizeProxyKind(rawKind) {
    const k = String(rawKind || '').trim().toLowerCase();
    if (k === 'wireguard') return 'wireguard';
    if (k === 'auto') return 'auto';
    if (k === 'socks5h' || k === 'socks5') return 'socks5';
    if (k === 'socks4' || k === 'socks4a') return 'socks4';
    if (k === 'https') return 'https';
    if (k === 'http') return 'http';
    return 'http';
}

function safeDecodeProxyCredential(raw) {
    if (raw === null || raw === undefined || raw === '') return null;
    const s = String(raw);
    try {
        return decodeURIComponent(s);
    } catch {
        // Preserve raw credentials containing unescaped '%' (e.g., p%ss)
        return s;
    }
}

function parseSingleProxyLine(rawLine) {
    const line = String(rawLine || '').trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) return null;

    const schemeMatch = /^([a-z][a-z0-9+.-]*):\/\//i.exec(line);
    if (schemeMatch) {
        const rawScheme = schemeMatch[1].toLowerCase();
        const kind = normalizeProxyKind(rawScheme);
        const rest = line.slice(schemeMatch[0].length).trim();

        // Parse manually first when userinfo is present so raw '@', '#', '?', '%' in credentials never crash new URL().
        const lastAt = rest.lastIndexOf('@');
        if (lastAt !== -1) {
            const rawAuth = rest.slice(0, lastAt);
            const rawHostPart = rest.slice(lastAt + 1).replace(/\/+$/, '');
            const hostPortMatch = rawHostPart.match(/^(\[[^\]]+\]|[^/:?#\\]+):(\d+)$/);
            if (hostPortMatch) {
                const host = hostPortMatch[1].replace(/^\[|\]$/g, '');
                const port = Number(hostPortMatch[2]);
                if (host && Number.isInteger(port) && port >= 1 && port <= 65535) {
                    const colon = rawAuth.indexOf(':');
                    const rawUser = colon >= 0 ? rawAuth.slice(0, colon) : rawAuth;
                    const rawPass = colon >= 0 ? rawAuth.slice(colon + 1) : '';
                    return {
                        kind,
                        host,
                        port,
                        username: safeDecodeProxyCredential(rawUser),
                        password: colon >= 0 ? safeDecodeProxyCredential(rawPass) : null,
                        shape: 'Url'
                    };
                }
            }
            // Reversed @: scheme://host:port@user:pass
            const leftHp = rawAuth.match(/^(\[[^\]]+\]|[^/:?#\\]+):(\d+)$/);
            if (leftHp) {
                const host = leftHp[1].replace(/^\[|\]$/g, '');
                const port = Number(leftHp[2]);
                if (host && Number.isInteger(port) && port >= 1 && port <= 65535) {
                    const colon = rawHostPart.indexOf(':');
                    return {
                        kind,
                        host,
                        port,
                        username: colon >= 0 ? safeDecodeProxyCredential(rawHostPart.slice(0, colon)) : safeDecodeProxyCredential(rawHostPart),
                        password: colon >= 0 ? safeDecodeProxyCredential(rawHostPart.slice(colon + 1)) : null,
                        shape: 'Url'
                    };
                }
            }
        }

        // scheme://host:port:user:pass
        const compactScheme = lastAt === -1 && rest.replace(/\/+$/, '').match(/^(\[[^\]]+\]|[^/:?#\\\s]+):(\d+):([^:\s]+):(.+)$/);
        if (compactScheme) {
            const host = compactScheme[1].replace(/^\[|\]$/g, '');
            const port = Number(compactScheme[2]);
            if (host && Number.isInteger(port) && port >= 1 && port <= 65535) {
                return {
                    kind,
                    host,
                    port,
                    username: safeDecodeProxyCredential(compactScheme[3]),
                    password: safeDecodeProxyCredential(compactScheme[4]),
                    shape: 'Url'
                };
            }
        }

        try {
            const u = new URL(line);
            const port = Number(u.port);
            if (!u.hostname || !Number.isInteger(port) || port < 1 || port > 65535) return null;
            return {
                kind,
                host: u.hostname.replace(/^\[|\]$/g, ''),
                port,
                username: u.username ? safeDecodeProxyCredential(u.username) : null,
                password: u.password ? safeDecodeProxyCredential(u.password) : null,
                shape: 'Url'
            };
        } catch {
            return null;
        }
    }

    // Leading protocol token without "://": e.g. "socks5 1.2.3.4:1080:u:p" or "http,1.2.3.4,8080,u,p"
    const protoPrefix = /^(socks5h?|socks4a?|socks|https?)(?:[\s,;|:\t]+)(.+)$/i.exec(line);
    if (protoPrefix) {
        const inner = parseSingleProxyLine(protoPrefix[2]);
        if (inner) return { ...inner, kind: normalizeProxyKind(protoPrefix[1] === 'socks' ? 'socks5' : protoPrefix[1]), shape: 'Url' };
    }

    const isPort = (v) => /^\d{1,5}$/.test(v) && Number(v) >= 1 && Number(v) <= 65535;
    const isHost = (v) => {
        const h = String(v || '').trim().replace(/^\[|\]$/g, '');
        return Boolean(h) && (/^(\d{1,3}\.){3}\d{1,3}$/.test(h) || (h.includes(':') && /^[0-9a-f:.]+$/i.test(h)) || /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(h));
    };

    // user:pass@host:port OR host:port@user:pass
    if (line.includes('@')) {
        const at = line.lastIndexOf('@');
        const left = line.slice(0, at);
        const right = line.slice(at + 1);
        const mRight = right.match(/^(.+):(\d+)$/);
        if (mRight && isPort(mRight[2]) && isHost(mRight[1])) {
            const colon = left.indexOf(':');
            return {
                kind: 'http',
                host: mRight[1].replace(/^\[|\]$/g, ''),
                port: Number(mRight[2]),
                username: colon >= 0 ? safeDecodeProxyCredential(left.slice(0, colon)) : safeDecodeProxyCredential(left),
                password: colon >= 0 ? safeDecodeProxyCredential(left.slice(colon + 1)) : null,
                shape: 'AtSign'
            };
        }
        const firstAt = line.indexOf('@');
        const mLeft = line.slice(0, firstAt).match(/^(.+):(\d+)$/);
        const authRight = line.slice(firstAt + 1);
        if (mLeft && isPort(mLeft[2]) && isHost(mLeft[1]) && authRight) {
            const colon = authRight.indexOf(':');
            return {
                kind: 'http',
                host: mLeft[1].replace(/^\[|\]$/g, ''),
                port: Number(mLeft[2]),
                username: colon >= 0 ? safeDecodeProxyCredential(authRight.slice(0, colon)) : safeDecodeProxyCredential(authRight),
                password: colon >= 0 ? safeDecodeProxyCredential(authRight.slice(colon + 1)) : null,
                shape: 'HostPortAtUserPass'
            };
        }
    }

    // Delimiter-separated (CSV/TSV/pipe/semicolon/whitespace) or reversed colon (user:pass:host:port)
    if (/[\t,;|]/.test(line) || /\s+/.test(line)) {
        const parts = (/[\t,;|]/.test(line) ? line.split(/[\t,;|]+/) : line.split(/\s+/)).map((s) => s.trim()).filter(Boolean);
        let kind = 'http';
        let hasScheme = false;
        if (parts.length >= 3 && /^(socks5h?|socks|https?)$/i.test(parts[parts.length - 1])) {
            const s = parts.pop().toLowerCase();
            kind = normalizeProxyKind(s === 'socks' ? 'socks5' : s);
            hasScheme = true;
        }
        if (parts.length === 2 && isHost(parts[0]) && isPort(parts[1])) {
            return { kind, host: parts[0].replace(/^\[|\]$/g, ''), port: Number(parts[1]), username: null, password: null, shape: hasScheme ? 'Url' : 'HostPort' };
        }
        if (parts.length >= 4 && isHost(parts[0]) && isPort(parts[1])) {
            return { kind, host: parts[0].replace(/^\[|\]$/g, ''), port: Number(parts[1]), username: parts[2] || null, password: parts.slice(3).join(':') || null, shape: hasScheme ? 'Url' : 'HostPortUserPass' };
        }
        if (parts.length === 4 && isHost(parts[2]) && isPort(parts[3])) {
            return { kind, host: parts[2].replace(/^\[|\]$/g, ''), port: Number(parts[3]), username: parts[0] || null, password: parts[1] || null, shape: hasScheme ? 'Url' : 'UserPassHostPort' };
        }
        // "host:port user:pass" or "host:port user pass"
        const hp0 = parts[0]?.match(/^(\[[^\]]+\]|[^:\s]+):(\d+)$/);
        if (hp0 && isHost(hp0[1]) && isPort(hp0[2]) && (parts.length === 2 || parts.length === 3)) {
            const auth = parts.length === 2 ? parts[1].split(':') : [parts[1], parts[2]];
            return { kind, host: hp0[1].replace(/^\[|\]$/g, ''), port: Number(hp0[2]), username: auth[0] || null, password: auth.slice(1).join(':') || null, shape: hasScheme ? 'Url' : 'HostPortUserPass' };
        }
    }

    try {
        const parsed = parseProxyAddress(line);
        const port = Number(parsed?.port);
        if (parsed?.ip && Number.isInteger(port) && port >= 1 && port <= 65535) {
            return {
                kind: normalizeProxyKind(parsed.type || 'http'),
                host: parsed.ip.replace(/^\[|\]$/g, ''),
                port,
                username: parsed.username || null,
                password: parsed.password || null,
                shape: (parsed.username || parsed.password) ? 'HostPortUserPass' : 'HostPort'
            };
        }
    } catch {
        // Fall through
    }

    // Reversed colon format: user:pass:host:port
    const colonParts = line.split(':');
    if (colonParts.length === 4 && isHost(colonParts[2]) && isPort(colonParts[3])) {
        return {
            kind: 'http',
            host: colonParts[2].replace(/^\[|\]$/g, ''),
            port: Number(colonParts[3]),
            username: colonParts[0] || null,
            password: colonParts[1] || null,
            shape: 'UserPassHostPort'
        };
    }

    return null;
}

function tcpProbe(host, port, timeoutMs = 2500) {
    return new Promise((resolve) => {
        const started = Date.now();
        const socket = net.createConnection({ host, port });
        let settled = false;
        const finish = (result) => {
            if (settled) return;
            settled = true;
            socket.destroy();
            resolve({ ...result, ms: Date.now() - started });
        };
        socket.setTimeout(timeoutMs);
        socket.on('connect', () => finish({ ok: true }));
        socket.on('timeout', () => finish({ ok: false, error: 'Connection timed out', code: 'timeout' }));
        socket.on('error', (err) => finish({ ok: false, error: err.message, code: err.code || 'connect_failed' }));
    });
}

function sniffProxyProtocol(host, port, timeoutMs = 2000) {
    return new Promise((resolve) => {
        const socket = net.createConnection({ host, port });
        let settled = false;
        const done = (kind) => {
            if (settled) return;
            settled = true;
            socket.destroy();
            resolve({ kind });
        };
        socket.setTimeout(timeoutMs);
        socket.on('connect', () => {
            // Send SOCKS5 greeting: VER=5, NMETHODS=1, METHOD=0
            socket.write(Buffer.from([0x05, 0x01, 0x00]));
        });
        socket.on('data', (chunk) => {
            if (chunk.length >= 2 && chunk[0] === 0x05) {
                done('socks5');
            } else if (chunk.toString('ascii').startsWith('HTTP/')) {
                done('http');
            } else {
                done(null);
            }
        });
        socket.on('timeout', () => done(null));
        socket.on('error', () => done(null));
        socket.on('end', () => done(null));
    });
}

function escapeCurlConfigString(val) {
    return String(val ?? '')
        .replace(/\\/g, '\\\\')
        .replace(/"/g, '\\"')
        .replace(/[\r\n]/g, '');
}

function formatHostPortForProxyUrl(host, port) {
    const cleanHost = String(host || '').trim().replace(/^\[|\]$/g, '');
    const bracketed = cleanHost.includes(':') ? `[${cleanHost}]` : cleanHost;
    return `${bracketed}:${port}`;
}

function buildCurlProxyConfigLines(parsedProxy, proto, endpointUrl, timeoutSec = 8) {
    const hostPort = formatHostPortForProxyUrl(parsedProxy.host, parsedProxy.port);
    const normalizedProto = proto === 'socks5h' ? 'socks5' : proto;
    const proxyLine = normalizedProto === 'socks5'
        ? `socks5-hostname = "${escapeCurlConfigString(hostPort)}"`
        : normalizedProto === 'https'
            ? `proxy = "${escapeCurlConfigString(`https://${hostPort}`)}"`
            : `proxy = "${escapeCurlConfigString(`http://${hostPort}`)}"`;
    const cfgLines = [
        'silent',
        'show-error',
        `max-time = "${Number(timeoutSec) || 8}"`,
        proxyLine,
        `url = "${endpointUrl}"`
    ];
    if (parsedProxy.username || parsedProxy.password) {
        cfgLines.push(`proxy-user = "${escapeCurlConfigString(`${parsedProxy.username || ''}:${parsedProxy.password || ''}`)}"`);
    }
    return cfgLines;
}

function getProxyProbeProtocolOrder(rawKind) {
    const k = String(rawKind || '').trim().toLowerCase();
    if (k === 'https') return ['https', 'http', 'socks5'];
    if (k === 'http') return ['http', 'socks5'];
    return ['socks5', 'http'];
}

function proxyEndpointMatches(a, b) {
    if (!a || !b) return false;
    const normKind = (v) => {
        const k = String(v || '').trim().toLowerCase();
        return k === 'socks5h' ? 'socks5' : k;
    };
    return (
        normKind(a.kind) === normKind(b.kind) &&
        String(a.host || '').trim() === String(b.host || '').trim() &&
        Number(a.port) === Number(b.port) &&
        String(a.username || '') === String(b.username || '') &&
        String(a.password || '') === String(b.password || '')
    );
}

async function probeExitThroughProxy(parsedProxy, timeoutSec = 8) {
    if (!parsedProxy || !parsedProxy.host || !parsedProxy.port || parsedProxy.kind === 'wireguard') {
        return null;
    }
    const tcpTimeoutMs = Math.min(3500, Math.max(1500, Math.floor(Number(timeoutSec || 8) * 500)));
    const tcpCheck = await tcpProbe(parsedProxy.host, Number(parsedProxy.port), tcpTimeoutMs);
    if (!tcpCheck.ok) {
        return null;
    }
    const endpoints = [
        {
            url: 'https://my.ippure.com/v1/info',
            parse: (raw, proto) => {
                if (!raw.trim().startsWith('{')) return null;
                const j = JSON.parse(raw);
                return (j && j.ip)
                    ? {
                        kind: proto,
                        ip: j.ip || null,
                        country: j.countryCode || null,
                        region: j.region || null,
                        city: j.city || null,
                        timezone: j.timezone || null,
                        org: j.asOrganization || null
                    }
                    : null;
            }
        },
        {
            url: 'https://ipwho.is/',
            parse: (raw, proto) => {
                if (!raw.trim().startsWith('{')) return null;
                const j = JSON.parse(raw);
                return (j && j.success === true && j.ip)
                    ? {
                        kind: proto,
                        ip: j.ip || null,
                        country: j.country_code || null,
                        region: j.region || null,
                        city: j.city || null,
                        timezone: (typeof j.timezone === 'object' ? j.timezone?.id : j.timezone) || null,
                        org: j.connection?.org || j.connection?.isp || null
                    }
                    : null;
            }
        },
        {
            url: 'http://ip-api.com/json/?fields=status,countryCode,regionName,city,timezone,isp,org,query',
            parse: (raw, proto) => {
                if (!raw.trim().startsWith('{')) return null;
                const j = JSON.parse(raw);
                return (j && j.status === 'success' && j.query)
                    ? {
                        kind: proto,
                        ip: j.query || null,
                        country: j.countryCode || null,
                        region: j.regionName || null,
                        city: j.city || null,
                        timezone: j.timezone || null,
                        org: j.org || j.isp || null
                    }
                    : null;
            }
        },
        {
            url: 'https://ip.skk.moe/cdn-cgi/trace',
            parse: (raw, proto) => {
                const map = {};
                for (const line of String(raw || '').split(/\r?\n/)) {
                    const idx = line.indexOf('=');
                    if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
                }
                return (map.ip && net.isIP(map.ip))
                    ? {
                        kind: proto,
                        ip: map.ip,
                        country: map.loc && map.loc.length === 2 ? map.loc.toUpperCase() : null,
                        region: null,
                        city: null,
                        timezone: null,
                        org: null
                    }
                    : null;
            }
        }
    ];

    const runCurlOnce = (proto, endpoint) => new Promise((resolve) => {
        const cfgLines = buildCurlProxyConfigLines(parsedProxy, proto, endpoint.url, timeoutSec);
        const c = spawn('curl', ['--config', '-'], { stdio: ['pipe', 'pipe', 'ignore'] });
        let out = '';
        c.stdout.on('data', (d) => { out += d; });
        c.on('close', (code) => {
            if (code === 0 && out.trim()) {
                try {
                    const parsed = endpoint.parse(out, proto);
                    if (parsed) {
                        resolve(parsed);
                        return;
                    }
                } catch {
                    // ignore parse error
                }
            }
            resolve(null);
        });
        c.on('error', () => resolve(null));
        try {
            c.stdin.end(cfgLines.join('\n') + '\n');
        } catch {
            resolve(null);
        }
    });

    const runProto = async (proto) => {
        for (const ep of endpoints) {
            const res = await runCurlOnce(proto, ep);
            if (res) return res;
        }
        return null;
    };

    const protoOrder = getProxyProbeProtocolOrder(parsedProxy.kind);
    for (const proto of protoOrder) {
        const res = await runProto(proto);
        if (res) return res;
    }
    return null;
}

async function diagnoseProxyTarget(state, { url, proxyId }, { probeFn = probeExitThroughProxy, mmdbFn = lookupIpInLocalMmdb, tcpProbeFn = tcpProbe, dnsLookupFn = dns.lookup, reputationFn = undefined, strictMode = STRICT_NO_DIRECT_EGRESS || CLOUD_MODE } = {}) {
    const rawUrl = String(url || '').trim();
    const saved = proxyId ? state.proxies.find((p) => p.id === proxyId) : null;
    let target = null;
    // When non-empty url is supplied (e.g. edited proxy form), parse & probe url FIRST so edited fields are tested
    // instead of the stale saved proxy record. Only load saved by proxyId when url is empty.
    if (rawUrl) {
        target = parseSingleProxyLine(rawUrl);
    } else if (saved) {
        target = {
            kind: saved.kind,
            host: saved.host,
            port: saved.port,
            username: saved.username || null,
            password: saved.password || null
        };
    }
    if (!target) {
        throw new RpcError(400, 'Invalid or missing proxy address.', 'invalid_proxy');
    }

    if (strictMode) {
        const literalCat = classifyPrivateOrLoopbackHost(target.host);
        if (literalCat) {
            throw new RpcError(
                403,
                `Proxy host "${target.host}" is blocked in strict/cloud egress mode (${literalCat}).`,
                'ssrf_blocked'
            );
        }
    }

    const steps = [];
    let resolvedIp = target.host;
    const dnsStart = Date.now();
    try {
        if (!net.isIP(target.host)) {
            if (strictMode) {
                const lookupRes = await dnsLookupFn(target.host, { all: true });
                const entries = Array.isArray(lookupRes) ? lookupRes : (lookupRes?.address ? [lookupRes] : []);
                if (entries.length === 0) {
                    throw new Error(`No DNS records returned for ${target.host}`);
                }
                for (const entry of entries) {
                    const addr = typeof entry === 'string' ? entry : entry?.address;
                    const resolvedCat = classifyPrivateOrLoopbackHost(addr);
                    if (resolvedCat) {
                        throw new RpcError(
                            403,
                            `Proxy host "${target.host}" resolved to blocked address ${addr} (${resolvedCat}) in strict/cloud egress mode.`,
                            'ssrf_blocked'
                        );
                    }
                }
                resolvedIp = typeof entries[0] === 'string' ? entries[0] : entries[0].address;
            } else {
                const lookup = await dnsLookupFn(target.host);
                resolvedIp = lookup.address;
            }
        }
        steps.push({
            step: 'dns',
            ok: true,
            ms: Date.now() - dnsStart,
            detail: `${target.host} -> ${resolvedIp}`,
            code: null
        });
    } catch (error) {
        if (error instanceof RpcError && error.code === 'ssrf_blocked') {
            throw error;
        }
        steps.push({
            step: 'dns',
            ok: false,
            ms: Date.now() - dnsStart,
            detail: error.message,
            code: 'dns_failed'
        });
        return {
            ok: false,
            steps,
            exit: { ip: null, country: null, region: null, city: null, timezone: null, org: null },
            notes: [{ code: 'dns_failed', detail: `Could not resolve ${target.host}` }]
        };
    }

    const tcp = await tcpProbeFn(resolvedIp, target.port, 4000);
    steps.push({
        step: 'connect',
        ok: tcp.ok,
        ms: tcp.ms,
        detail: tcp.ok ? `TCP connected to ${resolvedIp}:${target.port}` : tcp.error,
        code: tcp.ok ? null : tcp.code
    });

    if (!tcp.ok) {
        return {
            ok: false,
            steps,
            exit: { ip: null, country: null, region: null, city: null, timezone: null, org: null },
            notes: [{ code: 'connect_failed', detail: tcp.error }]
        };
    }

    const exitStart = Date.now();
    const exitGeo = await probeFn(target);
    const mmdbGeo = exitGeo?.ip ? await mmdbFn(exitGeo.ip) : null;
    const mergedCountry = exitGeo?.country || mmdbGeo?.country || null;
    const mergedTimezone = exitGeo?.timezone || mmdbGeo?.timezone || null;
    steps.push({
        step: 'exit',
        ok: Boolean(exitGeo?.ip),
        ms: Date.now() - exitStart,
        detail: exitGeo?.ip
            ? `Verified exit ${exitGeo.ip} (${mergedCountry || '?'} · ${mergedTimezone || '?'})`
            : 'Could not verify exit IP through proxy tunnel (auth/upstream failed)',
        code: exitGeo?.ip ? null : 'exit_probe_failed'
    });

    const effectiveReputationFn = reputationFn !== undefined
        ? reputationFn
        : (probeFn === probeExitThroughProxy && process.env.CAMOUFOX_DISABLE_AUTO_IP_CHECK !== '1'
            ? checkIpReputation
            : null);

    let reputation = null;
    if (exitGeo?.ip && typeof effectiveReputationFn === 'function') {
        const repStart = Date.now();
        try {
            reputation = await effectiveReputationFn({
                ip: exitGeo.ip,
                proxy: target,
                exitTimezone: mergedTimezone,
                force: true,
                timeoutSec: 7
            });
            if (reputation) {
                const scoreText = reputation.overallScore !== null && reputation.overallScore !== undefined
                    ? `${reputation.overallScore}/100`
                    : '?/100';
                steps.push({
                    step: 'reputation',
                    ok: reputation.recommendation !== 'reject',
                    ms: Date.now() - repStart,
                    detail: `${reputation.verdictLabelZh || reputation.recommendation} (${scoreText}) · ${reputation.verdictReasonZh || ''}`,
                    code: reputation.recommendation === 'reject' ? 'ip_reputation_reject' : null
                });
            }
        } catch (repErr) {
            steps.push({
                step: 'reputation',
                ok: true,
                ms: Date.now() - repStart,
                detail: `IP 风控综合检测跳过: ${repErr?.message || 'error'}`,
                code: null
            });
        }
    }

    if (saved && exitGeo?.ip && (!rawUrl || proxyEndpointMatches(target, saved))) {
        if (exitGeo.kind && (!saved.kind || saved.kind === 'auto')) {
            saved.kind = exitGeo.kind;
        }
        const prevIp = String(saved.last_ip || '').trim();
        const nextIp = String(exitGeo.ip).trim();
        const ipChanged = prevIp !== nextIp;
        saved.last_ip = nextIp;
        if (mergedCountry) saved.last_country = String(mergedCountry).trim().toUpperCase();
        if (mergedTimezone) saved.last_timezone = String(mergedTimezone).trim();
        if (mmdbGeo && mmdbGeo.latitude !== null && mmdbGeo.longitude !== null) {
            saved.last_lat = mmdbGeo.latitude;
            saved.last_lon = mmdbGeo.longitude;
        } else if (ipChanged) {
            saved.last_lat = null;
            saved.last_lon = null;
        }
        if (reputation) {
            saved.last_reputation = reputation;
        } else if (ipChanged) {
            saved.last_reputation = null;
        }
        saveState(state);
    }

    const notes = exitGeo?.ip
        ? []
        : [{ code: 'exit_probe_failed', detail: 'TCP reachable, but authenticated exit IP probe did not return an exit IP' }];
    if (reputation?.recommendation === 'reject') {
        notes.push({ code: 'ip_reputation_reject', detail: reputation.verdictReasonZh || 'IP 风险过高，不建议采用' });
    } else if (reputation?.recommendation === 'caution') {
        notes.push({ code: 'ip_reputation_caution', detail: reputation.verdictReasonZh || 'IP 存在风险提示，请谨慎使用' });
    }

    return {
        ok: Boolean(exitGeo?.ip),
        steps,
        exit: {
            ip: exitGeo?.ip || null,
            country: mergedCountry,
            region: exitGeo?.region || null,
            city: exitGeo?.city || null,
            timezone: mergedTimezone,
            org: exitGeo?.org || null
        },
        reputation,
        notes
    };
}

// ---------------------------------------------------------------------------
// TOTP helper (RFC 6238 SHA-1) for saved profile credentials
// ---------------------------------------------------------------------------

function base32Decode(input) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const cleaned = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = '';
    for (const ch of cleaned) {
        const idx = alphabet.indexOf(ch);
        if (idx >= 0) bits += idx.toString(2).padStart(5, '0');
    }
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
        bytes.push(Number.parseInt(bits.slice(i, i + 8), 2));
    }
    return Buffer.from(bytes);
}

function generateTotp(secretOrUri, stepOffset = 0) {
    let secret = String(secretOrUri || '').trim();
    if (secret.startsWith('otpauth://')) {
        try {
            secret = new URL(secret).searchParams.get('secret') || '';
        } catch {
            secret = '';
        }
    }
    const key = base32Decode(secret);
    if (!key.length) throw new RpcError(400, 'Invalid TOTP secret');
    const epoch = Math.floor(Date.now() / 1000);
    const step = Math.floor(epoch / 30) + stepOffset;
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(step));
    const hmac = crypto.createHmac('sha1', key).update(buf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary = ((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff);
    return String(binary % 1_000_000).padStart(6, '0');
}

// ---------------------------------------------------------------------------
// Suite Lab helpers: Coherence, Traffic Attribution, AdsPower Audit, Env, Results
// ---------------------------------------------------------------------------

function startEphemeralProbeServer() {
    return new Promise((resolve, reject) => {
        const srv = http.createServer((req, res) => {
            const urlPath = (req.url || '/').split('?')[0];
            if (urlPath === '/api/wire-echo') {
                const body = JSON.stringify({
                    ok: true,
                    method: req.method,
                    headers: req.headers,
                    ts: Date.now()
                });
                res.writeHead(200, {
                    'Content-Type': 'application/json; charset=utf-8',
                    'Set-Cookie': 'NID=519=camoufox_probe_cookie; Path=/; HttpOnly; SameSite=Lax',
                    'Cache-Control': 'no-store'
                });
                res.end(body);
                return;
            }
            const mwProbeScript = [
                '(function(){',
                '  var fnToString = Function.prototype.toString;',
                '  var nativeRe = /^function\\s+(?:get\\s+|set\\s+)?[\\w$]*\\(\\)\\s*\\{\\s*\\[native code\\]\\s*\\}$/s;',
                '  var forbidden = [',
                '    "__playwright", "__playwright__binding__", "__playwright__binding__controller__",',
                '    "__pw_manual", "__camoufox_proxy_country__", "__camoufox_resolve_qr_target__",',
                '    "__camoufox_downgrade_qr__", "__googleQrSmsHelper", "__puppeteer_evaluation_script__",',
                '    "_selenium", "callPhantom", "_phantom", "domAutomation", "domAutomationController",',
                '    "_WEBDRIVER_ELEM_CACHE"',
                '  ];',
                '  var winOwn = Object.getOwnPropertyNames(window);',
                '  var leakedGlobals = forbidden.filter(function(k){ return k in window; });',
                '  for (var i = 0; i < winOwn.length; i++) {',
                '    var k = winOwn[i];',
                '    if ((k.indexOf("__playwright") === 0 || k.indexOf("__camoufox") === 0 || k.indexOf("__googleQr") === 0) && leakedGlobals.indexOf(k) < 0) {',
                '      leakedGlobals.push(k);',
                '    }',
                '  }',
                '  var navProps = ["userAgent","appVersion","platform","vendor","oscpu","hardwareConcurrency","maxTouchPoints","languages","language","webdriver","buildID","pdfViewerEnabled","cookieEnabled"];',
                '  var ownNav = (typeof Navigator === "function" && navigator instanceof Navigator) ? Object.getOwnPropertyNames(navigator) : navProps.filter(function(p){ return Object.prototype.hasOwnProperty.call(navigator, p); });',
                '  var navProto = Object.getPrototypeOf(navigator);',
                '  var getters = {};',
                '  for (var j = 0; j < navProps.length; j++) {',
                '    var p = navProps[j];',
                '    var d = navProto ? Object.getOwnPropertyDescriptor(navProto, p) : undefined;',
                '    if (!d || typeof d.get !== "function") {',
                '      getters[p] = { exists: Boolean(d), isGetter: false, enumerable: Boolean(d && d.enumerable), configurable: Boolean(d && d.configurable), getterName: null, hasPrototype: false, brandCheckThrowsTypeError: false, source: null, isNative: false };',
                '    } else {',
                '      var src = fnToString.call(d.get);',
                '      var gName = d.get.name;',
                '      var hasProto = "prototype" in d.get;',
                '      var brandThrows = false;',
                '      try { d.get.call({}); } catch (e) { brandThrows = Boolean(e && (e instanceof TypeError || e.name === "TypeError")); }',
                '      getters[p] = {',
                '        exists: true, isGetter: true, enumerable: d.enumerable === true, configurable: d.configurable === true,',
                '        getterName: gName, hasPrototype: hasProto, brandCheckThrowsTypeError: brandThrows, source: src,',
                '        isNative: nativeRe.test(src) && gName === ("get " + p) && !hasProto && d.enumerable === true && d.configurable === true && brandThrows',
                '      };',
                '    }',
                '  }',
                '  var out = document.createElement("script");',
                '  out.id = "mw-probe-result";',
                '  out.type = "application/json";',
                '  out.textContent = JSON.stringify({ automationGlobals: leakedGlobals, ownNavigatorOverrides: ownNav, navigatorGetters: getters });',
                '  (document.body || document.documentElement).appendChild(out);',
                '})();'
            ].join('\n');
            const html = `<!doctype html><html><head><meta charset="utf-8"><title>Camoufox Live Coherence Probe</title></head><body><h1>Camoufox Runtime & Pre-TLS Wire Probe</h1><button id="probe-btn">Trigger Probe</button><script>${mwProbeScript}</script></body></html>`;
            res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8',
                'Set-Cookie': 'OTZ=8517545_88_88_104100_84_446760; Path=/; SameSite=Lax',
                'Cache-Control': 'no-store'
            });
            res.end(html);
        });
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            resolve({
                port: typeof addr === 'object' && addr ? addr.port : 0,
                close: () => new Promise((r) => srv.close(() => r()))
            });
        });
    });
}

function summarizeMeasuredTelemetry(telemetry, domChecks = []) {
    if (!telemetry) return null;
    const checkPassed = (name, fallback) => {
        const found = Array.isArray(domChecks) ? domChecks.find((c) => c.name === name) : null;
        return found ? Boolean(found.passed && found.status !== 'not-tested') : Boolean(fallback);
    };
    return {
        userAgent: telemetry.navigator?.userAgent || null,
        platform: telemetry.navigator?.platform || null,
        oscpu: telemetry.navigator?.oscpu || null,
        hardwareConcurrency: telemetry.navigator?.hardwareConcurrency ?? null,
        language: telemetry.navigator?.language || null,
        languages: telemetry.navigator?.languages || [],
        webdriver: telemetry.navigator?.webdriver ?? null,
        webglVendor: telemetry.webgl?.unmaskedVendor || null,
        webglRenderer: telemetry.webgl?.unmaskedRenderer || null,
        webglVersion: telemetry.webgl?.version || null,
        webglExtensionsCount: telemetry.webgl?.extensionsCount ?? null,
        webgpuAvailable: telemetry.webgpu?.available ?? null,
        canvasHash: telemetry.canvas2d?.fnv1aHash || null,
        audioSampleRate: telemetry.audio?.sampleRate ?? null,
        audioChannels: telemetry.audio?.maxChannelCount ?? null,
        mathSinHex: telemetry.mathPrecision?.hex?.sin1e6 || null,
        mathCosHex: telemetry.mathPrecision?.hex?.cos1e6 || null,
        screen: telemetry.screen
            ? `${telemetry.screen.width}×${telemetry.screen.height} @${telemetry.screen.devicePixelRatio}x (${telemetry.screen.colorDepth}-bit)`
            : null,
        timeZone: telemetry.intl?.timeZone || null,
        intlLocale: telemetry.intl?.locale || null,
        voicesCount: Array.isArray(telemetry.speechVoices) ? telemetry.speechVoices.length : 0,
        sampleVoices: Array.isArray(telemetry.speechVoices) ? telemetry.speechVoices.slice(0, 4).map((v) => `${v.name} (${v.lang})`) : [],
        detectedFonts: Array.isArray(telemetry.fonts) ? telemetry.fonts : [],
        workerParityOk: checkPassed('dedicated-worker-parity', telemetry.worker?.ok),
        iframeParityOk: checkPassed('iframe-contentwindow-parity', telemetry.iframeParity?.ok),
        toStringIntact: checkPassed('navigator-prototype-integrity', telemetry.prototypeIntegrity?.toStringIntact),
        ownNavigatorOverrides: telemetry.prototypeIntegrity?.ownNavigatorOverrides || [],
        automationGlobals: telemetry.automationGlobals || [],
        storageQuotaBytes: telemetry.storageEstimate?.quotaBytes ?? null
    };
}

function runAdversarialNegativeControlLive(baseTelemetry) {
    const tampered = structuredClone(baseTelemetry);
    tampered.navigator.userAgent =
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36';
    tampered.navigator.hasUserAgentData = true;
    tampered.prototypeIntegrity.ownNavigatorOverrides = ['userAgent', 'webdriver'];
    tampered.prototypeIntegrity.webdriverGetter.isNative = false;
    if (tampered.worker) {
        tampered.worker.platform = 'Linux x86_64';
        tampered.worker.hardwareConcurrency = 2;
    }
    if (tampered.webgl) {
        tampered.webgl.unmaskedRenderer = 'Apple M2 Pro';
    }
    if (tampered.webrtc) {
        tampered.webrtc.privateIpLeaked = true;
        tampered.webrtc.candidateIps = ['192.168.1.25'];
        tampered.webrtc.candidatePorts = [54321];
    }
    const evaluation = evaluatePlatformCoherence(tampered, 'windows');
    const failedNames = evaluation.checks
        .filter((check) => !check.passed && check.status !== 'not-tested')
        .map((check) => check.name);
    const expectedCatches = [
        'navigator-prototype-integrity',
        'dedicated-worker-parity',
        'engine-gecko-coherence',
        'os-platform-gpu-coherence',
        'webrtc-network-coherence'
    ];
    const caughtAll = evaluation.passed === false && expectedCatches.every((c) => failedNames.includes(c));
    return {
        caughtAll,
        passed: caughtAll,
        score: evaluation.score,
        failedChecks: failedNames
    };
}

async function runSingleHeadlessCamoufoxProbe({
    probeId,
    preset,
    profile,
    proxy = null,
    relay = null,
    targetUrl,
    probePort = null,
    persistTrafficDir = null,
    persistNativeDir = null,
    ledgerPath = null
}) {
    let browser = detectLocalBrowser({ allowStockFallback: false });
    if (!browser) {
        browser = await ensureCamoufoxEngineInstalledBackground();
    }
    purgeLegacyAppGlobalExtensions(browser.executable);
    const geoLocale = resolveProfileGeoAndLocale(profile, preset, proxy);
    const tempRoot = persistTrafficDir
        ? null
        : fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'camoufox-live-probe-'));
    const probeTmpDir = tempRoot
        ? path.join(tempRoot, 'tmp')
        : path.join(path.dirname(persistTrafficDir), 'tmp');
    const launchBundle = await buildCamoufoxLaunchBundle({
        profile,
        preset,
        proxy,
        relay,
        executablePath: browser.executable,
        browserMajor: browser.majorVersion,
        browserKind: browser.kind,
        geoLocale,
        headless: true,
        profileTmpDir: probeTmpDir
    });

    const trafficDir = persistTrafficDir || path.join(tempRoot, 'traffic');
    const nativeDir = persistNativeDir || path.join(tempRoot, '.native');
    ensurePrivateDirectory(trafficDir, { requireOwner: true });
    ensurePrivateDirectory(nativeDir, PRIVATE_NATIVE_LOG);

    let nativeClosed = false;
    const sslKeyLogPath = path.join(nativeDir, 'sslkeylog.txt');
    const neckoMozLogPath = path.join(nativeDir, 'necko-pre-tls.moz_log');
    const preTlsWireLogPath = path.join(trafficDir, 'pre-tls-wire.log');
    const harPath = path.join(trafficDir, 'trace.har');

    const recorder = new CamoufoxTrafficRecorder({
        profileId: probeId,
        trafficDir,
        profileNativeDir: nativeDir,
        trustedLocal: true,
        nativeLogsAreClosed: () => nativeClosed,
        sslKeyLog: true,
        sslKeyLogPath,
        preTlsWireLogPath,
        neckoMozLog: true,
        neckoMozLogPath,
        harPath,
        os: preset.os,
        proxyServer: proxy?.host ? `${proxy.kind || 'socks5'}://${proxy.host}:${proxy.port}` : null,
        accountEmail: resolveProfileAttributionEmail(profile),
        recordBodies: true,
        recordWireLog: true,
        maxCaptureBytes: STUDIO_MAX_CAPTURE_BYTES
    });
    prepareNativeLogs(
        { trafficDir, nativeDir, sslKeyLogPath, neckoMozLogPath, harPath },
        {
            sslKeyLog: true,
            neckoMozLog: true,
            harPath,
            sslKeyLogPath: recorder.sslKeyLogPath,
            neckoMozLogPath: recorder.neckoMozLogPath
        }
    );

    const probePrefs = { ...launchBundle.firefoxUserPrefs };
    if (!relay && !proxy) {
        probePrefs['network.proxy.type'] = 0;
    } else if (probePort && targetUrl.includes(`127.0.0.1:${probePort}`)) {
        probePrefs['network.proxy.no_proxies_on'] = '127.0.0.1, localhost';
    }
    const envWithLogs = buildNativeLogEnvironment(launchBundle.env, {
        sslKeyLogPath: recorder.sslKeyLogPath,
        neckoMozLogPath: recorder.neckoMozLogPath,
        neckoMozLogModules: LIVE_AUDIT_NECKO_MOZ_LOG_MODULES
    });

    const { firefox } = await import('playwright-core');
    let pwBrowser = null;
    let pwContext = null;
    let telemetry = null;
    let liveExtra = null;
    let wireSummary = null;
    let integrity = null;
    let ledgerResult = null;

    try {
        const probeGeoPermPref = probePrefs['permissions.default.geo'];
        const shouldPassProbeGeo = probeGeoPermPref !== 0;
        pwBrowser = await firefox.launch({
            executablePath: browser.executable,
            headless: true,
            env: envWithLogs,
            firefoxUserPrefs: probePrefs
        });
        pwContext = await pwBrowser.newContext({
            viewport: null,
            colorScheme: null,
            reducedMotion: null,
            forcedColors: null,
            contrast: null,
            ...(browser.kind !== 'camoufox' ? { locale: geoLocale.primaryLang } : {}),
            timezoneId: geoLocale.timezone,
            ...(shouldPassProbeGeo ? { geolocation: geoLocale.geolocation } : {})
        });

        const probeState = loadState();
        const enabledProbeExtIds = new Set(
            (probeState.extensions?.[profile?.id] || []).map((x) => x.id)
        );
        await attachStandardStudioContextHooks(pwContext, {
            profileId: probeId,
            geoLocale,
            trafficRecorder: recorder,
            allowedPorts: probePort ? [probePort] : [],
            allowSameOriginLocalDev: Boolean(probePort),
            qrHelperEnabled: enabledProbeExtIds.has('google-qr-sms-helper'),
            onBlockedAttempt: (blockedEvent) => {
                try { recorder.recordSecurityBlock?.(blockedEvent); } catch {}
            }
        });

        recorder.setStep('live-audit-navigation');
        const page = await pwContext.newPage();
        await recorder.attachPage(page);

        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 22000 });
        if (probePort && targetUrl.includes(`127.0.0.1:${probePort}`)) {
            recorder.setStep('live-wire-echo');
            await page.evaluate(async () => {
                await fetch('/api/wire-echo?bgRequest=botguard_probe_v1', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body: 'f.req=%5B%22camoufox_wire_audit%22%5D&at=AFoagU_probe_token'
                });
            });
        }
        await new Promise((r) => setTimeout(r, 200));
        telemetry = await collectBrowserFingerprint(page);
        const mwProbe = await page.evaluate(() => {
            const el = document.getElementById('mw-probe-result');
            if (!el || !el.textContent) return null;
            try { return JSON.parse(el.textContent); } catch { return null; }
        }).catch(() => null);
        if (mwProbe && telemetry) {
            if (Array.isArray(mwProbe.automationGlobals) && mwProbe.automationGlobals.length > 0) {
                telemetry.automationGlobals = [
                    ...new Set([...(telemetry.automationGlobals || []), ...mwProbe.automationGlobals])
                ];
            }
            if (telemetry.prototypeIntegrity) {
                if (Array.isArray(mwProbe.ownNavigatorOverrides) && mwProbe.ownNavigatorOverrides.length > 0) {
                    telemetry.prototypeIntegrity.ownNavigatorOverrides = [
                        ...new Set([...(telemetry.prototypeIntegrity.ownNavigatorOverrides || []), ...mwProbe.ownNavigatorOverrides])
                    ];
                }
                if (mwProbe.navigatorGetters && typeof mwProbe.navigatorGetters === 'object') {
                    telemetry.prototypeIntegrity.navigatorGetters = telemetry.prototypeIntegrity.navigatorGetters || {};
                    for (const [prop, desc] of Object.entries(mwProbe.navigatorGetters)) {
                        if (desc && desc.exists && !desc.isNative) {
                            telemetry.prototypeIntegrity.navigatorGetters[prop] = desc;
                        }
                    }
                    if (telemetry.prototypeIntegrity.navigatorGetters.userAgent) {
                        telemetry.prototypeIntegrity.userAgentGetter = telemetry.prototypeIntegrity.navigatorGetters.userAgent;
                    }
                    if (telemetry.prototypeIntegrity.navigatorGetters.webdriver) {
                        telemetry.prototypeIntegrity.webdriverGetter = telemetry.prototypeIntegrity.navigatorGetters.webdriver;
                    }
                    if (telemetry.prototypeIntegrity.navigatorGetters.platform) {
                        telemetry.prototypeIntegrity.platformGetter = telemetry.prototypeIntegrity.navigatorGetters.platform;
                    }
                    if (telemetry.prototypeIntegrity.navigatorGetters.hardwareConcurrency) {
                        telemetry.prototypeIntegrity.hardwareConcurrencyGetter = telemetry.prototypeIntegrity.navigatorGetters.hardwareConcurrency;
                    }
                }
            }
        }

        // Live active probe for WebRTC ICE candidates, unpermitted mediaDevices labels, WebGPU adapter & lazy voices
        liveExtra = await page.evaluate(async () => {
            const out = {
                webrtc: {
                    available: typeof RTCPeerConnection !== 'undefined',
                    iceGatheringCompleted: false,
                    candidateIps: [],
                    candidatePorts: [],
                    mdnsHostPorts: [],
                    mdnsCandidates: [],
                    privateIpLeaked: false
                },
                unpermittedLabelsLeaked: false,
                mediaDevicesCount: 0,
                webgpuAdapterAvailable: null,
                webgpuAdapterInfo: null,
                webgpuLimits: null,
                speechVoices: []
            };
            try {
                if (typeof speechSynthesis !== 'undefined' && typeof speechSynthesis.getVoices === 'function') {
                    let v = speechSynthesis.getVoices();
                    if (!v.length) {
                        await new Promise((r) => setTimeout(r, 200));
                        v = speechSynthesis.getVoices();
                    }
                    out.speechVoices = v.map((x) => ({
                        name: x.name,
                        lang: x.lang,
                        voiceURI: x.voiceURI,
                        default: Boolean(x.default)
                    }));
                }
            } catch {}

            try {
                if (navigator.mediaDevices && typeof navigator.mediaDevices.enumerateDevices === 'function') {
                    const devs = await navigator.mediaDevices.enumerateDevices();
                    out.mediaDevicesCount = Array.isArray(devs) ? devs.length : 0;
                    out.unpermittedLabelsLeaked = Array.isArray(devs)
                        ? devs.some((d) => Boolean(d && typeof d.label === 'string' && d.label.trim().length > 0))
                        : false;
                }
            } catch {}

            try {
                if (navigator.gpu && typeof navigator.gpu.requestAdapter === 'function') {
                    const adp = await Promise.race([
                        navigator.gpu.requestAdapter(),
                        new Promise((r) => setTimeout(() => r(undefined), 600))
                    ]);
                    if (adp !== undefined) {
                        out.webgpuAdapterAvailable = Boolean(adp);
                    }
                    if (adp && adp.limits) {
                        out.webgpuLimits = {
                            maxBufferSize: adp.limits.maxBufferSize,
                            maxTextureDimension2D: adp.limits.maxTextureDimension2D,
                            maxComputeWorkgroupSizeX: adp.limits.maxComputeWorkgroupSizeX,
                            maxStorageBufferBindingSize: adp.limits.maxStorageBufferBindingSize,
                            maxComputeInvocationsPerWorkgroup: adp.limits.maxComputeInvocationsPerWorkgroup
                        };
                    }
                    if (adp && adp.info) {
                        out.webgpuAdapterInfo = {
                            vendor: adp.info.vendor || '',
                            architecture: adp.info.architecture || '',
                            device: adp.info.device || '',
                            description: adp.info.description || ''
                        };
                    }
                }
            } catch {}

            try {
                if (typeof RTCPeerConnection !== 'undefined') {
                    const rawLines = await new Promise((resolve) => {
                        const list = [];
                        const pc = new RTCPeerConnection({ iceServers: [] });
                        pc.createDataChannel('audit');
                        const t = setTimeout(() => {
                            try { pc.close(); } catch {}
                            resolve({ list, done: true });
                        }, 800);
                        pc.onicecandidate = (ev) => {
                            if (ev.candidate && ev.candidate.candidate) {
                                list.push(ev.candidate.candidate);
                            } else {
                                clearTimeout(t);
                                try { pc.close(); } catch {}
                                resolve({ list, done: true });
                            }
                        };
                        pc.createOffer()
                            .then((o) => pc.setLocalDescription(o))
                            .catch(() => {
                                clearTimeout(t);
                                resolve({ list, done: false });
                            });
                    });
                    out.webrtc.iceGatheringCompleted = Boolean(rawLines.done);
                    for (const line of rawLines.list) {
                        const parts = line.trim().split(/\s+/);
                        const proto = (parts[2] || '').toUpperCase();
                        const addr = parts[4] || '';
                        const port = Number(parts[5] || 0);
                        const typIdx = parts.indexOf('typ');
                        const candType = typIdx >= 0 ? parts[typIdx + 1] : '';
                        if (/\.local$/i.test(addr)) {
                            out.webrtc.mdnsCandidates.push(addr);
                            if (proto === 'UDP' && Number.isInteger(port) && port > 0) {
                                out.webrtc.mdnsHostPorts.push(port);
                            }
                        } else if (addr) {
                            out.webrtc.candidateIps.push(addr);
                            if (proto === 'UDP' && candType !== 'host' && Number.isInteger(port) && port > 0) {
                                out.webrtc.candidatePorts.push(port);
                            }
                            if (/^(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::ffff:|fe80:|fd[0-9a-f]{2}:|fc[0-9a-f]{2}:|::1$)/i.test(addr)) {
                                out.webrtc.privateIpLeaked = true;
                            }
                        }
                    }
                }
            } catch {}
            return out;
        });
    } finally {
        try { await pwContext?.close(); } catch {}
        try { await pwBrowser?.close(); } catch {}
        // Give Camoufox child processes up to 300ms to flush MOZ_LOG_FILE/SSLKEYLOGFILE on exit
        await new Promise((r) => setTimeout(r, 250));
        nativeClosed = true;
        wireSummary = await recorder.stop({ nativeLogsClosed: true }).catch(() => null);
    }

    const hostPortRangeCheck = checkMacOsEphemeralPortRange();

    if (liveExtra) {
        if ((!telemetry.speechVoices || telemetry.speechVoices.length === 0) && liveExtra.speechVoices?.length > 0) {
            telemetry.speechVoices = liveExtra.speechVoices;
        }
        telemetry.webrtc = {
            ...telemetry.webrtc,
            ...liveExtra.webrtc,
            proxyRestricted: Boolean(relay || proxy),
            ...(hostPortRangeCheck.supported && hostPortRangeCheck.first !== null && hostPortRangeCheck.last !== null
                ? { hostKernelEphemeralRange: [hostPortRangeCheck.first, hostPortRangeCheck.last] }
                : {}),
            ...(isVerifiedPublicExitIpv4(proxy) ? { expectedPublicIp: String(proxy.last_ip).trim() } : {})
        };
        if (telemetry.stackAndMediaHygiene) {
            telemetry.stackAndMediaHygiene.unpermittedLabelsLeaked = Boolean(liveExtra.unpermittedLabelsLeaked);
            if (telemetry.stackAndMediaHygiene.mediaDevices) {
                telemetry.stackAndMediaHygiene.mediaDevices.unpermittedLabelsLeaked = Boolean(liveExtra.unpermittedLabelsLeaked);
            }
        }
        if (telemetry.webgpu) {
            if (liveExtra.webgpuAdapterAvailable !== null) {
                telemetry.webgpu.adapterAvailable = Boolean(liveExtra.webgpuAdapterAvailable);
            }
            if (liveExtra.webgpuLimits) {
                telemetry.webgpu.limits = liveExtra.webgpuLimits;
            }
            if (liveExtra.webgpuAdapterInfo) {
                telemetry.webgpu.adapterInfo = liveExtra.webgpuAdapterInfo;
                telemetry.webgpu.adapterAvailable = true;
            }
        }
    }

    const gpuOverridePreset = profile?.overrides?.gpu
        ? getStudioUsablePresets().find((p) => p.presetId === profile.overrides.gpu) || null
        : null;
    telemetry.profileId = probeId;
    telemetry.hardwareProfile = {
        deviceModel: preset.deviceModel,
        cpuModel: geoLocale.effectiveCpuModel || (gpuOverridePreset ? gpuOverridePreset.cpuModel : preset.cpuModel),
        gpuModel: gpuOverridePreset ? gpuOverridePreset.gpuModel : preset.gpuModel,
        ramGb: profile?.overrides?.memory_gb ?? preset.ramGb,
        storageGb: preset.storageGb,
        architecture: geoLocale.effectiveArchitecture || (gpuOverridePreset ? gpuOverridePreset.architecture : preset.architecture),
        osVersion: preset.osVersion,
        ...(liveExtra?.webgpuAdapterInfo ? { webgpuAdapterInfo: liveExtra.webgpuAdapterInfo } : {})
    };

    const targetOsShort = preset.os === 'macos' ? 'mac' : preset.os === 'windows' ? 'win' : 'lin';
    const domEval = evaluatePlatformCoherence(telemetry, preset.os, {
        expectDeterministicCanvas: !launchBundle.canvasNoiseActive
    });
    let ledgerRaw = null;
    try {
        ledgerRaw = readCaptureFile(trafficDir, 'traffic.ndjson', { optional: true, trustedLocal: true });
    } catch {}
    const probeTraceId = recorder.attribution?.traceId || null;
    const allLedgerEvents = ledgerRaw
        ? ledgerRaw.toString('utf8')
            .split(/\r?\n/)
            .filter(Boolean)
            .map((l) => { try { return JSON.parse(l); } catch { return null; } })
            .filter(Boolean)
        : [];
    const ledgerEvents = probeTraceId
        ? allLedgerEvents.filter((ev) => !ev.attribution?.traceId || ev.attribution.traceId === probeTraceId)
        : allLedgerEvents;
    const wireEval = evaluateWireToDomCoherence(telemetry, ledgerEvents, targetOsShort);

    const expectedWebglVendor = launchBundle.effectiveWebglVendor || geoLocale.effectiveGpuVendor;
    const expectedWebglRenderer = launchBundle.effectiveWebglRenderer || geoLocale.effectiveGpuRenderer;

    // Enforce strict Expected-vs-Observed config verification so ignored CAMOU_CONFIG fields NEVER silently pass
    const configMismatches = [];
    if (telemetry.navigator?.hardwareConcurrency !== geoLocale.effectiveCores) {
        configMismatches.push(`cores observed=${telemetry.navigator?.hardwareConcurrency} !== expected=${geoLocale.effectiveCores}`);
    }
    if (telemetry.webgl?.unmaskedRenderer !== expectedWebglRenderer) {
        configMismatches.push(`WebGL renderer observed="${telemetry.webgl?.unmaskedRenderer}" !== expected="${expectedWebglRenderer}"`);
    }
    if (telemetry.webgl?.unmaskedVendor !== expectedWebglVendor) {
        configMismatches.push(`WebGL vendor observed="${telemetry.webgl?.unmaskedVendor}" !== expected="${expectedWebglVendor}"`);
    }
    const expectedScreenW = launchBundle.geometry?.screen?.width ?? geoLocale.effectiveScreenW;
    const expectedScreenH = launchBundle.geometry?.screen?.height ?? geoLocale.effectiveScreenH;
    const expectedDpr = launchBundle.geometry?.window?.devicePixelRatio ?? geoLocale.effectiveDpr;
    if (telemetry.screen?.width !== expectedScreenW || telemetry.screen?.height !== expectedScreenH) {
        configMismatches.push(`screen observed=${telemetry.screen?.width}x${telemetry.screen?.height} !== expected=${expectedScreenW}x${expectedScreenH}`);
    }
    if (Math.abs(Number(telemetry.screen?.devicePixelRatio) - Number(expectedDpr)) >= 0.01) {
        configMismatches.push(`DPR observed=${telemetry.screen?.devicePixelRatio} !== expected=${expectedDpr}`);
    }
    if (telemetry.intl?.timeZone !== geoLocale.timezone) {
        configMismatches.push(`timeZone observed="${telemetry.intl?.timeZone}" !== expected="${geoLocale.timezone}"`);
    }
    const observedLangLower = String(telemetry.navigator?.language || '').toLowerCase();
    const expectedLangLower = String(geoLocale.primaryLang || '').toLowerCase();
    if (observedLangLower !== expectedLangLower && observedLangLower !== expectedLangLower.split('-')[0]) {
        configMismatches.push(`language observed="${telemetry.navigator?.language}" !== expected="${geoLocale.primaryLang}"`);
    }

    try {
        integrity = verifyTrafficIntegrity(trafficDir, { nativeDir, trustedLocal: true });
    } catch (err) {
        integrity = { valid: false, errors: [err?.message || String(err)] };
    }

    if (ledgerPath) {
        try {
            const ledger = new CanvasWebglConsistencyLedger({
                profileId: probeId,
                ledgerPath,
                maxHammingDistance: 0
            });
            const hostKey = (() => { try { return new URL(targetUrl).hostname; } catch { return 'probe.local'; } })();
            const webglDigest = crypto
                .createHash('sha256')
                .update(`${telemetry.webgl?.unmaskedVendor || ''}|${telemetry.webgl?.unmaskedRenderer || ''}|${telemetry.webgl?.extensionsCount || 0}`)
                .digest('hex')
                .slice(0, 16);
            const verified = ledger.recordOrVerify({
                kind: 'webgl',
                domain: hostKey,
                width: 64,
                height: 64,
                hash: webglDigest
            });
            if (profile?.overrides?.canvas === 'real' && telemetry.canvas2d?.fnv1aHash) {
                const canvasVer = ledger.recordOrVerify({
                    kind: 'canvas',
                    domain: hostKey,
                    width: 240,
                    height: 60,
                    hash: telemetry.canvas2d.fnv1aHash
                });
                ledgerResult = {
                    passed: !verified.driftDetected && !canvasVer.driftDetected,
                    firstSeen: verified.status === 'recorded-initial',
                    hammingDistance: Math.max(verified.hammingDistance, canvasVer.hammingDistance),
                    similarity: Math.min(verified.similarityPct, canvasVer.similarityPct)
                };
            } else {
                ledgerResult = {
                    passed: !verified.driftDetected,
                    firstSeen: verified.status === 'recorded-initial',
                    hammingDistance: verified.hammingDistance,
                    similarity: verified.similarityPct
                };
            }
            ledger.saveToDisk?.();
        } catch (err) {
            ledgerResult = { passed: false, reason: err?.message || String(err) };
        }
    }

    if (tempRoot) {
        try { fs.rmSync(tempRoot, { recursive: true, force: true }); } catch {}
    }

    const combinedChecks = [
        ...domEval.checks.map((c) => {
            if (c.name === 'exact-hardware-sku-model-coherence' && configMismatches.length > 0) {
                return {
                    name: c.name,
                    category: 'runtime-dom',
                    passed: false,
                    status: 'failed',
                    details: `${c.details}; Config mismatch: ${configMismatches.join('; ')}`
                };
            }
            return {
                name: c.name,
                category: 'runtime-dom',
                passed: Boolean(c.passed),
                status: c.status || (c.passed ? 'passed' : 'failed'),
                details: c.details
            };
        }),
        ...wireEval.checks.map((c) => ({
            name: c.name,
            category: 'pre-tls-wire',
            passed: Boolean(c.passed),
            status: c.status || (c.passed ? 'passed' : 'failed'),
            details: c.details
        }))
    ];
    const strictPassCount = combinedChecks.filter((c) => c.passed && c.status !== 'not-tested').length;
    const combinedScore = combinedChecks.length > 0
        ? Math.round((strictPassCount / combinedChecks.length) * 100)
        : 0;
    const allPassed = combinedChecks.every((c) => c.passed && c.status !== 'not-tested') && configMismatches.length === 0;

    return {
        passed: allPassed,
        status: allPassed ? 'passed' : 'failed',
        score: combinedScore,
        domScore: domEval.score,
        wireScore: wireEval.score,
        wireInspectedRequests: wireEval.inspectedRequests,
        checks: combinedChecks,
        telemetry,
        measured: summarizeMeasuredTelemetry(telemetry, domEval.checks),
        integrity,
        ledgerResult,
        wireSummary,
        browserEngine: browser.label,
        browserVersion: browser.version,
        geoLocale,
        expectedWebglVendor,
        expectedWebglRenderer,
        hostEphemeralPortRange: hostPortRangeCheck
    };
}

async function runCoherenceDiagnostic(state, params = {}) {
    if (params?.dryRun === true) {
        const { stdout, stderr } = await execFileAsync(
            process.execPath,
            [path.join(REPO_ROOT, 'scripts', 'verify-camoufox-coherence.js'), '--dry-run'],
            { cwd: REPO_ROOT, timeout: 30000, maxBuffer: 4 * 1024 * 1024 }
        );
        const match = stdout.match(/Diagnostic report written to:\s*(.+)/);
        let report = null;
        if (match) {
            try { report = JSON.parse(fs.readFileSync(match[1].trim(), 'utf8')); } catch {}
        }
        return { timestamp: new Date().toISOString(), mode: 'dry-run-synthetic', report, stdout: stdout.trim(), stderr: stderr.trim() };
    }

    const probe = await startEphemeralProbeServer();
    try {
        const targetUrl = `http://127.0.0.1:${probe.port}/audit`;
        const diagPresets = getStudioUsablePresets();
        const targets = [
            {
                targetOs: 'macos',
                preset: diagPresets.find((p) => p.os === 'macos' && p.hardwareConcurrency === 11)
                    || diagPresets.find((p) => p.os === 'macos'),
                languages: ['en-US', 'en'],
                timezone: 'America/Los_Angeles'
            },
            {
                targetOs: 'windows',
                preset: diagPresets.find((p) => p.os === 'windows' && p.webgl.unmaskedRenderer.includes('RTX'))
                    || diagPresets.find((p) => p.os === 'windows'),
                languages: ['en-US', 'en'],
                timezone: 'America/New_York'
            },
            {
                targetOs: 'linux',
                preset: diagPresets.find((p) => p.os === 'linux')
                    || diagPresets[diagPresets.length - 1],
                languages: ['en-US', 'en'],
                timezone: 'Europe/London'
            }
        ];

        const results = [];
        let negativeControl = null;
        for (const item of targets) {
            const syntheticProfile = {
                id: `live-diag-${item.targetOs}`,
                persona_id: item.preset.presetId,
                fp_seed: seedFromId(`live-diag-${item.targetOs}-${Date.now()}`),
                languages: item.languages,
                timezone: item.timezone,
                overrides: {}
            };
            const probeRun = await runSingleHeadlessCamoufoxProbe({
                probeId: syntheticProfile.id,
                preset: item.preset,
                profile: syntheticProfile,
                targetUrl,
                probePort: probe.port
            });
            if (item.targetOs === 'windows') {
                negativeControl = runAdversarialNegativeControlLive(probeRun.telemetry);
            }
            results.push({
                targetOs: item.targetOs,
                presetId: item.preset.presetId,
                deviceModel: item.preset.deviceModel,
                mode: 'live-camoufox-wire+dom',
                status: probeRun.status,
                passed: probeRun.passed,
                score: probeRun.score,
                wireInspectedRequests: probeRun.wireInspectedRequests,
                integrityValid: Boolean(probeRun.integrity?.valid),
                measured: probeRun.measured,
                auditReport: {
                    passed: probeRun.passed,
                    status: probeRun.status,
                    score: probeRun.score,
                    checks: probeRun.checks
                }
            });
        }

        // Cross-profile SKU isolation check across a 2nd distinct macOS SKU
        const firstMacDonor = selectFpgenDonorWebglTuple('macos', targets[0].preset.webgl.unmaskedVendor, targets[0].preset.webgl.unmaskedRenderer)[1];
        const secondMacPreset = diagPresets.find(
            (p) => p.os === 'macos'
                && p.presetId !== targets[0].preset.presetId
                && p.hardwareConcurrency !== targets[0].preset.hardwareConcurrency
                && selectFpgenDonorWebglTuple('macos', p.webgl.unmaskedVendor, p.webgl.unmaskedRenderer)[1] !== firstMacDonor
        ) || diagPresets.find(
            (p) => p.os === 'macos' && p.presetId !== targets[0].preset.presetId && p.hardwareConcurrency !== targets[0].preset.hardwareConcurrency
        ) || diagPresets.find((p) => p.os === 'macos' && p.presetId !== targets[0].preset.presetId);
        let crossProfileIsolation = null;
        if (secondMacPreset) {
            const macB = await runSingleHeadlessCamoufoxProbe({
                probeId: 'live-diag-macos-sku-b',
                preset: secondMacPreset,
                profile: {
                    id: 'live-diag-macos-sku-b',
                    persona_id: secondMacPreset.presetId,
                    fp_seed: seedFromId('live-diag-macos-sku-b'),
                    languages: ['ja-JP', 'ja', 'en-US', 'en'],
                    timezone: 'Asia/Tokyo',
                    overrides: {}
                },
                targetUrl,
                probePort: probe.port
            });
            const macAMeasured = results[0].measured;
            const macBMeasured = macB.measured;
            const gpuOrCanvasIsolated = macAMeasured?.webglRenderer !== macBMeasured?.webglRenderer
                || (Boolean(macAMeasured?.canvasHash) && macAMeasured?.canvasHash !== macBMeasured?.canvasHash);
            const coresIsolated = macAMeasured?.hardwareConcurrency !== macBMeasured?.hardwareConcurrency;
            const tzIsolated = macAMeasured?.timeZone !== macBMeasured?.timeZone;
            const langIsolated = macAMeasured?.language !== macBMeasured?.language;
            crossProfileIsolation = {
                passed: Boolean(gpuOrCanvasIsolated && coresIsolated && tzIsolated && langIsolated),
                profileA: {
                    presetId: targets[0].preset.presetId,
                    gpu: macAMeasured?.webglRenderer,
                    cores: macAMeasured?.hardwareConcurrency,
                    canvasHash: macAMeasured?.canvasHash,
                    timeZone: macAMeasured?.timeZone,
                    language: macAMeasured?.language
                },
                profileB: {
                    presetId: secondMacPreset.presetId,
                    gpu: macBMeasured?.webglRenderer,
                    cores: macBMeasured?.hardwareConcurrency,
                    canvasHash: macBMeasured?.canvasHash,
                    timeZone: macBMeasured?.timeZone,
                    language: macBMeasured?.language
                }
            };
        }

        const overallPassed = results.every((r) => r.passed)
            && Boolean(negativeControl?.caughtAll !== false)
            && (crossProfileIsolation ? crossProfileIsolation.passed : true);
        const browser = detectLocalBrowser({ allowStockFallback: false });
        const report = {
            timestamp: new Date().toISOString(),
            mode: 'live-camoufox-wire+dom',
            engine: browser?.label || 'Camoufox C++',
            engineVersion: browser?.version || null,
            overallStatus: overallPassed ? 'passed' : 'failed',
            overallPassed,
            negativeControl,
            crossProfileIsolation,
            results
        };
        const summary = {
            timestamp: report.timestamp,
            mode: 'live-camoufox-wire+dom',
            report,
            stdout: `Live Camoufox C++ (${browser?.version || 'active'}) 21-check DOM + Pre-TLS Wire + Cross-SKU Isolation Audit: ${overallPassed ? 'PASS' : 'FAIL'}`,
            stderr: ''
        };
        state.lastCoherence = summary;
        appendAudit(state, 'suite.coherence_audit_live', null, {
            passed: overallPassed,
            engine: browser?.label,
            targets: results.map((r) => `${r.targetOs}:${r.score}`)
        });
        saveState(state);
        return summary;
    } finally {
        await probe.close();
    }
}

async function auditSingleSavedProfile(state, { profileId, targetUrl } = {}) {
    const profilesDir = getDefaultProfilesDirectory();
    const p = state.profiles.find((x) => x.id === profileId);
    if (!p) throw new RpcError(404, '未找到指定环境');
    if (getAllActiveProfileIds().has(p.id)) {
        throw new RpcError(409, `环境 #${p.serial_number || p.name} 正在运行中，请先关闭窗口再执行独立实机录制审计（或直接在 Pre-TLS 回放页查看已录制的实时会话流量）。`);
    }
    const preset = findPreset(p.persona_id);
    const linkedProxy = p.proxy_id ? state.proxies.find((px) => px.id === p.proxy_id) : null;
    const storageInfo = ensureProfileStorage(p.id, profilesDir);
    rotateProfileTrafficIfNeeded(storageInfo);
    const probe = await startEphemeralProbeServer();
    let relay = null;
    try {
        let liveProxyExit = null;
        if (linkedProxy && linkedProxy.host && linkedProxy.port && linkedProxy.kind !== 'wireguard') {
            const effectiveAuditNetCfg = await resolveEffectiveNetworkConfigForProxy(linkedProxy, state.networkDefaults);
            relay = await startProfileNetworkEngine(`audit-${p.id}`, linkedProxy, effectiveAuditNetCfg);
            if (!relay) {
                throw new RpcError(502, `环境 #${p.serial_number || p.id} 代理中继连接失败，无法执行实机代理链路审计。`);
            }
            liveProxyExit = await probeExitThroughProxy(linkedProxy);
            if (liveProxyExit?.ip) {
                linkedProxy.last_ip = liveProxyExit.ip;
                if (liveProxyExit.country) linkedProxy.last_country = liveProxyExit.country;
                if (liveProxyExit.timezone) linkedProxy.last_timezone = liveProxyExit.timezone;
            }
        }
        const effectiveUrl = String(targetUrl || '').trim() || `http://127.0.0.1:${probe.port}/audit`;
        const run = await runSingleHeadlessCamoufoxProbe({
            probeId: p.id,
            preset,
            profile: p,
            proxy: linkedProxy,
            relay,
            targetUrl: effectiveUrl,
            probePort: probe.port,
            persistTrafficDir: storageInfo.trafficDir,
            persistNativeDir: storageInfo.nativeDir,
            ledgerPath: path.join(storageInfo.profileDir, 'fingerprint-ledger.json')
        });

        const comparisons = [
            {
                field: 'CPU 逻辑核心 (hardwareConcurrency)',
                expected: String(run.geoLocale.effectiveCores),
                observed: String(run.measured?.hardwareConcurrency ?? '—'),
                matched: run.measured?.hardwareConcurrency === run.geoLocale.effectiveCores
            },
            {
                field: 'WebGL 渲染器 (UNMASKED_RENDERER)',
                expected: run.expectedWebglRenderer || run.geoLocale.effectiveGpuRenderer,
                observed: run.measured?.webglRenderer || '—',
                matched: run.measured?.webglRenderer === (run.expectedWebglRenderer || run.geoLocale.effectiveGpuRenderer)
            },
            {
                field: '屏幕几何与缩放 (Screen / DPR)',
                expected: `${run.geoLocale.effectiveScreenW}×${run.geoLocale.effectiveScreenH} @${run.geoLocale.effectiveDpr}x`,
                observed: run.measured?.screen || '—',
                matched: Boolean(run.measured?.screen?.startsWith(`${run.geoLocale.effectiveScreenW}×${run.geoLocale.effectiveScreenH} @${run.geoLocale.effectiveDpr}x`))
            },
            {
                field: 'Intl 时区 (TimeZone)',
                expected: run.geoLocale.timezone,
                observed: run.measured?.timeZone || '—',
                matched: run.measured?.timeZone === run.geoLocale.timezone
            },
            {
                field: '首选语言 (navigator.language)',
                expected: run.geoLocale.primaryLang,
                observed: run.measured?.language || '—',
                matched: (() => {
                    const obs = String(run.measured?.language || '').toLowerCase();
                    const exp = run.geoLocale.primaryLang.toLowerCase();
                    return obs === exp || obs === exp.split('-')[0];
                })()
            },
            {
                field: '自动化隐藏 (navigator.webdriver)',
                expected: 'false (0 注入全局变量)',
                observed: `${String(run.measured?.webdriver)} (overrides=${run.measured?.ownNavigatorOverrides?.length || 0})`,
                matched: run.measured?.webdriver === false && (run.measured?.ownNavigatorOverrides?.length || 0) === 0
            }
        ];

        if (linkedProxy && linkedProxy.host && linkedProxy.port && linkedProxy.kind !== 'wireguard') {
            comparisons.push({
                field: '代理隧道真实出口与时区对齐 (Proxy Exit)',
                expected: `${run.geoLocale.timezone} (真实出口 IP)`,
                observed: liveProxyExit?.ip
                    ? `${liveProxyExit.ip} · ${liveProxyExit.country || '?'} · ${liveProxyExit.timezone || '时区未识别'}`
                    : '代理出口不可达 / 认证失败',
                matched: Boolean(
                    liveProxyExit?.ip &&
                    liveProxyExit?.timezone &&
                    liveProxyExit.timezone === run.geoLocale.timezone
                )
            });
        }

        const finalPassed = run.passed && comparisons.every((c) => c.matched);
        appendAudit(state, 'profile.live_audit', p.id, {
            serial: p.serial_number,
            passed: finalPassed,
            score: run.score,
            wireRequests: run.wireInspectedRequests,
            integrityValid: Boolean(run.integrity?.valid)
        });
        saveState(state);

        return {
            profileId: p.id,
            serialNumber: p.serial_number ?? null,
            profileName: p.name,
            accountEmail: p.account_email || '',
            presetId: preset.presetId,
            deviceModel: preset.deviceModel,
            targetOs: preset.os,
            targetUrl: effectiveUrl,
            engine: run.browserEngine,
            passed: finalPassed,
            score: run.score,
            domScore: run.domScore,
            wireScore: run.wireScore,
            wireInspectedRequests: run.wireInspectedRequests,
            checks: run.checks,
            comparisons,
            measured: run.measured,
            integrity: run.integrity,
            ledgerResult: run.ledgerResult,
            auditedAt: new Date().toISOString()
        };
    } finally {
        try { relay?.close(); } catch {}
        await probe.close();
    }
}

function listStudioTrafficProfiles(state) {
    const profilesDir = getDefaultProfilesDirectory();
    const rawList = listTrafficProfiles(profilesDir, { includeLocalPaths: true });
    const activeSet = getAllActiveProfileIds();
    return rawList.map((item) => {
        const match = state.profiles.find((p) => p.id === item.profileId);
        const liveEntry = activeLocalProcesses.get(item.profileId);
        const profileDir = path.join(profilesDir, item.profileId);
        const captureLimits = readProfileCaptureLimits(path.join(profileDir, 'traffic'));
        return {
            ...item,
            serialNumber: match?.serial_number ?? null,
            profileName: match?.name || item.profileId,
            accountEmail: resolveProfileAttributionEmail(match) || '',
            running: activeSet.has(item.profileId),
            recordingActive: isSessionActivelyRecording(liveEntry),
            recordingHaltedReason: getRecorderHaltedReason(liveEntry?.trafficRecorder) || captureLimits?.stoppedReason || null,
            archiveCount: countProfileTrafficArchives(profileDir)
        };
    });
}

const lastLiveFlushAtByProfile = new Map();
const studioTrafficAuditCache = new Map();

async function flushLiveRecorderIfActive(profileId) {
    const live = activeLocalProcesses.get(profileId);
    if (live?.trafficRecorder && !live.trafficRecorder.stopped) {
        const now = Date.now();
        const prev = lastLiveFlushAtByProfile.get(profileId) || 0;
        if (now - prev < 1500) return;
        lastLiveFlushAtByProfile.set(profileId, now);
        try {
            await live.trafficRecorder.flushSummary({ nativeLogsClosed: false });
        } catch {
            // ignore live flush error
        }
    }
}

function readEventBodyTextForLeakScan(trafficDir, ev) {
    if (ev?.payloadFile && typeof ev.payloadFile === 'string') {
        try {
            const buf = readCapturePayload(trafficDir, ev.payloadFile, { maxBytes: 512 * 1024, trustedLocal: true });
            if (Buffer.isBuffer(buf) && buf.length > 0 && !(buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b)) {
                return buf.toString('utf8');
            }
        } catch {}
    }
    return typeof ev?.bodyPreview === 'string' ? ev.bodyPreview : '';
}

function evaluateRecordedTrafficForLeaks(profile, preset, proxy, trafficDir, baseAnomalies = []) {
    const geoLocale = resolveProfileGeoAndLocale(profile, preset, proxy);
    const hostTimezone = (() => {
        try { return Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch { return ''; }
    })();
    const isLeakedHostOrCnTimezone = (tzVal) => {
        const tz = String(tzVal || '').trim();
        if (!tz || !geoLocale.timezone || tz === geoLocale.timezone) return false;
        if (/^(?:Asia\/(?:Shanghai|Chongqing|Harbin|Urumqi))$/i.test(tz)) return true;
        if (hostTimezone && tz.toLowerCase() === hostTimezone.toLowerCase()) return true;
        return false;
    };

    let ledgerRaw = null;
    try {
        ledgerRaw = readCaptureFile(trafficDir, 'traffic.ndjson', { optional: true, trustedLocal: true });
    } catch {}
    const allEvents = ledgerRaw
        ? ledgerRaw.toString('utf8')
            .split(/\r?\n/)
            .filter(Boolean)
            .map((line) => { try { return JSON.parse(line); } catch { return null; } })
            .filter(Boolean)
        : [];

    // Scope Pre-TLS wire coherence audit to the latest recorded session (traceId) so historical
    // edits to profile OS/locale/proxy or prior session 403s do not contaminate the active session!
    let latestTraceId = null;
    for (let i = allEvents.length - 1; i >= 0; i -= 1) {
        const tid = allEvents[i]?.attribution?.traceId;
        if (tid) {
            latestTraceId = tid;
            break;
        }
    }
    const events = latestTraceId
        ? allEvents.filter((e) => !e.attribution?.traceId || e.attribution.traceId === latestTraceId)
        : allEvents;
    const sessionCorrIds = new Set();
    const egressResourceTypeByCorr = new Map();
    for (const ev of events) {
        if (ev.correlationId) {
            sessionCorrIds.add(ev.correlationId);
            if (ev.type === 'egress' && ev.resourceType) {
                egressResourceTypeByCorr.set(ev.correlationId, String(ev.resourceType).toLowerCase());
            }
        }
    }
    const scopedBaseAnomalies = latestTraceId
        ? (baseAnomalies || []).filter((a) => !a.correlationId || sessionCorrIds.has(a.correlationId))
        : (baseAnomalies || []);

    const egressEvents = events.filter((e) => e.type === 'egress');
    const ingressEvents = events.filter((e) => e.type === 'ingress');
    const routeMutationsByCorr = new Map();
    for (const ev of events) {
        if (ev.correlationId && ev.routeMutation) {
            routeMutationsByCorr.set(ev.correlationId, ev.routeMutation);
        }
    }
    const expectedOsToken = preset.os === 'macos' ? 'Macintosh' : preset.os === 'windows' ? 'Windows NT' : 'Linux';
    const expectedCountryUpper = String(geoLocale.country || '').trim().toUpperCase();
    const proxyExpected = Boolean(proxy && proxy.host && proxy.port && proxy.kind !== 'wireguard');
    const expectedProxyHost = proxyExpected ? String(proxy.host || '').trim().toLowerCase() : '';
    const expectedProxyHostIsIp = Boolean(expectedProxyHost && net.isIP(expectedProxyHost) !== 0);

    const distinctUas = new Set();
    const distinctLangs = new Set();
    let proxiedRequests = 0;
    let unproxiedRequests = 0;
    let httpEgressCount = 0;

    let uaLeak = null;
    let langLeak = null;
    let chLeak = null;
    let proxyLeak = null;
    let urlTzLangLeak = null;
    const synthesizedAnomalies = [];

    for (const ev of egressEvents) {
        const corrId = ev.correlationId || null;
        const routeMut = corrId ? routeMutationsByCorr.get(corrId) : null;
        const urlStr = String(routeMut?.effectiveUrl || ev.url || '');
        const actionStep = ev.attribution?.actionStep || ev.triggerAction?.actionStep || null;
        let parsedU = null;
        try { parsedU = new URL(urlStr); } catch { continue; }
        if (!/^(?:https?|wss?):$/i.test(parsedU.protocol)) {
            continue;
        }
        httpEgressCount += 1;
        const isLocalLoopback = isLoopbackHostOnly(parsedU.hostname);
        const isTelemetryEndpoint = classifyTelemetryEndpoint(urlStr) !== null;

        // 1. Inspect pre-route signals ONLY when the request actually traversed the network unsanitized
        const preSig = routeMut?.preRouteSignals || null;
        if (preSig && !routeMut?.locallyFulfilled && !urlTzLangLeak) {
            if (!routeMut?.sanitized) {
                const qp = preSig.queryParams || {};
                for (const tzKey of ['ctz', 'tz', 'timezone']) {
                    const qv = qp[tzKey];
                    if (qv && qv.includes('/') && qv !== geoLocale.timezone) {
                        urlTzLangLeak = {
                            corrId,
                            url: ev.url || urlStr,
                            actionStep,
                            detail: `路由清洗前原始请求参数 ${tzKey}="${qv}" 与环境期望时区 "${geoLocale.timezone}" 不一致`
                        };
                        break;
                    }
                }
                for (const hlKey of ['hl', 'ul']) {
                    const qv = qp[hlKey];
                    if (!urlTzLangLeak && qv && !isLocaleTagCompatibleWithGeo(qv, geoLocale)) {
                        urlTzLangLeak = {
                            corrId,
                            url: ev.url || urlStr,
                            actionStep,
                            detail: `路由清洗前原始语言参数 ${hlKey}="${qv}" 与环境期望语言 "${geoLocale.primaryLang}" 不一致`
                        };
                        break;
                    }
                }
                if (!urlTzLangLeak && qp.gl && expectedCountryUpper && String(qp.gl).toUpperCase() !== expectedCountryUpper) {
                    urlTzLangLeak = {
                        corrId,
                        url: ev.url || urlStr,
                        actionStep,
                        detail: `路由清洗前原始地区参数 gl="${qp.gl}" 与环境期望国家 "${expectedCountryUpper}" 不一致`
                    };
                }
            }
            if (!urlTzLangLeak && !routeMut?.sanitized && Array.isArray(preSig.bodyLocales)) {
                const badLoc = preSig.bodyLocales.find((loc) => !isLocaleTagCompatibleWithGeo(loc, geoLocale));
                if (badLoc) {
                    urlTzLangLeak = {
                        corrId,
                        url: ev.url || urlStr,
                        actionStep,
                        detail: `POST 载荷检出跨区域语言标识残留 "${badLoc}" (期望 "${geoLocale.primaryLang}")`
                    };
                }
            }
            if (!urlTzLangLeak && !routeMut?.sanitized && Array.isArray(preSig.bodyTimezones) && geoLocale.timezone) {
                const badTz = preSig.bodyTimezones.find(isLeakedHostOrCnTimezone);
                if (badTz) {
                    urlTzLangLeak = {
                        corrId,
                        url: ev.url || urlStr,
                        actionStep,
                        detail: `POST 载荷检出跨时区字段残留 "${badTz}" (期望 "${geoLocale.timezone}")`
                    };
                }
            }
        }

        // 2. Inspect effective outbound telemetry URL & recorded POST payload
        if (isTelemetryEndpoint && !routeMut?.locallyFulfilled) {
            for (const [qk, qv] of parsedU.searchParams.entries()) {
                const kl = qk.toLowerCase();
                if ((kl === 'ctz' || kl === 'tz' || kl === 'timezone') && qv.includes('/') && qv !== geoLocale.timezone) {
                    urlTzLangLeak ||= {
                        corrId,
                        url: urlStr,
                        actionStep,
                        detail: `URL 参数 ${qk}="${qv}" 与环境期望时区 "${geoLocale.timezone}" 不一致`
                    };
                } else if ((kl === 'hl' || kl === 'ul') && qv) {
                    if (!isLocaleTagCompatibleWithGeo(qv, geoLocale)) {
                        urlTzLangLeak ||= {
                            corrId,
                            url: urlStr,
                            actionStep,
                            detail: `URL 语言参数 ${qk}="${qv}" 与环境期望语言 "${geoLocale.primaryLang}" 不一致`
                        };
                    }
                } else if (kl === 'gl' && qv && expectedCountryUpper && String(qv).toUpperCase() !== expectedCountryUpper) {
                    urlTzLangLeak ||= {
                        corrId,
                        url: urlStr,
                        actionStep,
                        detail: `URL 地区参数 gl="${qv}" 与环境期望国家 "${expectedCountryUpper}" 不一致`
                    };
                }
            }
        }

        if (!urlTzLangLeak && !routeMut?.locallyFulfilled && !routeMut?.bodySanitized) {
            const bodyTxt = readEventBodyTextForLeakScan(trafficDir, ev);
            if (bodyTxt) {
                let decodedTxt = bodyTxt;
                if (bodyTxt.includes('%')) {
                    try { decodedTxt = `${bodyTxt}\n${decodeURIComponent(bodyTxt.replace(/\+/g, '%20'))}`; } catch {}
                }
                for (const m of decodedTxt.matchAll(EXPLICIT_BODY_LOCALE_KV_RE)) {
                    if (m[1] && !isLocaleTagCompatibleWithGeo(m[1], geoLocale)) {
                        urlTzLangLeak = {
                            corrId,
                            url: urlStr,
                            actionStep,
                            detail: `POST 报文体检出跨区语言字段残留 "${m[1]}" (期望 "${geoLocale.primaryLang}")`
                        };
                        break;
                    }
                }
                if (!urlTzLangLeak && geoLocale.timezone) {
                    for (const m of decodedTxt.matchAll(/(?:\\*"|\[|,)((?:Asia|America|Europe|Australia|Pacific|Africa)\/[A-Za-z0-9_]+(?:\/[A-Za-z0-9_]+)?)(?:\\*"|\]|,)/g)) {
                        if (m[1] && isLeakedHostOrCnTimezone(m[1])) {
                            urlTzLangLeak = {
                                corrId,
                                url: urlStr,
                                actionStep,
                                detail: `POST 报文体检出跨时区字段残留 "${m[1]}" (期望 "${geoLocale.timezone}")`
                            };
                            break;
                        }
                    }
                }
            }
        }

        if (!isLocalLoopback) {
            if (ev.attribution?.proxyServer) proxiedRequests += 1;
            else unproxiedRequests += 1;
            if (proxyExpected && !ev.attribution?.proxyServer && !proxyLeak) {
                proxyLeak = {
                    corrId,
                    url: urlStr,
                    actionStep,
                    detail: `环境已绑定代理但请求 ${urlStr.slice(0, 80)} 未携带 proxyServer 归因（疑似代理绕过）`
                };
            }
        }

        const hdrs = Array.isArray(ev.headersArray) && ev.headersArray.length > 0
            ? ev.headersArray
            : Object.entries(ev.headers || {}).map(([name, value]) => ({ name, value: String(value ?? '') }));

        for (const h of hdrs) {
            const ln = String(h.name || '').toLowerCase();
            const val = String(h.value || '').trim();
            if (ln === 'user-agent' && val) {
                distinctUas.add(val);
                if (!/Firefox\/\d+/i.test(val) || !val.includes('Gecko') || !val.includes(expectedOsToken)) {
                    uaLeak ||= {
                        corrId,
                        url: urlStr,
                        actionStep,
                        detail: `出站 User-Agent "${val}" 与期望系统 (${preset.os}: ${expectedOsToken}) 或 Gecko 内核不符`
                    };
                }
            } else if (ln === 'accept-language' && val) {
                distinctLangs.add(val);
                const firstTag = val.split(',')[0].split(';')[0].trim();
                if (firstTag && !isLocaleTagCompatibleWithGeo(firstTag, geoLocale)) {
                    langLeak ||= {
                        corrId,
                        url: urlStr,
                        actionStep,
                        detail: `出站 Accept-Language "${val}" 首选语言与环境配置 "${geoLocale.primaryLang}" 不一致`
                    };
                }
            } else if (ln.startsWith('sec-ch-ua') || ln === 'x-client-data') {
                chLeak ||= {
                    corrId,
                    url: urlStr,
                    actionStep,
                    detail: `Gecko 出站请求泄漏了 Chromium 专属请求头 "${h.name}"`
                };
            } else if (/^(x-forwarded-for|via|x-real-ip|forwarded)$/i.test(ln)) {
                proxyLeak ||= {
                    corrId,
                    url: urlStr,
                    actionStep,
                    detail: `出站请求暴露透明代理特征头 "${h.name}: ${val}"`
                };
            }
        }
    }

    if (proxyExpected && !proxyLeak) {
        for (const ing of ingressEvents) {
            const peerIp = String(ing.serverAddr?.ipAddress || '').trim().toLowerCase();
            const ingUrl = String(ing.url || '');
            if (!peerIp || !/^https?:\/\//i.test(ingUrl)) continue;
            // SOCKS5 remote-DNS tunnels report BND.ADDR 0.0.0.0 / :: or local relay 127.0.0.1 / ::1
            if (
                peerIp === '0.0.0.0' ||
                peerIp === '::' ||
                peerIp === '[::]' ||
                isLoopbackHostname(peerIp) ||
                peerIp === expectedProxyHost
            ) {
                continue;
            }
            // When proxy.host is a domain name (not literal IP) and request carries proxyServer attribution, peerIp is resolved proxy IP
            if (!expectedProxyHostIsIp && ing.attribution?.proxyServer) {
                continue;
            }
            let isLoopbackUrl = false;
            try {
                const u = new URL(ingUrl);
                isLoopbackUrl = isLoopbackHostname(u.hostname);
            } catch {}
            if (!isLoopbackUrl) {
                proxyLeak = {
                    corrId: ing.correlationId || null,
                    url: ingUrl,
                    actionStep: ing.attribution?.actionStep || null,
                    detail: `Socket 层检出直连公网对端 IP "${peerIp}"（未经过本地代理中继或代理主机 ${expectedProxyHost}）`
                };
                break;
            }
        }
    }

    if (!uaLeak && distinctUas.size > 1) {
        const lastEv = egressEvents[egressEvents.length - 1];
        uaLeak = {
            corrId: lastEv?.correlationId || null,
            url: lastEv?.url || null,
            actionStep: lastEv?.attribution?.actionStep || null,
            detail: `同一环境录制会话内出现 ${distinctUas.size} 种不同 User-Agent（疑似跨线程/请求头漂移）`
        };
    }

    const isPassiveStaticSubresource403 = (anom) => {
        if (anom?.status !== 403) return false;
        const url = String(anom.url || '');
        const resType = anom.correlationId ? (egressResourceTypeByCorr.get(anom.correlationId) || '') : '';
        if (['stylesheet', 'image', 'font', 'media', 'imageset'].includes(resType)) {
            return true;
        }
        return STATIC_SDK_OR_ASSET_URL_RE.test(url) && !/\/cdn-cgi\/challenge-platform\//i.test(url);
    };

    const failedNetworkAnoms = scopedBaseAnomalies.filter((a) => /^network-proxy-or-tls-failure/i.test(String(a.type || '')));
    const challengeAnom = scopedBaseAnomalies.find(
        (a) =>
            a.status === 429 ||
            (a.status === 403 && !isPassiveStaticSubresource403(a)) ||
            /^security-block/i.test(String(a.type || '')) ||
            (/^risk-signal:/i.test(String(a.type || '')) && (a.severity === 'high' || a.severity === 'critical'))
    ) || (failedNetworkAnoms.length >= 3 ? failedNetworkAnoms[0] : null);

    const leakByCheckName = {
        'wire-ua-coherence': uaLeak,
        'wire-accept-language-coherence': langLeak,
        'wire-no-chromium-headers': chLeak,
        'wire-proxy-isolation-and-headers': proxyLeak,
        'wire-url-timezone-locale-leak': urlTzLangLeak
    };

    const checks = [
        {
            name: 'wire-ua-coherence',
            passed: httpEgressCount === 0 ? true : !uaLeak,
            ...(httpEgressCount === 0 ? { status: 'pending' } : {}),
            details: httpEgressCount === 0
                ? '尚无外网 HTTP 出站报文（浏览网页后自动对账 User-Agent）'
                : (uaLeak ? uaLeak.detail : `全部 ${httpEgressCount} 笔出站报文 User-Agent 严格匹配 ${preset.os} Gecko 且 0 漂移`),
            correlationId: uaLeak?.corrId || null
        },
        {
            name: 'wire-accept-language-coherence',
            passed: httpEgressCount === 0 ? true : !langLeak,
            ...(httpEgressCount === 0 ? { status: 'pending' } : {}),
            details: httpEgressCount === 0
                ? `尚无外网 HTTP 出站报文（浏览网页后自动对账 ${geoLocale.primaryLang}）`
                : (langLeak ? langLeak.detail : `全部出站 Accept-Language 与期望区域 (${geoLocale.primaryLang}) 一致`),
            correlationId: langLeak?.corrId || null
        },
        {
            name: 'wire-no-chromium-headers',
            passed: !chLeak,
            details: chLeak ? chLeak.detail : '0 Sec-CH-UA / X-Client-Data Chromium 请求头泄漏',
            correlationId: chLeak?.corrId || null
        },
        {
            name: 'wire-proxy-isolation-and-headers',
            passed: !proxyLeak,
            details: proxyLeak
                ? proxyLeak.detail
                : (proxyExpected ? `代理链路归因与 Socket 对端校验完整 (${proxiedRequests} 笔外网请求经代理) 且 0 X-Forwarded-For/Via 泄漏` : '0 透明代理头泄漏'),
            correlationId: proxyLeak?.corrId || null
        },
        {
            name: 'wire-url-timezone-locale-leak',
            passed: !urlTzLangLeak,
            details: urlTzLangLeak ? urlTzLangLeak.detail : `URL 查询参数与遥测载荷未检出跨时区 (${geoLocale.timezone}) / 跨语言泄漏`,
            correlationId: urlTzLangLeak?.corrId || null
        },
        {
            name: 'wire-security-and-antibot-challenges',
            passed: !challengeAnom,
            details: challengeAnom
                ? `检出风控挑战、断流或安全拦截: ${challengeAnom.type} (${challengeAnom.reason || challengeAnom.failureText || ''})`
                : '0 笔 403/429 风控挑战、验证码拦截或遥测断流',
            correlationId: challengeAnom?.correlationId || null
        }
    ];

    for (const chk of checks) {
        if (!chk.passed && httpEgressCount > 0 && chk.name !== 'wire-security-and-antibot-challenges') {
            const srcLeak = leakByCheckName[chk.name] || null;
            synthesizedAnomalies.push({
                severity: 'critical',
                type: `replay-audit:${chk.name}`,
                correlationId: chk.correlationId || null,
                actionStep: srcLeak?.actionStep || null,
                status: null,
                reason: chk.details,
                failureText: chk.details,
                url: srcLeak?.url || null
            });
        }
    }

    const passedCount = checks.filter((c) => c.passed).length;
    const score = Math.round((passedCount / checks.length) * 100);
    return {
        wireLeakAudit: {
            passed: checks.every((c) => c.passed),
            pending: httpEgressCount === 0,
            score,
            inspectedEgress: httpEgressCount,
            expected: {
                os: preset.os,
                primaryLang: geoLocale.primaryLang,
                timezone: geoLocale.timezone,
                proxyExpected
            },
            observed: {
                distinctUserAgents: [...distinctUas],
                distinctAcceptLanguages: [...distinctLangs],
                proxiedRequests,
                unproxiedRequests
            },
            checks
        },
        synthesizedAnomalies
    };
}

async function queryStudioTraffic(state, params = {}) {
    const profilesDir = getDefaultProfilesDirectory();
    const profileId = String(params.profileId || '').trim();
    if (!profileId) throw new RpcError(400, '请选择要审计回放的环境 ID');
    await flushLiveRecorderIfActive(profileId);

    const match = state.profiles.find((p) => p.id === profileId);
    const profileDir = resolveSafeProfilePath(profilesDir, profileId);
    const trafficDir = path.join(profileDir, 'traffic');
    const liveEntry = activeLocalProcesses.get(profileId);
    const hasLedgerOnDisk = Boolean(
        fs.lstatSync(path.join(trafficDir, 'traffic.ndjson'), { throwIfNoEntry: false })?.isFile()
        || fs.lstatSync(path.join(trafficDir, 'attribution-index.json'), { throwIfNoEntry: false })?.isFile()
    );

    if (!hasLedgerOnDisk) {
        return {
            profileId,
            serialNumber: match?.serial_number ?? null,
            profileName: match?.name || profileId,
            accountEmail: resolveProfileAttributionEmail(match) || '',
            recordingActive: isSessionActivelyRecording(liveEntry),
            recordingHaltedReason: getRecorderHaltedReason(liveEntry?.trafficRecorder) || null,
            captureLimits: null,
            archiveCount: countProfileTrafficArchives(profileDir),
            wireLeakAudit: null,
            integrity: null,
            cookies: [],
            antiBotTokenCount: 0,
            totals: { events: 0, egress: 0, ingress: 0, byType: {} },
            artifacts: {},
            byActionStep: {},
            byTriggerAction: {},
            byDomain: {},
            platformSignatures: { totalDetected: 0, byPlatform: {}, signatures: [] },
            neckoMozLog: null,
            anomalies: [],
            transactions: [],
            eventsCount: 0
        };
    }

    const baseOpts = {
        profilesDir,
        profile: profileId,
        step: params.step ? String(params.step).trim() : undefined,
        trigger: params.trigger ? String(params.trigger).trim() : undefined,
        domain: params.domain ? String(params.domain).trim() : undefined,
        status: params.status !== undefined && params.status !== '' ? String(params.status).trim() : undefined,
        platform: params.platform ? String(params.platform).trim() : undefined,
        recordBodies: true,
        trustedLocal: true,
        includeLocalPaths: true
    };

    const queryRes = queryProfileTraffic(baseOpts);
    const flattenedCookies = queryRes.cookieLineage && typeof queryRes.cookieLineage === 'object'
        ? Object.values(queryRes.cookieLineage).flatMap((entry) =>
            Array.isArray(entry?.instances) ? entry.instances : (entry ? [entry] : [])
        )
        : [];
    const antiBotTokenCount = flattenedCookies.filter((entry) => Boolean(entry?.isAntiBotToken)).length;

    const hasUiFilters = Boolean(baseOpts.step || baseOpts.trigger || baseOpts.domain || baseOpts.status || baseOpts.platform);
    const preset = findPreset(match?.persona_id);
    const linkedProxy = match?.proxy_id ? state.proxies.find((px) => px.id === match.proxy_id) : null;
    const ndjsonStat = fs.lstatSync(path.join(trafficDir, 'traffic.ndjson'), { throwIfNoEntry: false });
    const idxStat = fs.lstatSync(path.join(trafficDir, 'attribution-index.json'), { throwIfNoEntry: false });
    const auditCacheKey = JSON.stringify([
        profileId,
        ndjsonStat?.mtimeMs || 0,
        ndjsonStat?.size || 0,
        idxStat?.mtimeMs || 0,
        idxStat?.size || 0,
        preset.presetId,
        linkedProxy?.id || '',
        match?.timezone || '',
        match?.languages || []
    ]);

    let cachedAudit = studioTrafficAuditCache.get(auditCacheKey);
    if (!cachedAudit) {
        let integrity = null;
        try {
            integrity = queryProfileTraffic({
                profilesDir,
                profile: profileId,
                verifyIntegrity: true,
                trustedLocal: true,
                includeLocalPaths: true
            });
        } catch (err) {
            integrity = { valid: false, errors: [err?.message || String(err)] };
        }
        const unfilteredAnomalies = hasUiFilters
            ? (queryProfileTraffic({
                profilesDir,
                profile: profileId,
                anomaliesOnly: true,
                recordBodies: true,
                trustedLocal: true,
                includeLocalPaths: true
            })?.anomalies || [])
            : (queryRes.anomalies || []);
        const { wireLeakAudit, synthesizedAnomalies } = evaluateRecordedTrafficForLeaks(
            match || { id: profileId },
            preset,
            linkedProxy,
            trafficDir,
            unfilteredAnomalies
        );
        cachedAudit = { integrity, wireLeakAudit, synthesizedAnomalies };
        if (studioTrafficAuditCache.size >= 64) {
            const oldest = studioTrafficAuditCache.keys().next().value;
            if (oldest !== undefined) studioTrafficAuditCache.delete(oldest);
        }
        studioTrafficAuditCache.set(auditCacheKey, cachedAudit);
    }
    const { integrity, wireLeakAudit, synthesizedAnomalies } = cachedAudit;

    const filteredSynthesized = synthesizedAnomalies.filter((syn) => {
        if (baseOpts.domain && !String(syn.url || '').toLowerCase().includes(baseOpts.domain.toLowerCase())) return false;
        if (baseOpts.step && String(syn.actionStep || '') !== baseOpts.step) return false;
        if (baseOpts.status && baseOpts.status !== '0') return false;
        return true;
    });

    const captureLimits = readProfileCaptureLimits(trafficDir);
    const recordingHaltedReason = getRecorderHaltedReason(liveEntry?.trafficRecorder) || captureLimits?.stoppedReason || null;
    const mergedAnomalies = [...filteredSynthesized, ...(queryRes.anomalies || [])];
    const enrichedArtifacts = {
        ...(queryRes.artifacts || {}),
        sslKeyLogPath: queryRes.artifacts?.sslKeyLogPath || (integrity?.sslKeyLog?.exists ? '.native/sslkeylog.txt' : null),
        neckoMozLogPath: queryRes.artifacts?.neckoMozLogPath || (integrity?.neckoMozLog?.exists ? '.native/necko-pre-tls.moz_log' : null)
    };
    return {
        profileId,
        serialNumber: match?.serial_number ?? null,
        profileName: match?.name || profileId,
        accountEmail: resolveProfileAttributionEmail(match) || '',
        recordingActive: isSessionActivelyRecording(liveEntry),
        recordingHaltedReason,
        captureLimits,
        archiveCount: countProfileTrafficArchives(profileDir),
        wireLeakAudit,
        integrity,
        cookies: flattenedCookies,
        antiBotTokenCount,
        totals: queryRes.totals,
        artifacts: enrichedArtifacts,
        byActionStep: queryRes.byActionStep || {},
        byTriggerAction: queryRes.byTriggerAction || {},
        byDomain: queryRes.byDomain || {},
        platformSignatures: queryRes.platformSignatures || { totalDetected: 0, byPlatform: {}, signatures: [] },
        neckoMozLog: queryRes.neckoMozLog || null,
        anomalies: mergedAnomalies,
        transactions: queryRes.transactions || [],
        eventsCount: queryRes.eventsCount ?? 0
    };
}

async function reconstructStudioWireDump(params = {}) {
    const profilesDir = getDefaultProfilesDirectory();
    const profileId = String(params.profileId || '').trim();
    const correlationId = String(params.correlationId || '').trim();
    if (!profileId || !correlationId) {
        throw new RpcError(400, '需要提供 profileId 与 correlationId 以重建 Pre-TLS Wire 报文回放');
    }
    await flushLiveRecorderIfActive(profileId);
    return queryProfileTraffic({
        profilesDir,
        profile: profileId,
        correlation: correlationId,
        recordBodies: true,
        trustedLocal: true,
        includeLocalPaths: true
    });
}

async function exportStudioTrafficHar(params = {}) {
    const profilesDir = getDefaultProfilesDirectory();
    const profileId = String(params.profileId || '').trim();
    if (!profileId) throw new RpcError(400, '需要提供 profileId');
    await flushLiveRecorderIfActive(profileId);
    const profileDir = resolveSafeProfilePath(profilesDir, profileId);
    const exportDir = path.join(profileDir, 'har-exports');
    ensurePrivateDirectory(exportDir, { requireOwner: true });
    const outPath = path.join(exportDir, `replay-export-${Date.now()}.har`);
    const res = queryProfileTraffic({
        profilesDir,
        profile: profileId,
        domain: params.domain ? String(params.domain).trim() : undefined,
        status: params.status !== undefined && params.status !== '' ? String(params.status).trim() : undefined,
        exportHar: outPath,
        recordBodies: true,
        trustedLocal: true,
        includeLocalPaths: true
    });
    try {
        const files = fs.readdirSync(exportDir)
            .filter((f) => f.endsWith('.har'))
            .sort();
        while (files.length > 3) {
            const oldest = files.shift();
            if (oldest) fs.rmSync(path.join(exportDir, oldest), { force: true });
        }
    } catch {}
    return {
        mode: res?.mode || 'export-har',
        profileId,
        harPath: res?.harPath || outPath,
        outputPath: res?.outputPath || outPath,
        entryCount: res?.entryCount ?? 0,
        pageCount: res?.pageCount ?? 0,
        bytes: res?.bytes ?? 0
    };
}

const trafficSummaryTailCache = new Map();
const TRAFFIC_SUMMARY_TAIL_BYTES = 256 * 1024;

function readTrafficTailSnapshot(profileId, profileDir) {
    const trafficDir = path.join(profileDir, 'traffic');
    const trafficFile = path.join(trafficDir, 'traffic.ndjson');
    const st = fs.lstatSync(trafficFile, { throwIfNoEntry: false });
    if (!st || !st.isFile() || st.isSymbolicLink()) return null;

    const cached = trafficSummaryTailCache.get(trafficFile);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
        return cached;
    }

    let indexedBytes = st.size;
    let indexedEvents = 0;
    try {
        const idxPath = path.join(trafficDir, 'attribution-index.json');
        const idxStat = fs.lstatSync(idxPath, { throwIfNoEntry: false });
        if (idxStat?.isFile() && !idxStat.isSymbolicLink()) {
            const idx = JSON.parse(readPrivateFile(idxPath, 'utf8'));
            if (Number.isFinite(idx?.captureLimits?.bytes)) {
                indexedBytes = Math.max(st.size, Number(idx.captureLimits.bytes));
            }
            if (Number.isFinite(idx?.integrity?.eventCount)) {
                indexedEvents = Number(idx.integrity.eventCount);
            }
        }
    } catch {}

    const readLen = Math.min(st.size, TRAFFIC_SUMMARY_TAIL_BYTES);
    const offset = Math.max(0, st.size - readLen);
    const tailEvents = [];
    let fd = null;
    try {
        const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
        fd = fs.openSync(trafficFile, flags);
        const buf = Buffer.allocUnsafe(readLen);
        const bytesRead = fs.readSync(fd, buf, 0, readLen, offset);
        const rawSlice = buf.subarray(0, bytesRead).toString('utf8');
        const rawLines = rawSlice.split(/\r?\n/);
        // Drop potentially partial leading line when reading from a non-zero byte offset
        if (offset > 0 && rawLines.length > 0) {
            rawLines.shift();
        }
        const candidateLines = rawLines.filter(Boolean).slice(-200);
        for (const line of candidateLines) {
            try {
                const ev = JSON.parse(line);
                const bytes = Number(
                    ev.bodySize ?? ev.encodedDataLength ?? ev.bodyBytes ?? ev.responseBytes ?? ev.requestBytes ?? ev.size ?? 0
                );
                tailEvents.push({
                    profileId,
                    timestamp: ev.timestamp || ev.ts || new Date().toISOString(),
                    type: ev.type || ev.eventType || 'http',
                    method: ev.method || 'GET',
                    status: ev.status ?? ev.statusCode ?? null,
                    host: ev.host || ev.hostname || (ev.url ? safeHost(ev.url) : '—'),
                    step: ev.attribution?.actionStep || ev.actionStep || ev.step || ev.registrationStep || 'browse',
                    bytes
                });
            } catch {}
        }
    } catch {
        return null;
    } finally {
        if (fd !== null) {
            try { fs.closeSync(fd); } catch {}
        }
    }

    const snap = {
        mtimeMs: st.mtimeMs,
        size: st.size,
        totalBytes: indexedBytes,
        totalEvents: Math.max(indexedEvents, tailEvents.length),
        tailEvents
    };
    trafficSummaryTailCache.set(trafficFile, snap);
    return snap;
}

function collectTrafficSummary() {
    const profilesDir = getDefaultProfilesDirectory();
    const events = [];
    let totalBytes = 0;
    let totalEvents = 0;
    let profileCaptures = 0;

    try {
        const entries = fs.readdirSync(profilesDir, { withFileTypes: true });
        for (const entry of entries) {
            if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
            const snap = readTrafficTailSnapshot(entry.name, path.join(profilesDir, entry.name));
            if (!snap) continue;
            profileCaptures++;
            totalBytes += snap.totalBytes;
            totalEvents += snap.totalEvents;
            events.push(...snap.tailEvents);
        }
    } catch {
        // profilesDir absent
    }

    events.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));

    // Build 16 sparkline buckets (Donut-style bandwidth/activity mini chart)
    const now = Date.now();
    const bucketCount = 16;
    const buckets = Array.from({ length: bucketCount }, (_, i) => ({
        time: now - (bucketCount - 1 - i) * 60_000,
        bandwidth: 0,
        requests: 0
    }));

    for (const ev of events) {
        const ts = Date.parse(ev.timestamp);
        if (!Number.isFinite(ts)) continue;
        const minsAgo = Math.floor((now - ts) / 60_000);
        const idx = bucketCount - 1 - minsAgo;
        if (idx >= 0 && idx < bucketCount) {
            buckets[idx].bandwidth += Math.max(1, ev.bytes || 256);
            buckets[idx].requests += 1;
        }
    }

    return {
        profilesDir,
        profileCaptures,
        totalEvents,
        totalBytes,
        buckets,
        recentEvents: events.slice(0, 80)
    };
}

function safeHost(rawUrl) {
    try {
        return new URL(rawUrl).host;
    } catch {
        return String(rawUrl).slice(0, 64);
    }
}

function readResultsHistory() {
    const dir = getStateDirectory();
    let results = [];
    let summary = null;
    try {
        const raw = readPrivateFile(path.join(dir, 'results.json'), 'utf8', { requireOwner: true });
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) results = parsed.slice(-100).reverse();
    } catch {
        // results.json absent
    }
    try {
        const raw = readPrivateFile(path.join(dir, 'summary.json'), 'utf8', { requireOwner: true });
        summary = JSON.parse(raw);
    } catch {
        // summary.json absent
    }
    return { stateDir: dir, results, summary };
}

const BOOLEAN_EDITABLE_ENV_KEYS = new Set([
    'CAMOUFOX_HEADLESS',
    'CAMOUFOX_HUMANIZE',
    'CAMOUFOX_GEOIP',
    'CAMOUFOX_CANVAS_NOISE',
    'CAMOUFOX_ALLOW_DIRECT',
    'CAMOUFOX_AUDIT_ON_START',
    'CAMOUFOX_RECORD_TRAFFIC',
    'CAMOUFOX_RECORD_BODIES',
    'CAMOUFOX_RECORD_WIRE_LOG',
    'CAMOUFOX_SSLKEYLOG',
    'CAMOUFOX_NECKO_MOZ_LOG',
    'CAMOUFOX_RECORD_HAR'
]);
const POSITIVE_INT_EDITABLE_ENV_KEYS = new Set([
    'ACCOUNTS_COUNT',
    'THREADS_COUNT',
    'CAMOUFOX_TRAFFIC_MAX_BODY_BYTES'
]);

function stripInlineEnvValue(rawVal) {
    const trimmed = String(rawVal ?? '').trim();
    if (!trimmed) return '';
    if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
        return trimmed.slice(1, -1);
    }
    const commentIdx = trimmed.search(/\s+#/);
    return (commentIdx >= 0 ? trimmed.slice(0, commentIdx) : trimmed).trim();
}

function readEditableEnv() {
    const file = envFilePath();
    const values = {};
    let exists = false;
    try {
        const raw = readPrivateFile(file, 'utf8', { requireOwner: true });
        exists = true;
        for (const line of raw.split(/\r?\n/)) {
            const m = line.match(/^\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
            if (!m) continue;
            const key = m[1];
            if (EDITABLE_ENV_KEYS.includes(key)) {
                values[key] = stripInlineEnvValue(m[2]);
            }
        }
    } catch {
        // .env absent yet
    }
    return { path: file, exists, keys: EDITABLE_ENV_KEYS, values };
}

function normalizeEditableEnvValue(key, rawValue) {
    const val = String(rawValue ?? '').replace(/[\r\n]/g, '').trim();
    if (val === '') return '';
    if (BOOLEAN_EDITABLE_ENV_KEYS.has(key)) {
        const lower = val.toLowerCase();
        if (lower === 'true' || lower === '1' || lower === 'yes') return 'true';
        if (lower === 'false' || lower === '0' || lower === 'no') return 'false';
        throw new RpcError(400, `环境变量 ${key} 仅支持 true 或 false（当前输入: "${val}"）`);
    }
    if (POSITIVE_INT_EDITABLE_ENV_KEYS.has(key)) {
        if (!/^[0-9]+$/.test(val) || Number(val) < 1 || !Number.isSafeInteger(Number(val))) {
            throw new RpcError(400, `环境变量 ${key} 必须为大于等于 1 的正整数（当前输入: "${val}"）`);
        }
        return String(Number(val));
    }
    return val;
}

function writeEditableEnv(updates) {
    const file = envFilePath();
    const normalizedUpdates = {};
    for (const key of EDITABLE_ENV_KEYS) {
        if (Object.prototype.hasOwnProperty.call(updates, key)) {
            normalizedUpdates[key] = normalizeEditableEnvValue(key, updates[key]);
        }
    }
    const existingLines = [];
    const seen = new Set();
    try {
        const raw = readPrivateFile(file, 'utf8', { requireOwner: true });
        for (const line of raw.split(/\r?\n/)) {
            const m = line.match(/^\s*(?:export\s+)?([A-Z0-9_]+)\s*=/);
            if (m && EDITABLE_ENV_KEYS.includes(m[1]) && Object.prototype.hasOwnProperty.call(normalizedUpdates, m[1])) {
                if (!seen.has(m[1])) {
                    const val = normalizedUpdates[m[1]];
                    if (val !== '') existingLines.push(`${m[1]}=${val}`);
                    seen.add(m[1]);
                }
            } else {
                existingLines.push(line);
            }
        }
    } catch {
        existingLines.push('# Managed by Camoufox Studio UI');
    }
    for (const key of EDITABLE_ENV_KEYS) {
        if (seen.has(key) || !Object.prototype.hasOwnProperty.call(normalizedUpdates, key)) continue;
        const val = normalizedUpdates[key];
        if (val !== '') existingLines.push(`${key}=${val}`);
    }
    writePrivateFile(file, existingLines.join('\n').replace(/\n+$/, '') + '\n', { requireOwner: true });
    return readEditableEnv();
}

async function auditAdsPowerDirectory(cacheDir) {
    if (!cacheDir || typeof cacheDir !== 'string' || !cacheDir.trim()) {
        throw new RpcError(400, 'Please provide an AdsPower cache directory path.');
    }
    const { auditAdsPowerProfileDir } = await import('../scripts/audit-adspower-profiles.js');
    const resolved = path.resolve(cacheDir.trim());
    let entries;
    try {
        entries = listCaptureDirectory(resolved).filter((e) => e.isDirectory());
    } catch (error) {
        const hint = error?.code === 'ELOOP'
            ? ' (path contains a symlink; please pass the canonical real path)'
            : '';
        throw new RpcError(400, `Cannot read AdsPower cache directory: ${error.message}${hint}`);
    }
    const audited = [];
    for (const entry of entries) {
        const report = auditAdsPowerProfileDir(path.join(resolved, entry.name));
        if (report) audited.push(report);
    }
    return {
        cacheDir: resolved,
        totalScanned: entries.length,
        totalDecoded: audited.length,
        passedCount: audited.filter((r) => r.passed).length,
        failedCount: audited.filter((r) => r.status === 'failed').length,
        profiles: audited
    };
}

// ---------------------------------------------------------------------------
// RPC Dispatcher (Fury desktop contract + Camoufox Suite Lab extensions)
// ---------------------------------------------------------------------------

const RPC_METHODS_NEEDING_ACTIVE_SET = new Set([
    'profiles',
    'trash',
    'delete_profile',
    'reseed_profile',
    'launch',
    'launch_many',
    'stop',
    'stop_many',
    'suite_overview',
    'suite_traffic_profiles',
    'suite_traffic_rotate',
    'suite_hot_reload'
]);

let cachedCanonicalStateDir = null;
let cachedCanonicalProfilesDir = null;

const ALLOWED_UI_PREF_KEYS = new Set([
    'language',
    'theme',
    'when',
    'sort',
    'update_auto',
    'update_dismissed',
    'server_update_dismissed',
    'workspace_mode'
]);

const CLIENT_EDITION_ALLOWED_RPC_METHODS = new Set([
    'shell_state',
    'check_update',
    'install_update',
    'update_progress',
    'telemetry_report',
    'get_ui_prefs',
    'set_ui_prefs',
    'cloud_get_config',
    'cloud_save_config',
    'cloud_probe',
    'cloud_knock',
    'cloud_local_status',
    'cloud_local_set_prefs',
    'cloud_local_launch',
    'cloud_local_stop',
    'cloud_local_sync_now',
    'cloud_local_retry_pending',
    'cloud_local_release_lease',
    'translate_profile_page',
    'profile.verifyAccount'
]);

const staleCloudProxyCookies = new Set();

// ---- Admin Edition Startup Login Gate (Cloud RBAC, 7-day sliding HMAC-bound session) ----
const ADMIN_GATE_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const ADMIN_GATE_REVERIFY_INTERVAL_MS = 5 * 60 * 1000;
const ADMIN_GATE_MAX_FAILURES = 5;
const ADMIN_GATE_LOCKOUT_MS = 30_000;

const ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS = new Set([
    'shell_state',
    'get_ui_prefs',
    'set_ui_prefs',
    'admin_gate_status',
    'admin_gate_login',
    'admin_gate_lock',
    'admin_gate_logout',
    'cloud_get_config',
    'cloud_probe',
    'cloud_knock',
    'cloud_local_status',
    'cloud_local_set_prefs',
    'cloud_local_launch',
    'cloud_local_stop',
    'cloud_local_sync_now',
    'cloud_local_retry_pending',
    'cloud_local_release_lease',
    'check_update',
    'install_update',
    'update_progress',
    'telemetry_report',
    'translate_profile_page',
    'profile.verifyAccount'
]);

const adminGateRuntime = {
    failedAttempts: 0,
    lockoutUntil: 0,
    lastReverifiedAt: 0,
    reverifyInFlight: null
};

function isAdminGateEnabled() {
    if (CLOUD_MODE || IS_CLIENT_EDITION) return false;
    if (process.env.CAMOUFOX_ADMIN_GATE_ENFORCE === '1') return true;
    if (process.env.NODE_ENV === 'test') return false;
    return true;
}

function isAdminRole(role) {
    const r = String(role || '').trim().toLowerCase();
    return r === 'admin' || r === 'owner';
}

function resolveTrustedAdminGateCloudConfig(state) {
    return normalizeCloudConfig(state?.cloudConfig || {});
}

function normalizeUserServerInput(rawInput) {
    const trimmed = String(rawInput || '').trim();
    if (!trimmed) return { serverUrl: '', knockToken: '' };
    const decoded = decodeKnockToken(trimmed);
    if (decoded?.url) {
        return { serverUrl: decoded.url.replace(/\/+$/, ''), knockToken: trimmed };
    }
    let candidate = trimmed.replace(/\/+$/, '');
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
        candidate = `https://${candidate}`;
    }
    let parsed;
    try {
        parsed = new URL(candidate);
    } catch {
        throw new RpcError(400, '服务器地址格式无效，请输入有效的 https://host:port 或敲门 Token。', 'invalid_server_url');
    }
    if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || !parsed.hostname) {
        throw new RpcError(400, '服务器地址仅支持 http:// 或 https:// 协议。', 'invalid_server_url');
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        throw new RpcError(400, '服务器地址不应包含凭据或查询参数。', 'invalid_server_url');
    }
    const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '');
    return { serverUrl: `${parsed.origin}${cleanPath}`, knockToken: '' };
}

function resolveAdminGateLoginCloudConfig(state, params = {}) {
    const existing = resolveTrustedAdminGateCloudConfig(state);
    const rawServerInput = typeof params?.serverUrl === 'string' ? params.serverUrl.trim() : '';
    const rawKnockInput = typeof params?.knockToken === 'string' ? params.knockToken.trim() : '';

    if (!rawServerInput && !rawKnockInput) {
        return { cfg: existing, userSpecified: false };
    }

    const fromServer = rawServerInput ? normalizeUserServerInput(rawServerInput) : { serverUrl: '', knockToken: '' };
    const decodedKnock = rawKnockInput ? decodeKnockToken(rawKnockInput) : null;
    if (rawKnockInput && !decodedKnock) {
        throw new RpcError(400, '敲门 Token 格式无效，请核对后重试。', 'invalid_knock_token');
    }

    const effectiveServerUrl = fromServer.serverUrl || (decodedKnock?.url ? decodedKnock.url.replace(/\/+$/, '') : existing.serverUrl);
    if (!effectiveServerUrl) {
        throw new RpcError(400, '请输入云端服务器地址。', 'invalid_server_url');
    }
    const effectiveKnockToken = rawKnockInput || fromServer.knockToken || '';
    const sameAsExisting = existing.serverUrl && existing.serverUrl.toLowerCase() === effectiveServerUrl.toLowerCase();

    const mergedRaw = {
        ...existing,
        serverUrl: effectiveServerUrl,
        serverUrlUserSet: true
    };
    if (effectiveKnockToken) {
        mergedRaw.knockToken = effectiveKnockToken;
    } else if (!sameAsExisting) {
        // Switching to a different server without providing a knock token:
        // let normalizeCloudConfig use default only if it matches bundled default, else empty.
        delete mergedRaw.knockToken;
    }
    if (!sameAsExisting) {
        // Switching to a different server: clear previous host's TLS pin so self-signed gateways
        // (e.g. vpn1) do not fail with tp5's pinned fingerprint.
        delete mergedRaw.tlsFingerprintSha256;
    }

    return {
        cfg: normalizeCloudConfig(mergedRaw),
        userSpecified: true
    };
}

function computeAdminGateSessionMac(apiKey, session) {
    const secret = String(apiKey || '').trim();
    if (!secret || !session || typeof session !== 'object') return '';
    const cookieDigest = crypto
        .createHash('sha256')
        .update(String(session.cookie || ''))
        .digest('hex');
    const payload = [
        'admin-gate:v1',
        String(session.username || ''),
        String(session.role || ''),
        String(session.serverUrl || ''),
        String(session.unlockedAt || 0),
        String(session.expiresAt || 0),
        cookieDigest
    ].join('|');
    return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

function timingSafeHexEqual(a, b) {
    const sa = String(a || '').trim();
    const sb = String(b || '').trim();
    if (!sa || !sb || sa.length !== sb.length) return false;
    try {
        return crypto.timingSafeEqual(Buffer.from(sa, 'utf8'), Buffer.from(sb, 'utf8'));
    } catch {
        return false;
    }
}

function clearAdminGateSession(state, { persist = true } = {}) {
    const prev = state?.adminGateSession || null;
    if (prev?.cookie && prev?.serverUrl) {
        staleCloudProxyCookies.add(prev.cookie);
        if (getCloudSyncSessionCookie(prev.serverUrl) === prev.cookie) {
            setCloudSyncSessionCookie(prev.serverUrl, '');
        }
    }
    if (state && 'adminGateSession' in state) {
        state.adminGateSession = null;
        if (persist) {
            try { saveState(state); } catch {}
        }
    }
    adminGateRuntime.lastReverifiedAt = 0;
}

function getValidAdminGateSession(state, { now = Date.now(), hydrateCookie = true } = {}) {
    if (!state || typeof state !== 'object') return null;
    const session = state.adminGateSession;
    if (!session || typeof session !== 'object') return null;
    const trustedCfg = resolveTrustedAdminGateCloudConfig(state);
    const username = String(session.username || '').trim();
    const role = String(session.role || '').trim().toLowerCase();
    const serverUrl = String(session.serverUrl || '').trim().replace(/\/+$/, '');
    const cookie = String(session.cookie || '').trim();
    const unlockedAt = Number(session.unlockedAt);
    const expiresAt = Number(session.expiresAt);
    if (
        !username ||
        !isAdminRole(role) ||
        !cookie ||
        !serverUrl ||
        (trustedCfg.serverUrl && serverUrl !== trustedCfg.serverUrl) ||
        !Number.isFinite(unlockedAt) ||
        !Number.isFinite(expiresAt) ||
        now >= expiresAt ||
        staleCloudProxyCookies.has(cookie)
    ) {
        clearAdminGateSession(state, { persist: true });
        return null;
    }
    const expectedMac = computeAdminGateSessionMac(state.apiKey, session);
    if (!timingSafeHexEqual(session.mac, expectedMac)) {
        clearAdminGateSession(state, { persist: true });
        return null;
    }
    if (hydrateCookie && !getCloudSyncSessionCookie(serverUrl)) {
        setCloudSyncSessionCookie(serverUrl, cookie);
    }
    return {
        username,
        role,
        serverUrl,
        cookie,
        unlockedAt,
        expiresAt
    };
}

function getAdminGateStatusSnapshot(state, { now = Date.now() } = {}) {
    const required = isAdminGateEnabled();
    const trustedCfg = resolveTrustedAdminGateCloudConfig(state);
    const userConfigured = Boolean(state?.cloudConfig?.serverUrlUserSet);
    const parsedKnock = decodeKnockToken(trustedCfg.knockToken);
    const session = required ? getValidAdminGateSession(state, { now }) : null;
    const lockoutRemainingMs = adminGateRuntime.lockoutUntil > now
        ? Math.max(0, adminGateRuntime.lockoutUntil - now)
        : 0;
    return {
        required,
        unlocked: required ? Boolean(session) : true,
        username: session?.username || null,
        role: session?.role || null,
        serverUrl: userConfigured ? (trustedCfg.serverUrl || null) : null,
        lastUsername: trustedCfg.lastUsername || session?.username || null,
        unlockedAt: session?.unlockedAt || null,
        expiresAt: session?.expiresAt || null,
        hasKnockToken: userConfigured ? Boolean(parsedKnock) : false,
        lockoutRemainingMs
    };
}

async function reverifyAdminGateSessionOnline(state, { force = false } = {}) {
    if (!isAdminGateEnabled()) return { checked: false, valid: true };
    const session = getValidAdminGateSession(state);
    if (!session) return { checked: false, valid: false };
    const now = Date.now();
    if (!force && now - adminGateRuntime.lastReverifiedAt < ADMIN_GATE_REVERIFY_INTERVAL_MS) {
        return { checked: false, valid: true };
    }
    if (adminGateRuntime.reverifyInFlight) {
        return adminGateRuntime.reverifyInFlight;
    }
    const trustedCfg = resolveTrustedAdminGateCloudConfig(state);
    adminGateRuntime.reverifyInFlight = (async () => {
        try {
            const meRes = await requestCloudSyncGatewayJson(trustedCfg, {
                path: '/api/auth/me',
                method: 'GET',
                cookie: session.cookie,
                timeoutMs: 6_000
            });
            adminGateRuntime.lastReverifiedAt = Date.now();
            if (meRes.status === 401 || meRes.status === 403) {
                clearAdminGateSession(state, { persist: true });
                return { checked: true, valid: false, revoked: true };
            }
            if (meRes.status === 200) {
                const isAdminNow = Boolean(meRes.json?.isAdmin) && isAdminRole(meRes.json?.user?.role);
                if (!isAdminNow) {
                    clearAdminGateSession(state, { persist: true });
                    return { checked: true, valid: false, revoked: true };
                }
                // Sliding renewal: refresh 7-day HMAC-bound local session whenever gateway confirms active admin session
                const renewedAt = Date.now();
                const nextExpiresAt = renewedAt + ADMIN_GATE_SESSION_TTL_MS;
                const renewedCookie = meRes.setCookie
                    ? String(meRes.setCookie).split(';')[0].trim() || session.cookie
                    : session.cookie;
                const nextSession = {
                    username: String(meRes.json?.user?.username || session.username).trim(),
                    role: String(meRes.json?.user?.role || session.role).trim().toLowerCase(),
                    serverUrl: session.serverUrl,
                    cookie: renewedCookie,
                    unlockedAt: session.unlockedAt,
                    expiresAt: nextExpiresAt
                };
                nextSession.mac = computeAdminGateSessionMac(state.apiKey, nextSession);
                state.adminGateSession = nextSession;
                setCloudSyncSessionCookie(session.serverUrl, renewedCookie);
                saveState(state);
                return { checked: true, valid: true, renewed: true, expiresAt: nextExpiresAt };
            }
            return { checked: true, valid: true, status: meRes.status };
        } catch {
            // Transient offline/network error within valid 24h HMAC-signed window: keep unlocked
            adminGateRuntime.lastReverifiedAt = Date.now();
            return { checked: true, valid: true, offline: true };
        } finally {
            adminGateRuntime.reverifyInFlight = null;
        }
    })();
    return adminGateRuntime.reverifyInFlight;
}

function resetAdminGateRateLimitForTests() {
    adminGateRuntime.failedAttempts = 0;
    adminGateRuntime.lockoutUntil = 0;
    adminGateRuntime.lastReverifiedAt = 0;
    adminGateRuntime.reverifyInFlight = null;
}

async function handleRpc(method, params = {}) {
    if (IS_CLIENT_EDITION && !CLIENT_EDITION_ALLOWED_RPC_METHODS.has(method)) {
        throw new RpcError(403, `客户端版本不支持管理员本地 RPC: ${method}`, 'client_edition_rpc_forbidden');
    }
    const state = loadState();
    const adminGateRequired = isAdminGateEnabled();
    const adminGateSession = adminGateRequired ? getValidAdminGateSession(state) : null;
    if (adminGateRequired && !adminGateSession && !ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS.has(method)) {
        throw new RpcError(401, '请先使用管理员账号登录解锁管理端。', 'admin_gate_locked');
    }
    if (adminGateRequired && adminGateSession && method === 'shell_state') {
        void reverifyAdminGateSessionOnline(state).catch(() => {});
    }
    if (!cachedCanonicalStateDir) cachedCanonicalStateDir = ensureStateDirectory();
    if (!cachedCanonicalProfilesDir) cachedCanonicalProfilesDir = getDefaultProfilesDirectory();
    const stateDir = cachedCanonicalStateDir;
    const profilesDir = cachedCanonicalProfilesDir;
    if (RPC_METHODS_NEEDING_ACTIVE_SET.has(method)) {
        await refreshRunningProfilePidsAsync(false);
    }
    const activeSet = RPC_METHODS_NEEDING_ACTIVE_SET.has(method) ? getAllActiveProfileIds() : new Set();

    switch (method) {
        // ---- Shell & status ------------------------------------------------
        case 'shell_state': {
            const gateSnap = getAdminGateStatusSnapshot(state);
            return {
                server_url: IS_CLIENT_EDITION ? (normalizeCloudConfig(state.cloudConfig || {}).serverUrl || null) : null,
                machine_name: os.hostname(),
                signed_in: false,
                native: true,
                mode: 'local',
                edition: EFFECTIVE_EDITION,
                local_runner_ready: !CLOUD_MODE,
                agent_ready: true,
                core_ready: true,
                core_problem: null,
                core_outdated: null,
                core_stale: null,
                log_file: path.join(stateDir, 'logs'),
                core_download: null,
                remember_org_key: false,
                version: IS_CLIENT_EDITION ? `${STUDIO_VERSION} (Camoufox Cloud Client)` : `${STUDIO_VERSION} (Camoufox Studio HTTP)`,
                org_key_ready: false,
                last_email: null,
                last_server: IS_CLIENT_EDITION ? (normalizeCloudConfig(state.cloudConfig || {}).serverUrl || null) : null,
                awaiting_key: false,
                admin_gate_required: gateSnap.required,
                admin_gate_unlocked: gateSnap.unlocked,
                admin_gate_user: gateSnap.unlocked && gateSnap.username
                    ? { username: gateSnap.username, role: gateSnap.role, expires_at: gateSnap.expiresAt }
                    : null,
                admin_gate_server_url: gateSnap.serverUrl,
                admin_gate_last_username: gateSnap.lastUsername
            };
        }

        case 'admin_gate_status': {
            if (params?.verifyOnline === true) {
                await reverifyAdminGateSessionOnline(state, { force: true });
            }
            return getAdminGateStatusSnapshot(state);
        }

        case 'admin_gate_login': {
            if (CLOUD_MODE || IS_CLIENT_EDITION) {
                throw new RpcError(403, '仅桌面管理端支持管理员解锁登录。', 'admin_gate_unsupported');
            }
            const now = Date.now();
            if (adminGateRuntime.lockoutUntil > now) {
                const waitSec = Math.max(1, Math.ceil((adminGateRuntime.lockoutUntil - now) / 1000));
                throw new RpcError(429, `密码错误次数过多，请 ${waitSec} 秒后重试。`, 'admin_gate_rate_limited');
            }
            const username = String(params?.username || '').trim();
            const password = String(params?.password || '');
            if (!username || !password) {
                throw new RpcError(400, '请输入管理员账号和密码。', 'missing_credentials');
            }
            const { cfg, userSpecified } = resolveAdminGateLoginCloudConfig(state, params);
            if (!cfg.serverUrl) {
                throw new RpcError(503, '未配置云端认证服务器地址，请先输入服务器地址。', 'admin_gate_server_unconfigured');
            }
            if (userSpecified) {
                // Remember the user's entered server address immediately so switching nodes (e.g. tp5 / vpn1) persists
                state.cloudConfig = cfg;
                saveState(state);
            }
            const parsedKnock = decodeKnockToken(cfg.knockToken);
            const tryKnock = async () => {
                if (!parsedKnock) return false;
                try {
                    await sendCloudKnockSequence({
                        host: parsedKnock.host,
                        ports: parsedKnock.ports,
                        secret: parsedKnock.secret,
                        delayMs: 90
                    });
                    cfg.lastKnockedAt = new Date().toISOString();
                    await new Promise((r) => setTimeout(r, 180));
                    return true;
                } catch {
                    return false;
                }
            };
            // Proactively knock if a knock token exists and we haven't knocked in the last 3 minutes
            const lastKnockTs = cfg.lastKnockedAt ? Date.parse(cfg.lastKnockedAt) : 0;
            if (parsedKnock && (!Number.isFinite(lastKnockTs) || now - lastKnockTs > 180_000)) {
                await tryKnock();
            }
            const doLoginRequest = () => requestCloudSyncGatewayJson(cfg, {
                path: '/api/auth/login',
                method: 'POST',
                body: { username, password },
                timeoutMs: 12_000
            });
            let loginRes;
            try {
                loginRes = await doLoginRequest();
            } catch (firstErr) {
                if (parsedKnock && await tryKnock()) {
                    try {
                        loginRes = await doLoginRequest();
                    } catch (retryErr) {
                        throw new RpcError(
                            502,
                            `无法连接云端认证服务器（${cfg.serverUrl}）：${retryErr?.message || retryErr}`,
                            'admin_gate_network_error'
                        );
                    }
                } else {
                    throw new RpcError(
                        502,
                        `无法连接云端认证服务器（${cfg.serverUrl}）：${firstErr?.message || firstErr}`,
                        'admin_gate_network_error'
                    );
                }
            }
            if (loginRes.status !== 200) {
                adminGateRuntime.failedAttempts += 1;
                if (adminGateRuntime.failedAttempts >= ADMIN_GATE_MAX_FAILURES) {
                    adminGateRuntime.lockoutUntil = Date.now() + ADMIN_GATE_LOCKOUT_MS;
                    adminGateRuntime.failedAttempts = 0;
                }
                const errMsg = loginRes.status === 401
                    ? '管理员账号或密码错误。'
                    : (loginRes.json?.error || `云端管理员登录失败 (HTTP ${loginRes.status})`);
                throw new RpcError(loginRes.status || 401, errMsg, 'admin_gate_login_failed');
            }
            const cookiePair = extractCloudSessionCookieFromHeaders(loginRes.headers);
            if (!cookiePair) {
                throw new RpcError(502, '云端认证响应缺少有效会话 Cookie。', 'admin_gate_missing_cookie');
            }
            const meRes = await requestCloudSyncGatewayJson(cfg, {
                path: '/api/auth/me',
                method: 'GET',
                cookie: cookiePair,
                timeoutMs: 10_000
            });
            if (meRes.status !== 200 || !meRes.json?.user) {
                throw new RpcError(
                    meRes.status || 401,
                    meRes.json?.error || '无法验证云端管理员角色。',
                    'admin_gate_me_failed'
                );
            }
            const resolvedRole = String(meRes.json.user.role || 'member').trim().toLowerCase();
            const isAdmin = Boolean(meRes.json.isAdmin) && isAdminRole(resolvedRole);
            const allowUserMode = params?.allowUserMode === true;
            const resolvedUsername = String(meRes.json.user.username || username).trim();
            if (!isAdmin) {
                if (allowUserMode) {
                    // Valid non-admin cloud account: keep Admin Gate strictly locked,
                    // store cloud session cookie for User Mode (Cloud Console + local sync),
                    // and instruct the UI to open User Workspace directly.
                    clearAdminGateSession(state, { persist: false });
                    cfg.lastUsername = resolvedUsername;
                    state.cloudConfig = cfg;
                    staleCloudProxyCookies.delete(cookiePair);
                    setCloudSyncSessionCookie(cfg.serverUrl, cookiePair);
                    if (_localCloudSync) {
                        try { _localCloudSync.notifyAuthCookieUpdated(cfg.serverUrl, cookiePair); } catch {}
                    }
                    saveState(state);
                    adminGateRuntime.failedAttempts = 0;
                    adminGateRuntime.lockoutUntil = 0;
                    return {
                        ok: true,
                        unlocked: false,
                        userSessionActive: true,
                        workspaceMode: 'user',
                        username: resolvedUsername,
                        role: resolvedRole,
                        serverUrl: cfg.serverUrl,
                        unlockedAt: null,
                        expiresAt: null,
                        _setCloudCookie: cookiePair
                    };
                }
                // Immediately revoke non-admin session on gateway & count as failed admin attempt
                void requestCloudSyncGatewayJson(cfg, {
                    path: '/api/auth/logout',
                    method: 'POST',
                    cookie: cookiePair,
                    timeoutMs: 4_000
                }).catch(() => {});
                adminGateRuntime.failedAttempts += 1;
                if (adminGateRuntime.failedAttempts >= ADMIN_GATE_MAX_FAILURES) {
                    adminGateRuntime.lockoutUntil = Date.now() + ADMIN_GATE_LOCKOUT_MS;
                    adminGateRuntime.failedAttempts = 0;
                }
                throw new RpcError(
                    403,
                    `该账号不是管理员（当前角色：${resolvedRole}），仅管理员可打开管理端。`,
                    'admin_role_required'
                );
            }
            const unlockedAt = Date.now();
            const expiresAt = unlockedAt + ADMIN_GATE_SESSION_TTL_MS;
            const sessionRecord = {
                username: resolvedUsername,
                role: resolvedRole,
                serverUrl: cfg.serverUrl,
                cookie: cookiePair,
                unlockedAt,
                expiresAt
            };
            sessionRecord.mac = computeAdminGateSessionMac(state.apiKey, sessionRecord);
            state.adminGateSession = sessionRecord;
            cfg.lastUsername = resolvedUsername;
            state.cloudConfig = cfg;
            staleCloudProxyCookies.delete(cookiePair);
            setCloudSyncSessionCookie(cfg.serverUrl, cookiePair);
            if (_localCloudSync) {
                try { _localCloudSync.notifyAuthCookieUpdated(cfg.serverUrl, cookiePair); } catch {}
            }
            saveState(state);
            adminGateRuntime.failedAttempts = 0;
            adminGateRuntime.lockoutUntil = 0;
            adminGateRuntime.lastReverifiedAt = unlockedAt;
            return {
                ok: true,
                unlocked: true,
                userSessionActive: true,
                workspaceMode: 'admin',
                username: resolvedUsername,
                role: resolvedRole,
                serverUrl: cfg.serverUrl,
                unlockedAt,
                expiresAt,
                _setCloudCookie: cookiePair
            };
        }

        case 'admin_gate_lock':
        case 'admin_gate_logout': {
            const existing = state.adminGateSession || null;
            if (existing?.cookie && existing?.serverUrl) {
                const cfg = resolveTrustedAdminGateCloudConfig(state);
                void requestCloudSyncGatewayJson(cfg, {
                    path: '/api/auth/logout',
                    method: 'POST',
                    cookie: existing.cookie,
                    timeoutMs: 4_000
                }).catch(() => {});
            }
            clearAdminGateSession(state, { persist: true });
            return {
                ok: true,
                unlocked: false,
                _clearCloudCookie: true
            };
        }

        case 'check_update': {
            if (CLOUD_MODE) {
                return {
                    current: STUDIO_VERSION,
                    latest: null,
                    url: null,
                    download: null,
                    notes: null,
                    status: 'current',
                    message: 'Cloud backend mode uses server hot-update.'
                };
            }
            try {
                const res = await getAdminAppUpdater().checkUpdate({
                    allowAutoKnock: params?.allowAutoKnock !== false
                });
                if (res?.status === 'unreachable') {
                    getAdminTelemetry().capture({
                        level: 'warn',
                        category: 'updater',
                        message: res.message || 'Update server unreachable',
                        context: { action: 'check_update', result: res }
                    });
                }
                return res;
            } catch (err) {
                try {
                    getAdminTelemetry().capture({
                        level: 'error',
                        category: 'updater',
                        error: err instanceof Error ? err : null,
                        message: err?.message || String(err),
                        context: { action: 'check_update', edition: 'admin', currentVersion: STUDIO_VERSION }
                    });
                    if (err && typeof err === 'object') {
                        try { err.__telemetryCaptured = true; } catch {}
                    }
                } catch {}
                throw err;
            }
        }

        case 'install_update': {
            if (CLOUD_MODE) {
                throw new RpcError(400, '云端后端模式请使用网关热更新接口。', 'cloud_mode_unsupported');
            }
            try {
                return await getAdminAppUpdater().installUpdate();
            } catch (err) {
                if (err?.code === 'update_in_progress') {
                    if (err && typeof err === 'object') {
                        try { err.__telemetryCaptured = true; } catch {}
                    }
                    throw err;
                }
                try {
                    getAdminTelemetry().capture({
                        level: 'error',
                        category: 'updater',
                        error: err instanceof Error ? err : null,
                        message: err?.message || String(err),
                        context: {
                            action: 'install_update',
                            edition: 'admin',
                            currentVersion: STUDIO_VERSION,
                            progress: getAdminAppUpdater().getProgress()
                        }
                    });
                    if (err && typeof err === 'object') {
                        try { err.__telemetryCaptured = true; } catch {}
                    }
                } catch {}
                throw err;
            }
        }

        case 'update_progress': {
            if (CLOUD_MODE) {
                return { stage: 'idle', received: 0, total: null, error: null };
            }
            return getAdminAppUpdater().getProgress();
        }

        case 'telemetry_report': {
            const telemetry = getAdminTelemetry();
            telemetry.capture({
                level: params?.level || 'error',
                category: params?.category || 'frontend',
                message: params?.message || '',
                stack: params?.stack || null,
                context: params?.context || null
            });
            return { ok: true, queued: telemetry.getQueueSize() };
        }

        case 'vault_status':
            return { available: true, unreadable: [] };

        case 'open_url':
            return { ok: true, url: params.url || '' };

        case 'get_ui_prefs':
            return (state.uiPrefs && typeof state.uiPrefs === 'object' && !Array.isArray(state.uiPrefs))
                ? state.uiPrefs
                : {};

        case 'set_ui_prefs': {
            const patch = params?.patch;
            if (!state.uiPrefs || typeof state.uiPrefs !== 'object' || Array.isArray(state.uiPrefs)) {
                state.uiPrefs = {};
            }
            if (patch && typeof patch === 'object' && !Array.isArray(patch)) {
                let changed = false;
                for (const [k, v] of Object.entries(patch)) {
                    if (!ALLOWED_UI_PREF_KEYS.has(k)) continue;
                    if (v === null || v === undefined) {
                        if (Object.prototype.hasOwnProperty.call(state.uiPrefs, k)) {
                            delete state.uiPrefs[k];
                            changed = true;
                        }
                    } else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
                        const nextVal = String(v);
                        if (state.uiPrefs[k] !== nextVal) {
                            state.uiPrefs[k] = nextVal;
                            changed = true;
                        }
                    }
                }
                if (changed) saveState(state);
            }
            return state.uiPrefs;
        }

        // ---- Projects / Folders --------------------------------------------
        case 'projects':
            return state.projects.map((proj) => ({
                origin: 'local',
                id: proj.id,
                name: proj.name,
                profile_count: state.profiles.filter((p) => p.project_id === proj.id).length
            }));

        case 'create_project': {
            const name = String(params.name || '').trim();
            if (!name) throw new RpcError(400, 'Project name is required.');
            const id = crypto.randomUUID();
            state.projects.push({ id, name, origin: 'local' });
            appendAudit(state, 'project.create', id, { name });
            saveState(state);
            return { id };
        }

        case 'rename_project': {
            const proj = state.projects.find((x) => x.id === params.id);
            if (!proj) throw new RpcError(404, 'Project not found.');
            proj.name = String(params.name || '').trim() || proj.name;
            appendAudit(state, 'project.rename', proj.id, { name: proj.name });
            saveState(state);
            return { ok: true };
        }

        case 'delete_project': {
            state.projects = state.projects.filter((x) => x.id !== params.id);
            for (const p of state.profiles) {
                if (p.project_id === params.id) p.project_id = null;
            }
            appendAudit(state, 'project.delete', params.id);
            saveState(state);
            return { ok: true };
        }

        // ---- Profiles ------------------------------------------------------
        case 'profiles': {
            const list = params.projectId
                ? state.profiles.filter((p) => p.project_id === params.projectId)
                : state.profiles;
            return list.map((p) => serializeProfile(state, p, activeSet));
        }

        case 'shared_with_me':
            return [];

        case 'personas':
            return getPersonasList();

        case 'kept_personas':
            return [];

        case 'preview':
            return buildPreview(params.spec || {});

        case 'save_profile': {
            const incoming = params.profile || {};
            const isEdit = Boolean(incoming.id && state.profiles.some((p) => p.id === incoming.id));
            const preset = findPreset(incoming.persona_id);
            const id = isEdit ? incoming.id : `camoufox-${crypto.randomUUID().slice(0, 12)}`;
            const existing = isEdit ? state.profiles.find((p) => p.id === id) : null;
            let resolvedProjectId = incoming.project_id ?? existing?.project_id ?? null;
            const newProjectName = String(incoming.project_name_new || '').trim();
            if (newProjectName) {
                let proj = state.projects.find((x) => x.name.toLowerCase() === newProjectName.toLowerCase());
                if (!proj) {
                    proj = { id: crypto.randomUUID(), name: newProjectName, origin: 'local' };
                    state.projects.push(proj);
                    appendAudit(state, 'project.create', proj.id, { name: proj.name });
                }
                resolvedProjectId = proj.id;
            }
            const accountEmail = incoming.account_email !== undefined
                ? String(incoming.account_email || '').trim()
                : (existing?.account_email ?? '');
            const accountPassword = incoming.account_password !== undefined
                ? String(incoming.account_password || '')
                : (existing?.account_password ?? '');
            const accountTotp = incoming.account_totp !== undefined
                ? String(incoming.account_totp || '').replace(/\s+/g, '').trim()
                : (existing?.account_totp ?? '');
            const typedName = String(incoming.name || '').trim();
            const existingMaxSerial = state.profiles.reduce(
                (max, x) => Math.max(max, Number.isInteger(x.serial_number) ? x.serial_number : 0),
                0
            );
            const normalizedProxyId = (incoming.proxy_id === '' || incoming.proxy_id === null || incoming.proxy_id === undefined)
                ? null
                : String(incoming.proxy_id).trim() || null;
            const record = {
                id,
                origin: 'local',
                shared_with: 0,
                project_id: resolvedProjectId,
                serial_number: existing?.serial_number || (Number.isInteger(incoming.serial_number) && incoming.serial_number > 0 ? incoming.serial_number : existingMaxSerial + 1),
                name: (typedName && typedName !== 'Untitled' ? typedName : '') || accountEmail || typedName || preset.deviceModel,
                account_email: accountEmail,
                account_password: accountPassword,
                account_totp: accountTotp,
                notes: incoming.notes ?? existing?.notes ?? '',
                start_urls: Array.isArray(incoming.start_urls) ? incoming.start_urls : (existing?.start_urls ?? []),
                status: incoming.status ?? existing?.status ?? '',
                tags: Array.isArray(incoming.tags) ? incoming.tags : (existing?.tags ?? []),
                persona_id: preset.presetId,
                fp_seed: Number(incoming.fp_seed) || existing?.fp_seed || seedFromId(id),
                proxy_id: normalizedProxyId,
                allow_no_proxy: STRICT_NO_DIRECT_EGRESS
                    ? false
                    : (incoming.allow_no_proxy !== undefined
                        ? Boolean(incoming.allow_no_proxy)
                        : (existing?.allow_no_proxy ?? !normalizedProxyId)),
                timezone: incoming.timezone ?? null,
                languages: Array.isArray(incoming.languages) && incoming.languages.length ? incoming.languages : null,
                overrides: incoming.overrides ?? existing?.overrides ?? {},
                blocklists: Array.isArray(incoming.blocklists) ? incoming.blocklists : (existing?.blocklists ?? []),
                last_opened_at: existing?.last_opened_at ?? null
            };

            if (!isEdit) {
                // Persist real isolated Camoufox profile metadata on disk
                const linkedProxy = record.proxy_id
                    ? state.proxies.find((px) => px.id === record.proxy_id)
                    : null;
                const camoufoxProxy = linkedProxy && linkedProxy.kind !== 'wireguard'
                    ? {
                        server: `${linkedProxy.kind}://${linkedProxy.host}:${linkedProxy.port}`,
                        username: linkedProxy.username || undefined,
                        password: linkedProxy.password || undefined
                    }
                    : null;
                try {
                    await createCamoufoxProfile(record.name, camoufoxProxy, {
                        profileId: id,
                        profilesDir,
                        os: preset.os,
                        presetId: preset.presetId,
                        locale: record.languages?.[0],
                        timezoneId: record.timezone || undefined
                    });
                } catch (err) {
                    if (err?.code !== 'EEXIST') {
                        throw new RpcError(400, `Camoufox profile creation failed: ${err.message}`);
                    }
                }
                state.profiles.unshift(record);
                appendAudit(state, 'profile.create', id, { name: record.name, presetId: preset.presetId });
            } else {
                Object.assign(existing, record);
                const linkedProxy = record.proxy_id
                    ? state.proxies.find((px) => px.id === record.proxy_id)
                    : null;
                const geoLocale = resolveProfileGeoAndLocale(existing, preset, linkedProxy, { allowUnverifiedProxyGeo: true });
                syncDiskProfileMetadata(profilesDir, existing, preset, geoLocale, linkedProxy);
                appendAudit(state, 'profile.update', id, { name: record.name, presetId: preset.presetId });
            }
            // Keep credential vault synced when account email/password/2FA is provided
            if (record.account_email || record.account_totp) {
                const creds = state.credentials[id] || [];
                const idxCred = creds.findIndex((c) => c.site === 'accounts.google.com' || c.username === record.account_email);
                const credRec = {
                    id: idxCred >= 0 ? creds[idxCred].id : crypto.randomUUID(),
                    profile_id: id,
                    site: idxCred >= 0 ? creds[idxCred].site : 'accounts.google.com',
                    label: idxCred >= 0 ? creds[idxCred].label : 'Primary Account (2FA)',
                    username: record.account_email || null,
                    password: record.account_password || null,
                    totp: record.account_totp || null,
                    notes: idxCred >= 0 ? (creds[idxCred].notes || '') : ''
                };
                if (idxCred >= 0) creds[idxCred] = credRec;
                else creds.unshift(credRec);
                state.credentials[id] = creds;
            }
            saveState(state);
            return { id };
        }

        case 'create_profiles': {
            const count = Math.min(100, Math.max(1, Number(params.count) || 1));
            const pattern = String(params.namePattern || 'Profile {n}');
            const tpl = params.template || {};
            const studioPresets = (!tpl.persona_id && !tpl.overrides?.gpu)
                ? getStudioRandomPresetPool({
                    targetOs: tpl.os || null,
                    cloudMode: CLOUD_MODE,
                    headless: Boolean(tpl.headless)
                })
                : getStudioUsablePresets();
            const created = [];
            const failed = [];
            for (let i = 1; i <= count; i++) {
                try {
                    const preset = studioPresets[(i - 1) % studioPresets.length];
                    const name = pattern.includes('{n}') ? pattern.replace(/\{n\}/g, String(i)) : `${pattern} ${i}`;
                    const res = await handleRpc('save_profile', {
                        profile: {
                            ...tpl,
                            id: undefined,
                            name,
                            persona_id: tpl.persona_id || preset.presetId,
                            fp_seed: crypto.randomInt(1, 0x7fffffff)
                        }
                    });
                    created.push(res);
                } catch (err) {
                    failed.push({ n: i, error: err.message });
                }
            }
            return { created, failed };
        }

        case 'clone_profile': {
            const src = state.profiles.find((p) => p.id === params.id);
            if (!src) throw new RpcError(404, 'Profile not found.');
            const count = Math.min(50, Math.max(1, Number(params.count) || 1));
            const created = [];
            for (let i = 1; i <= count; i++) {
                const rawName = params.name ? String(params.name) : `${src.name} (copy ${i})`;
                const name = rawName.includes('{n}')
                    ? rawName.replace(/\{n\}/g, String(i))
                    : (params.name && count > 1 ? `${rawName} ${i}` : rawName);
                const res = await handleRpc('save_profile', {
                    profile: { ...src, id: undefined, name, fp_seed: crypto.randomInt(1, 0x7fffffff) }
                });
                created.push(res);
            }
            return { created, failed: [] };
        }

        case 'delete_profile': {
            const idx = state.profiles.findIndex((p) => p.id === params.id);
            if (idx === -1) throw new RpcError(404, 'Profile not found.');
            if (activeSet.has(params.id)) {
                throw new RpcError(409, 'Close the running profile before deleting it.');
            }
            const [removed] = state.profiles.splice(idx, 1);
            removed.deleted_at = new Date().toISOString();
            state.trash.unshift(removed);
            appendAudit(state, 'profile.trash', removed.id, { name: removed.name });
            saveState(state);
            return { ok: true };
        }

        case 'trash':
            return state.trash.map((p) => serializeProfile(state, p, activeSet));

        case 'restore_profile': {
            const idx = state.trash.findIndex((p) => p.id === params.id);
            if (idx === -1) throw new RpcError(404, 'Profile not found in trash.');
            const [restored] = state.trash.splice(idx, 1);
            delete restored.deleted_at;
            state.profiles.unshift(restored);
            appendAudit(state, 'profile.restore', restored.id, { name: restored.name });
            saveState(state);
            return { ok: true };
        }

        case 'purge_profile': {
            const idx = state.trash.findIndex((p) => p.id === params.id);
            if (idx === -1) throw new RpcError(404, 'Profile not found in trash.');
            const [purged] = state.trash.splice(idx, 1);
            try {
                await deleteCamoufoxProfile(purged.id, { profilesDir });
            } catch {
                // Disk dir may already be absent
            }
            // Purge all per-profile runtime caches, Dock app wrappers, netd runtime artifacts,
            // cached fingerprint bundles, and pinned relays so deleted profiles leave zero traces on disk/RAM.
            const safePurgedId = String(purged.id || '').trim();
            if (safePurgedId && safePurgedId !== '.' && !safePurgedId.includes('/') && !safePurgedId.includes('\\') && !safePurgedId.includes('..')) {
                const cleanupDirs = [];
                const cacheNamespace = IS_CLIENT_EDITION ? 'CamoufoxCloudClient' : 'CamoufoxStudio';
                if (process.platform === 'darwin') {
                    cleanupDirs.push(path.join(os.homedir(), 'Library', 'Caches', cacheNamespace, 'profiles', safePurgedId));
                    cleanupDirs.push(path.join(os.homedir(), 'Library', 'Caches', cacheNamespace, 'netd-runtime', safePurgedId));
                    try {
                        const uid = typeof process.getuid === 'function' ? process.getuid() : null;
                        if (uid !== null) {
                            cleanupDirs.push(path.join(`/Users/Shared/.${cacheNamespace}-${uid}.noindex`, safePurgedId));
                            cleanupDirs.push(path.join(`/Users/Shared/${cacheNamespace}-${uid}`, safePurgedId));
                        }
                    } catch {}
                } else {
                    try {
                        cleanupDirs.push(path.join(ensureStateDirectory(), 'netd-runtime', safePurgedId));
                    } catch {}
                }
                for (const dirPath of cleanupDirs) {
                    try {
                        if (fs.existsSync(dirPath)) {
                            fs.rmSync(dirPath, { recursive: true, force: true });
                        }
                    } catch {}
                }
                for (const cacheKey of [...launchBundleCache.keys()]) {
                    try {
                        const parsedKey = JSON.parse(cacheKey);
                        const matchesPurgedProfile = Array.isArray(parsedKey) && (
                            parsedKey[0] === 'v14'
                                ? parsedKey[2] === safePurgedId
                                : (parsedKey[1] === safePurgedId || parsedKey[2] === safePurgedId)
                        );
                        if (matchesPurgedProfile) {
                            launchBundleCache.delete(cacheKey);
                        }
                    } catch {
                        if (cacheKey.includes(JSON.stringify(safePurgedId))) {
                            launchBundleCache.delete(cacheKey);
                        }
                    }
                }
                const pinned = pinnedRelays.get(safePurgedId);
                if (pinned) {
                    pinnedRelays.delete(safePurgedId);
                    try { await pinned.close?.(); } catch {}
                }
            }
            appendAudit(state, 'profile.purge', purged.id, { name: purged.name });
            saveState(state);
            return { ok: true };
        }

        case 'move_profiles': {
            const ids = new Set(Array.isArray(params.ids) ? params.ids : []);
            let moved = 0;
            for (const p of state.profiles) {
                if (ids.has(p.id)) {
                    p.project_id = params.projectId || null;
                    moved++;
                }
            }
            saveState(state);
            return { moved };
        }

        case 'reseed_profile': {
            const p = state.profiles.find((x) => x.id === params.id);
            if (!p) throw new RpcError(404, 'Profile not found.');
            if (activeSet.has(p.id)) throw new RpcError(409, 'Close profile before reseeding.');
            p.fp_seed = crypto.randomInt(1, 0x7fffffff);
            if ((!p.persona_id || params.rotatePreset === true) && !p.overrides?.gpu) {
                const affinityPool = getStudioRandomPresetPool({
                    targetOs: params.os || null,
                    cloudMode: CLOUD_MODE,
                    headless: Boolean(params.headless)
                });
                if (affinityPool.length > 0) {
                    const candidates = affinityPool.filter((cand) => cand.presetId !== p.persona_id);
                    const pickPool = candidates.length > 0 ? candidates : affinityPool;
                    p.persona_id = pickPool[p.fp_seed % pickPool.length].presetId;
                }
            }
            for (const cacheKey of [...launchBundleCache.keys()]) {
                if (cacheKey.includes(`"${p.id}"`)) {
                    launchBundleCache.delete(cacheKey);
                }
            }
            appendAudit(state, 'profile.reseed', p.id, { fp_seed: p.fp_seed, persona_id: p.persona_id });
            saveState(state);
            return { id: p.id, fp_seed: p.fp_seed, persona_id: p.persona_id };
        }

        case 'launch': {
            const p = state.profiles.find((x) => x.id === params.profileId);
            if (!p) throw new RpcError(404, 'Profile not found.');
            if (activeSet.has(p.id)) {
                const running = activeLocalProcesses.get(p.id);
                return { launched: true, pid: running?.pid, renewed: true, recording: Boolean(running?.recordingActive) };
            }
            const preset = findPreset(p.persona_id);
            const linkedProxy = p.proxy_id ? state.proxies.find((px) => px.id === p.proxy_id) : null;
            if (STRICT_NO_DIRECT_EGRESS && (!linkedProxy || !linkedProxy.host || !linkedProxy.port || linkedProxy.kind === 'wireguard')) {
                throw new RpcError(409, `服务器已全局禁用直连出口（无直通模式），环境 #${p.serial_number || p.name} 必须绑定有效代理后才能启动。`, 'err.noProxy');
            }
            if (!linkedProxy && p.allow_no_proxy === false && !params?.force) {
                throw new RpcError(409, `环境 #${p.serial_number || p.name} 已开启“禁止无代理直连”，请先绑定有效代理后再启动。`, 'err.noProxy');
            }
            // Preflight TCP + SOCKS5/HTTP auth & resolve live exit IP / country / timezone / coords
            if (linkedProxy && linkedProxy.kind !== 'wireguard' && linkedProxy.host && linkedProxy.port) {
                if (!params?.force) {
                    await verifyBoundProxyBeforeLaunch(p, linkedProxy);
                }
                await ensureProxyExitGeoBeforeLaunch(linkedProxy, state);
            }
            const projectObj = p.project_id ? state.projects.find((x) => x.id === p.project_id) : null;
            const launched = await launchLocalBrowserWindow(
                p,
                preset,
                linkedProxy,
                profilesDir,
                state.networkDefaults,
                projectObj?.name || '',
                { recordTraffic: params.recordTraffic, display: params.display }
            );
            p.last_opened_at = new Date().toISOString();
            appendAudit(state, 'profile.launch', p.id, {
                name: p.name,
                presetId: preset.presetId,
                engine: launched.engine,
                recording: launched.recording,
                networkEngine: launched.networkEngine,
                udpProxied: launched.udpProxied,
                pid: launched.pid
            });
            saveState(state);
            return {
                launched: true,
                pid: launched.pid,
                engine: launched.engine,
                recording: launched.recording,
                network_engine: launched.networkEngine,
                relay_port: launched.relayPort,
                dns_stub_port: launched.dnsStubPort,
                doh_port: launched.dohPort,
                dns_mode: launched.dnsMode,
                tcp2udp_port: launched.tcp2udpPort,
                udp_proxied: launched.udpProxied
            };
        }

        case 'launch_many': {
            const ids = Array.isArray(params.ids) ? params.ids : [];
            const launched = [];
            const failed = [];
            const concurrency = 4;
            const proxyProbeInflight = new Map();
            const dedupEnsureProxyGeo = (linkedProxy) => {
                if (!linkedProxy) return Promise.resolve(null);
                const key = linkedProxy.id || `${linkedProxy.kind}:${linkedProxy.host}:${linkedProxy.port}:${linkedProxy.username || ''}`;
                let inflight = proxyProbeInflight.get(key);
                if (!inflight) {
                    inflight = ensureProxyExitGeoBeforeLaunch(linkedProxy, state).finally(() => {
                        proxyProbeInflight.delete(key);
                    });
                    proxyProbeInflight.set(key, inflight);
                }
                return inflight;
            };
            for (let i = 0; i < ids.length; i += concurrency) {
                const batch = ids.slice(i, i + concurrency);
                const results = await Promise.allSettled(
                    batch.map(async (id) => {
                        const p = state.profiles.find((x) => x.id === id);
                        if (!p) throw new Error('Profile not found');
                        if (activeSet.has(p.id)) return { id: p.id, renewed: true };
                        const preset = findPreset(p.persona_id);
                        const linkedProxy = p.proxy_id ? state.proxies.find((px) => px.id === p.proxy_id) : null;
                        if (STRICT_NO_DIRECT_EGRESS && (!linkedProxy || !linkedProxy.host || !linkedProxy.port || linkedProxy.kind === 'wireguard')) {
                            throw new RpcError(409, `服务器已全局禁用直连出口（无直通模式），环境 #${p.serial_number || p.name} 必须绑定有效代理。`, 'err.noProxy');
                        }
                        if (!linkedProxy && p.allow_no_proxy === false && !params?.force) {
                            throw new RpcError(409, `环境 #${p.serial_number || p.name} 已开启“禁止无代理直连”`, 'err.noProxy');
                        }
                        if (linkedProxy) {
                            await dedupEnsureProxyGeo(linkedProxy);
                        }
                        const projectObj = p.project_id ? state.projects.find((x) => x.id === p.project_id) : null;
                        await launchLocalBrowserWindow(p, preset, linkedProxy, profilesDir, state.networkDefaults, projectObj?.name || '');
                        p.last_opened_at = new Date().toISOString();
                        return { id: p.id };
                    })
                );
                results.forEach((r, idx) => {
                    const id = batch[idx];
                    if (r.status === 'fulfilled') launched.push(id);
                    else failed.push({ id, error: r.reason?.message || 'Launch failed' });
                });
            }
            if (launched.length > 0) {
                appendAudit(state, 'profile.launch_many', null, { count: launched.length, failed: failed.length });
                saveState(state);
            }
            return { launched, failed };
        }

        case 'stop': {
            const p = state.profiles.find((x) => x.id === params.profileId);
            const liveMap = await refreshRunningProfilePidsAsync(true);
            if (activeLocalProcesses.has(params.profileId) || liveMap.has(params.profileId)) {
                await stopLocalBrowserWindow(params.profileId);
            } else if (getActiveProfileIds().includes(params.profileId)) {
                await stopCamoufoxProfile(params.profileId, { profilesDir });
            }
            if (p) appendAudit(state, 'profile.stop', p.id, { name: p.name });
            saveState(state);
            return { ok: true };
        }

        case 'stop_many': {
            const ids = Array.isArray(params.ids) ? params.ids : [];
            const sdkActive = new Set(getActiveProfileIds());
            const localIds = [];
            const sdkIds = [];
            for (const id of ids) {
                if (sdkActive.has(id)) sdkIds.push(id);
                else localIds.push(id);
            }
            const res = await stopManyLocalBrowserWindows(localIds);
            for (const id of sdkIds) {
                try { await stopCamoufoxProfile(id, { profilesDir }); } catch { /* ignore */ }
            }
            appendAudit(state, 'profile.stop_many', null, { stopped: res.stopped + sdkIds.length, total: ids.length });
            saveState(state);
            return { ok: true, stopped: res.stopped + sdkIds.length, total: ids.length };
        }

        case 'translate_profile_page':
            return translateProfileActivePage(state, params);

        case 'downgrade_google_qr':
        case 'profile.downgradeGoogleQr':
            return downgradeGoogleQrForProfile(state, params);

        case 'debug_inspect_profile':
            return debugInspectProfile(state, params);

        // Diagnostics: does a per-page extra header actually reach the wire on Camoufox?
        case 'profile.uaProbe': {
            const target = activeLocalProcesses.get(String(params?.profileId || '').trim());
            if (!target?.pwContext) throw new RpcError(409, '请先打开该环境的浏览器窗口');
            const probeUrl = String(params?.url || 'https://accounts.google.com/devicephoneverification/ua-probe-extra-headers');
            // Isolate probe to a short-lived dedicated tab so interactive user tabs never get stuck extra headers.
            const page = await target.pwContext.newPage();
            let extraApplied = false;
            try {
                try {
                    await page.setExtraHTTPHeaders?.({ 'User-Agent': GOOGLE_VERIF_IPAD_MINI_UA });
                    extraApplied = true;
                } catch (err) {
                    return { ok: false, extraApplied: false, error: String(err?.message || err).split('\n')[0] };
                }
                await page.goto(probeUrl, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => {});
                await new Promise((resolve) => setTimeout(resolve, 1200));
                const ua = await page.evaluate(() => navigator.userAgent).catch(() => null);
                return { ok: true, extraApplied, probeUrl, landedUrl: safePageHref(page), pageUserAgent: ua };
            } finally {
                await page.setExtraHTTPHeaders?.({}).catch(() => {});
                await page.close?.().catch(() => {});
            }
        }

        // Small, explicit page-driving primitive: the classic 转短信 chain is useless once a
        // challenge is spent, and the remaining paths (project / Cloud Shell / Verify dialogs) are
        // ordinary UI. Actions are literal and idempotent-ish; nothing is injected into Google's JS.
        case 'profile.pageAction': {
            const target = activeLocalProcesses.get(String(params?.profileId || '').trim());
            if (!target?.pwContext) throw new RpcError(409, '请先打开该环境的浏览器窗口');
            const pages = target.pwContext.pages?.() || [];
            const page = params?.pageIndex != null ? pages[Number(params.pageIndex)] : pages[pages.length - 1];
            if (!page) throw new RpcError(409, '没有可用标签页');
            const appliedTempUa = Boolean(params?.userAgent);
            if (appliedTempUa) {
                await page.setExtraHTTPHeaders?.({ 'User-Agent': String(params.userAgent) }).catch(() => {});
            }
            try {
                const done = [];
                for (const action of Array.isArray(params?.actions) ? params.actions : []) {
                    try {
                        if (action.goto) {
                            await page.goto(String(action.goto), { waitUntil: 'domcontentloaded', timeout: 45000 });
                            done.push({ goto: action.goto });
                        } else if (action.fill) {
                            await page.locator(String(action.fill.selector)).first().fill(String(action.fill.text ?? ''), { timeout: 12000 });
                            done.push({ fill: action.fill.selector });
                        } else if (action.clickText) {
                            await page.getByText(new RegExp(String(action.clickText), 'i')).first().click({ timeout: 12000 });
                            done.push({ clickText: action.clickText });
                        } else if (action.clickRole) {
                            await page.getByRole(action.clickRole.role || 'button', { name: new RegExp(String(action.clickRole.name), 'i') }).first()
                                .click({ timeout: 12000 });
                            done.push({ clickRole: action.clickRole.name });
                        } else if (action.clickSelector || action.clickAt) {
                            // 真实鼠标点击（走 page.mouse），带 user activation —— 外链协议(sms:) 只认这个，
                            // JS 的 element.click() 没有 user gesture，Firefox 不会交给系统。
                            let x = action.clickAt?.x;
                            let y = action.clickAt?.y;
                            if (action.clickSelector) {
                                const box = await page.locator(String(action.clickSelector)).first().boundingBox({ timeout: 12000 });
                                if (!box) throw new Error(`selector 无可见区域: ${action.clickSelector}`);
                                x = box.x + box.width / 2;
                                y = box.y + box.height / 2;
                            }
                            if (!Number.isFinite(x) || !Number.isFinite(y)) throw new Error('clickAt 需要 x/y');
                            await page.mouse.move(x, y);
                            await page.mouse.down();
                            await page.mouse.up();
                            done.push({ clickAt: { x: Math.round(x), y: Math.round(y) } });
                        } else if (action.eval) {
                            const value = await page.evaluate(String(action.eval));
                            done.push({ eval: String(action.eval).slice(0, 60), value: value === undefined ? null : value });
                        } else if (action.press) {
                            await page.keyboard.press(String(action.press));
                            done.push({ press: action.press });
                        } else if (action.wait) {
                            await new Promise((resolve) => setTimeout(resolve, Number(action.wait) || 1000));
                            done.push({ wait: action.wait });
                        }
                    } catch (err) {
                        done.push({ error: `${JSON.stringify(action).slice(0, 60)}: ${String(err?.message || err).split('\n')[0]}` });
                        if (action.optional !== true) break;
                    }
                }
                const maxText = Number.isInteger(params?.maxText) ? params.maxText : 300;
                const info = await page
                    .evaluate(() => ({
                        text: (document.body?.innerText || '').replace(/[ \t]+/g, ' ').slice(0, 4000),
                        smsLinks: Array.from(document.querySelectorAll('a[href^="sms:"], a[href^="SMSTO:"]'))
                            .map((a) => a.getAttribute('href'))
                            .filter(Boolean)
                            .slice(0, 5),
                        inputs: Array.from(document.querySelectorAll('input')).map((i) => ({
                            type: i.getAttribute('type') || '',
                            name: i.getAttribute('name') || '',
                            value: String(i.value || '').slice(0, 40)
                        })).slice(0, 10)
                    }))
                    .catch(() => ({ text: '', smsLinks: [], inputs: [] }));
                return { ok: true, done, url: safePageHref(page), text: String(info.text || '').slice(0, maxText), smsLinks: info.smsLinks, inputs: info.inputs };
            } finally {
                if (appliedTempUa) {
                    await page.setExtraHTTPHeaders?.({}).catch(() => {});
                }
            }
        }

        // One-button entry (HUD 的「转短信」): acquire a challenge when the tab has none, then run the
        // whole downgrade, and always answer with a verdict the operator can act on.
        case 'profile.verifyAccount': {
            const target = activeLocalProcesses.get(String(params?.profileId || '').trim());
            if (!target?.pwContext) {
                throw new RpcError(409, '请先打开该环境的浏览器窗口后再执行二维码转短信');
            }
            const pages = target.pwContext.pages?.() || [];
            const hasChallenge = pages.some((p) => {
                try {
                    const u = String(p.url() || '');
                    return u.includes('/challenge/iap');
                } catch {
                    return false;
                }
            });
            if (!hasChallenge) {
                try {
                    await openCloudShellVerifyChallenge(target, { timeoutMs: 60000 });
                } catch (err) {
                    const reason = String(err?.message || err).split('\n')[0];
                    const outcome = { ok: false, stage: 'no_challenge', error: reason };
                    return {
                        ...classifyQrOutcome(outcome),
                        ok: false,
                        code: 'environment_blocked',
                        error: `拿不到验证挑战：${reason}`
                    };
                }
            }
            return downgradeGoogleQrForProfile(state, { profileId: params?.profileId });
        }

        // 「手机发短信」验证：用 iPhone UA 在隔离的临时标签页打开 g.co/verify 链接，走完 consent，
        // 读出目标号码与短信内容；结束后自动重置 headers 并关闭临时页，绝不污染用户的交互标签页。
        case 'profile.openDeviceVerifySms': {
            const target = activeLocalProcesses.get(String(params?.profileId || '').trim());
            if (!target?.pwContext) throw new RpcError(409, '请先打开该环境的浏览器窗口');
            const verifyUrl = String(params?.url || '').trim();
            if (!/^https:\/\/(g\.co|accounts\.google\.com)\//i.test(verifyUrl)) {
                throw new RpcError(400, '需要 g.co/verify/… 或 accounts.google.com 的验证链接');
            }
            const page = await target.pwContext.newPage();
            try {
                await page
                    .setExtraHTTPHeaders?.({ 'User-Agent': GOOGLE_VERIF_IPHONE_UA })
                    .catch(() => {});
                await page.addInitScript?.(IPHONE_UA_SPOOF_INIT_SCRIPT).catch(() => {});
                await page.addInitScript?.(SMS_CAPTURE_INIT_SCRIPT).catch(() => {});
                await page.goto(verifyUrl, { waitUntil: 'domcontentloaded', timeout: 45000 }).catch(() => {});

                // g.co short links land on an interstitial ("Tap to continue to the URL you entered").
                try {
                    await page.getByRole('button', { name: /^continue$/i }).first().click({ timeout: 6000 });
                } catch {}

                await page
                    .evaluate(() => {
                        try {
                            localStorage.removeItem('__smsCapture');
                        } catch {}
                    })
                    .catch(() => {});

                const deadline = Date.now() + (Number(params?.timeoutMs) || 90000);
                let best = { number: null, message: null, source: 'none' };
                let lastText = '';
                while (Date.now() < deadline) {
                    const info = await page
                        .evaluate(() => ({
                            text: (document.body?.innerText || '').slice(0, 4000),
                            links: Array.from(document.querySelectorAll('a[href^="sms:"], a[href^="SMSTO:"]')).map((a) =>
                                a.getAttribute('href')
                            )
                        }))
                        .catch(() => ({ text: '', links: [] }));
                    lastText = String(info.text || '');
                    const captured = await page
                        .evaluate(() => {
                            try {
                                return localStorage.getItem('__smsCapture') || '';
                            } catch {
                                return '';
                            }
                        })
                        .catch(() => '');
                    const parsed = parseDeviceSmsChallenge({
                        text: lastText,
                        links: [...(info.links || []), captured].filter(Boolean)
                    });
                    if (parsed.number && parsed.message) {
                        best = parsed;
                        break;
                    }
                    // Walk the wizard: consent → continue → send/verify.
                    let advanced = false;
                    for (const label of ['send sms', 'continue', 'next', 'send', 'verify', 'got it', 'agree']) {
                        try {
                            await page.getByRole('button', { name: new RegExp(`^${label}$`, 'i') }).first().click({ timeout: 1200 });
                            advanced = true;
                            break;
                        } catch {}
                    }
                    await new Promise((resolve) => setTimeout(resolve, advanced ? 1500 : 900));
                }
                return {
                    ok: Boolean(best.number && best.message),
                    ...best,
                    url: safePageHref(page),
                    snippet: lastText.replace(/\s+/g, ' ').slice(0, 400)
                };
            } finally {
                await page.setExtraHTTPHeaders?.({}).catch(() => {});
                await page.close?.().catch(() => {});
            }
        }

        // ---- phone-edge (NexusEdge/netd) 接入 ------------------------------------------------
        // 客户端（phone-edge.service / 容器）在 127.0.0.1:18080 透出后台接口；这里只做 HTTP。
        // 敲门 + mTLS + CONNECT 隧道由 netd 负责，所以前置判据就是 /healthz 是否 ok。
        case 'edge.status': {
            const client = buildEdgeClient(params);
            const health = await client.health();
            let me = null;
            let authError = null;
            if (health.ok) {
                try {
                    me = await client.me();
                } catch (err) {
                    authError = String(err?.message || err).split('\n')[0];
                }
            }
            return {
                ok: Boolean(health.ok),
                baseUrl: client.baseUrl,
                health,
                authError,
                user: me?.user || me || null,
                hint: health.ok
                    ? null
                    : 'phone-edge 客户端没通：先 `curl http://127.0.0.1:18080/healthz` 应为 ok；不通时检查容器/deb 是否在跑、客户端证书与敲门是否正常。'
            };
        }

        case 'edge.login': {
            const client = buildEdgeClient(params);
            const session = await client.login();
            return { ok: true, expiresAt: session.expiresAt, user: session.user };
        }

        case 'edge.registerIp': {
            const client = buildEdgeClient(params);
            const result = await client.registerIp();
            return { ok: Boolean(result?.ok), result };
        }

        case 'edge.tunnels': {
            const client = buildEdgeClient(params);
            const list = await client.tunnels({ limit: params?.limit, offset: params?.offset, status: params?.status });
            return { ok: true, total: list.total, items: list.items };
        }

        // 隧道出口 → 可直接喂给代理设置；这是「用他的 VPN」那一步。
        case 'edge.tunnelEgress': {
            const client = buildEdgeClient(params);
            const list = await client.tunnels({ limit: params?.limit || 50 });
            const egress = list.items.map((item) => normalizeTunnelEgress(item)).filter(Boolean);
            return { ok: true, total: list.total, egress };
        }

        case 'edge.tunnelAction': {
            const client = buildEdgeClient(params);
            const result = await client.tunnelAction(params?.sn, String(params?.action || 'status'));
            return { ok: true, result };
        }

        // 取验证码：短信消息按号码/任务过滤，直接给最新一条里的验证码。
        case 'edge.smsCode': {
            const client = buildEdgeClient(params);
            const messages = await client.smsMessages({
                phone: params?.phone,
                task_id: params?.taskId,
                limit: params?.limit || 10
            });
            const items = messages.items
                .map((item) => ({
                    text: String(item.text || item.body || item.content || ''),
                    from: item.from || item.sender || null,
                    at: item.created_at || item.received_at || item.time || null
                }))
                .filter((item) => item.text);
            const latest = items[0] || null;
            return {
                ok: Boolean(latest),
                code: latest ? extractVerificationCode(latest.text) : null,
                latest,
                count: items.length,
                hint: latest ? null : '该号码暂无短信记录：确认任务已下发、设备在线，或稍后重试。'
            };
        }

        case 'edge.smsTasks': {
            const client = buildEdgeClient(params);
            const list = await client.smsTasks({
                phone: params?.phone,
                status: params?.status,
                limit: params?.limit || 20
            });
            return { ok: true, total: list.total, items: list.items };
        }

        // ---- Antigravity 账号验证链接（复用 cockpit-tools 侧的 CLI）-------------------------
        // App 里「验证 / 复制验证链接」按钮的等价物：读账号 OAuth token → loadCodeAssist →
        // 取 validation_url。CLI 自己处理 token 刷新与 curl 传输，这里只做进程编排与解析。
        case 'antigravity.link':
        case 'antigravity.links': {
            const cliCandidates = [
                process.env.ANTIGRAVITY_CLI,
                path.join(getDefaultProfilesDirectory(), '../../cockpit-tools/scripts/antigravity-verify-cli.mjs')
            ].filter(Boolean);
            if (!__dirname.includes('.app/Contents/Resources')) {
                const devFallbackCli = '/Volumes/hello/wj/cockpit-tools/scripts/antigravity-verify-cli.mjs';
                try {
                    if (fs.existsSync(devFallbackCli)) cliCandidates.push(devFallbackCli);
                } catch {
                    // ignore missing dev path
                }
            }
            const cli = cliCandidates.find((candidate) => {
                try {
                    return fs.existsSync(candidate);
                } catch {
                    return false;
                }
            });
            if (!cli) throw new RpcError(500, '找不到 antigravity-verify-cli.mjs（用 ANTIGRAVITY_CLI 指定）');
            const argv = [cli, params?.account || params?.home ? 'link' : 'accounts'];
            if (params?.home) argv.push('--home', String(params.home));
            const out = await new Promise((resolve, reject) => {
                execFile(process.execPath, argv, { timeout: 180000, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
                    if (err) return reject(new RpcError(502, `CLI 失败：${String(stderr || err.message).split('\n')[0]}`));
                    resolve(String(stdout || ''));
                });
            });
            const rows = out
                .split('\n')
                .map((line) => line.trim())
                .filter((line) => line.startsWith('{'))
                .map((line) => {
                    try {
                        return JSON.parse(line);
                    } catch {
                        return null;
                    }
                })
                .filter(Boolean);
            const needle = String(params?.account || '').toLowerCase();
            const filtered = needle
                ? rows.filter(
                      (row) =>
                          String(row.email || '').toLowerCase() === needle ||
                          String(row.hash || '').toLowerCase().startsWith(needle.slice(0, 12)) ||
                          decodeURIComponent(String(row.validation_url || '')).toLowerCase().includes(needle)
                  )
                : rows;
            return {
                ok: filtered.some((row) => row.validation_url) || filtered.some((row) => row.needsVerification === false),
                rows: filtered,
                links: filtered.filter((row) => row.validation_url).map((row) => ({ hash: row.hash, email: row.email, url: row.validation_url }))
            };
        }

        // 按地区给环境换代理：验证/收码必须「IP 地区 == 收码号码地区」，否则 Google 下发的短码
        // 那边根本收不到。地区用代理的 last_country（探测过一次就有）。
        case 'profile.setProxyRegion': {
            const profileId = String(params?.profileId || '').trim();
            const region = String(params?.region || '').trim().toUpperCase();
            const profile = state.profiles.find((item) => item.id === profileId);
            if (!profile) throw new RpcError(404, 'Profile not found.');
            if (!region) throw new RpcError(400, '需要 region（US / JP …）');
            const candidates = state.proxies.filter(
                (proxy) => String(proxy.last_country || '').toUpperCase() === region && proxy.kind !== 'wireguard'
            );
            if (!candidates.length) {
                const available = [...new Set(state.proxies.map((proxy) => String(proxy.last_country || '').toUpperCase()).filter(Boolean))];
                throw new RpcError(
                    409,
                    `没有 ${region} 地区的代理；当前可用地区：${available.join(' / ') || '无'}`,
                    'no_region_proxy'
                );
            }
            const picked = candidates.find((proxy) => proxy.id !== profile.proxy_id) || candidates[0];
            const previousProxyId = profile.proxy_id;
            profile.proxy_id = picked.id;
            profile.allow_no_proxy = false;
            saveState(state);
            try {
                const preset = findPreset(profile.persona_id);
                const geoLocale = resolveProfileGeoAndLocale(profile, preset, picked);
                syncDiskProfileMetadata(profilesDir, profile, preset, geoLocale, picked);
            } catch (err) {
                console.warn(`[Camoufox Studio] proxy metadata sync failed: ${String(err?.message || err).split('\n')[0]}`);
            }
            appendAudit(state, 'profile.set_proxy_region', profile.id, {
                from: previousProxyId,
                to: picked.id,
                region
            });
            return {
                ok: true,
                profileId,
                region,
                proxy: { id: picked.id, host: picked.host, port: picked.port, kind: picked.kind, last_country: picked.last_country },
                note: '代理已切换；需要重启该环境窗口才会生效（stop → launch）。'
            };
        }

        // 把 phone-edge 隧道出口导入成 studio 代理（任意地区），可选直接绑到某个环境。
        // 这就是「先看哪个地区短信多，再切到那个地区的 IP」里「切 IP」那一半：
        // 隧道一通，edge.tunnels 里每个出口带地区，这里落成代理记录，再用 profile.setProxyRegion 选中。
        case 'edge.importEgress': {
            const client = buildEdgeClient(params);
            const list = await client.tunnels({ limit: params?.limit || 100 });
            const egress = list.items.map((item) => normalizeTunnelEgress(item)).filter(Boolean);
            if (!egress.length) {
                throw new RpcError(409, '隧道列表里没有可用的出口（egress）', 'no_egress');
            }
            const wantRegion = String(params?.region || '').toUpperCase();
            const chosen = wantRegion ? egress.filter((item) => String(item.region || '').toUpperCase().includes(wantRegion)) : egress;
            if (!chosen.length) {
                const regions = [...new Set(egress.map((item) => item.region).filter(Boolean))];
                throw new RpcError(409, `没有 ${wantRegion} 地区的出口；隧道里现有：${regions.join(' / ') || '未知'}`, 'no_region_egress');
            }
            const imported = [];
            for (const item of chosen) {
                const existing = state.proxies.find(
                    (proxy) => proxy.host === item.host && Number(proxy.port) === Number(item.port) && proxy.kind === item.kind
                );
                if (existing) {
                    existing.last_country = item.region || existing.last_country;
                    imported.push(existing);
                    continue;
                }
                const record = {
                    id: crypto.randomUUID(),
                    name: `edge ${item.region || ''} ${item.host}:${item.port}`.trim(),
                    kind: item.kind === 'http' ? 'http' : 'socks5',
                    host: item.host,
                    port: Number(item.port),
                    username: item.username || '',
                    password: item.password || '',
                    rotate_url: '',
                    checker_url: 'https://api.ipify.org',
                    last_country: item.region ? String(item.region).toUpperCase().slice(0, 2) : null,
                    last_ip: item.host,
                    last_timezone: null
                };
                state.proxies.push(record);
                imported.push(record);
            }
            saveState(state);
            let bound = null;
            const profileId = String(params?.profileId || '').trim();
            if (profileId) {
                const profile = state.profiles.find((item) => item.id === profileId);
                if (!profile) throw new RpcError(404, 'Profile not found.');
                profile.proxy_id = imported[0].id;
                profile.allow_no_proxy = false;
                saveState(state);
                bound = { profileId, proxyId: imported[0].id };
            }
            return {
                ok: true,
                imported: imported.map((item) => ({ id: item.id, name: item.name, kind: item.kind, host: item.host, port: item.port, last_country: item.last_country })),
                bound,
                note: '导入的出口需要重启环境窗口才生效；之后可用 profile.setProxyRegion 换地区。'
            };
        }

        // 隧道"假活"（上一秒可用、下一秒 rep=1）时热切换上游代理：
        // relay.setUpstream 只影响新连接，不重启浏览器、不打断正在跑的页面。
        case 'profile.setRelayUpstream': {
            const profileId = String(params?.profileId || '').trim();
            const proxyId = String(params?.proxyId || '').trim();
            const profile = state.profiles.find((item) => item.id === profileId);
            if (!profile) throw new RpcError(404, 'Profile not found.');
            const target = proxyId
                ? state.proxies.find((item) => item.id === proxyId)
                : state.proxies.filter((item) => String(item.last_country || '').toUpperCase() === String(params?.region || '').toUpperCase())[params?.index || 0];
            if (!target) throw new RpcError(404, 'Proxy not found.');
            const entry = activeLocalProcesses.get(profileId);
            const relay = pinnedRelays.get(profileId) || entry?.relay || entry?.session?.relay || null;
            if (!relay || typeof relay.setUpstream !== 'function') {
                throw new RpcError(409, '该环境没有可热切的本地中继（请先启动环境）', 'no_relay');
            }
            const ok = relay.setUpstream({
                host: target.host,
                port: target.port,
                kind: target.kind,
                username: target.username,
                password: target.password
            });
            if (!ok) throw new RpcError(409, '协议不一致，无法热切（socks5↔http 需要重启环境）', 'relay_kind_mismatch');
            relay.isPinnedRelay = true;
            if (entry) {
                entry.networkProxy = target;
            }
            for (const cacheKey of [...launchBundleCache.keys()]) {
                if (cacheKey.includes(`"${profileId}"`)) {
                    launchBundleCache.delete(cacheKey);
                }
            }
            profile.proxy_id = target.id;
            profile.allow_no_proxy = false;
            saveState(state);
            return { ok: true, profileId, proxy: { id: target.id, host: target.host, port: target.port, kind: target.kind, last_country: target.last_country } };
        }

        // 用环境里存的账号密码 + TOTP 走一遍 Google 登录（会话过期时用）
        case 'profile.googleSignIn': {
            const profileId = String(params?.profileId || '').trim();
            const profile = state.profiles.find((item) => item.id === profileId);
            if (!profile) throw new RpcError(404, 'Profile not found.');
            const email = String(params?.email || profile.account_email || '').trim();
            const password = String(params?.password || profile.account_password || '');
            if (!email || !password) throw new RpcError(400, '该环境没有保存账号密码', 'no_credentials');
            const totp = computeTotpCode(params?.totp || profile.account_totp || '');
            const entry = activeLocalProcesses.get(profileId);
            const page = entry?.pwContext?.pages?.().slice(-1)[0];
            if (!page) throw new RpcError(409, '请先打开该环境的浏览器窗口', 'no_page');
            const steps = [];
            const url1 = await page.goto('https://accounts.google.com/ServiceLogin?hl=en', { waitUntil: 'domcontentloaded', timeout: 45000 }).catch(() => null);
            await new Promise((r) => setTimeout(r, 3500));
            let href = page.url();
            steps.push({ step: 'open', url: href.slice(0, 90) });

            if (/signin\/identifier/.test(href)) {
                await page.locator('input[name="identifier"]').first().fill(email, { timeout: 15000 });
                await page.getByRole('button', { name: /next/i }).first().click({ timeout: 15000 }).catch(async () => {
                    await page.keyboard.press('Enter');
                });
                await new Promise((r) => setTimeout(r, 4000));
                href = page.url();
                steps.push({ step: 'identifier', url: href.slice(0, 90) });
            }
            if (/challenge\/pwd/.test(href)) {
                await page.locator('input[name="Passwd"]').first().fill(password, { timeout: 15000 });
                await page.getByRole('button', { name: /next/i }).first().click({ timeout: 15000 }).catch(async () => {
                    await page.keyboard.press('Enter');
                });
                await new Promise((r) => setTimeout(r, 4500));
                href = page.url();
                steps.push({ step: 'password', url: href.slice(0, 90) });
            }
            if (/challenge\/totp|challenge\/ipp|challenge\/otp/.test(href) && totp) {
                const otpInput = page.locator('input[name="totpPin"], input[type="tel"], input[autocomplete="one-time-code"]').first();
                await otpInput.fill(totp, { timeout: 15000 }).catch(() => {});
                await page.getByRole('button', { name: /next|verify/i }).first().click({ timeout: 15000 }).catch(async () => {
                    await page.keyboard.press('Enter');
                });
                await new Promise((r) => setTimeout(r, 4500));
                href = page.url();
                steps.push({ step: 'totp', url: href.slice(0, 90) });
            }
            const signedIn = !/signin|challenge/.test(href);
            return { ok: signedIn, url: href.slice(0, 120), steps, totpUsed: Boolean(totp) };
        }

        case 'profile.qrRpcLog':
            return { ok: true, entries: activeLocalProcesses.get(String(params?.profileId || '').trim())?.qrRpcLog || [] };

        // Drive the challenge's own phone form once so the backend answer becomes observable.
        case 'profile.qrSubmitProbe': {
            const target = activeLocalProcesses.get(String(params?.profileId || '').trim());
            if (!target?.pwContext) throw new RpcError(409, '请先打开该环境的浏览器窗口');
            const pages = target.pwContext.pages?.() || [];
            const page = pages.filter((p) => {
                try { return p.url().includes('/challenge/iap'); } catch { return false; }
            }).pop();
            if (!page) throw new RpcError(409, '当前没有 /challenge/iap 验证页');
            attachQrRpcLog(page, target);
            target.qrRpcLog = [];
            const number = String(params?.phone || '000000000');
            let filled = false;
            try {
                const input = page.locator('input[type="tel"], input[name="identifier"]').first();
                await input.fill(number, { timeout: 8000 });
                filled = true;
                await page.getByRole('button', { name: /next|下一步/i }).first().click({ timeout: 8000 });
            } catch (err) {
                console.warn(`[Camoufox Studio] QR submit probe could not drive the form: ${String(err?.message || err).split('\n')[0]}`);
            }
            await new Promise((resolve) => setTimeout(resolve, 8000));
            return { ok: true, filled, phone: number, url: safePageHref(page), entries: target.qrRpcLog || [] };
        }

        // Cloud Console → Cloud Shell → Verify: the canonical (upstream-documented) way to obtain a
        // QR challenge whose `uplevelingstep/selection` redirect Google does not re-intercept.
        case 'profile.openVerifyChallenge': {
            const target = activeLocalProcesses.get(String(params?.profileId || '').trim());
            if (!target?.pwContext) {
                throw new RpcError(409, '请先打开该环境的浏览器窗口后再执行二维码转短信');
            }
            const entry = await openCloudShellVerifyChallenge(target);
            return { ok: true, url: entry.url, reused: false };
        }

        case 'autofill_profile': {
            const p = state.profiles.find((x) => x.id === params.profileId);
            if (!p) throw new RpcError(404, 'Profile not found.');
            const field = String(params.field || 'email');
            let value = '';
            if (field === 'email') value = String(p.account_email || '').trim();
            else if (field === 'password') value = String(p.account_password || '');
            else if (field === 'totp') {
                const secret = String(p.account_totp || '').trim();
                if (!secret) throw new RpcError(400, '该环境未配置 2FA 密钥');
                value = generateTotp(secret, 0);
            } else {
                throw new RpcError(400, `Unsupported autofill field: ${field}`);
            }
            if (!value) throw new RpcError(400, `该环境未填写对应的 ${field} 字段`);

            const entry = activeLocalProcesses.get(p.id);
            const liveMap = entry?.pid ? cachedOsProfilePids.map : await refreshRunningProfilePidsAsync(true);
            const targetPid = entry?.pid || entry?.child?.pid || liveMap.get(p.id) || null;
            if (!targetPid || !isPidAlive(targetPid)) {
                throw new RpcError(409, '请先打开该环境的浏览器窗口后再使用自动输入');
            }

            if (process.platform === 'darwin') {
                const pyPaste = `
import AppKit, subprocess, sys, time
pid = int(sys.argv[1])
text = sys.stdin.read()
pb = AppKit.NSPasteboard.generalPasteboard()
prev = pb.stringForType_(AppKit.NSPasteboardTypeString)
pb.clearContents()
pb.setString_forType_(text, AppKit.NSPasteboardTypeString)
app = AppKit.NSRunningApplication.runningApplicationWithProcessIdentifier_(pid)
if app:
    app.activateWithOptions_(3)
time.sleep(0.18)
res = subprocess.run(["osascript", "-e", 'tell application "System Events" to keystroke "v" using command down'], check=False, capture_output=True, text=True)
time.sleep(0.35)
if prev is not None and pb.stringForType_(AppKit.NSPasteboardTypeString) == text:
    pb.clearContents()
    pb.setString_forType_(prev, AppKit.NSPasteboardTypeString)
if res.returncode != 0:
    sys.stderr.write(res.stderr or f"osascript exited with code {res.returncode}\\n")
    sys.exit(res.returncode)
`;
                const pyBin = fs.existsSync('/usr/bin/python3') ? '/usr/bin/python3' : '/opt/homebrew/bin/python3';
                const pasteResult = await new Promise((resolve) => {
                    let stderr = '';
                    const proc = spawn(pyBin, ['-c', pyPaste, String(targetPid)], { stdio: ['pipe', 'ignore', 'pipe'] });
                    proc.stderr?.on('data', (chunk) => { stderr += String(chunk || ''); });
                    proc.on('error', (err) => resolve({ ok: false, code: -1, error: err?.message || String(err) }));
                    proc.on('close', (code) => resolve({
                        ok: code === 0,
                        code: code ?? -1,
                        error: code === 0 ? null : (stderr.trim().split('\n')[0] || `autofill helper exited with code ${code}`)
                    }));
                    try {
                        proc.stdin.end(value);
                    } catch (err) {
                        resolve({ ok: false, code: -1, error: err?.message || String(err) });
                    }
                });
                if (!pasteResult.ok) {
                    return { ok: false, field, error: pasteResult.error || 'Autofill failed' };
                }
            }
            return { ok: true, field };
        }

        case 'import_accounts_batch': {
            const rawItems = Array.isArray(params.items) ? params.items : [];
            if (rawItems.length === 0) throw new RpcError(400, '没有可导入的账号条目');

            let targetProjectId = params.projectId || null;
            const newProjectName = String(params.projectNameNew || '').trim();
            if (newProjectName) {
                let proj = state.projects.find((x) => x.name.toLowerCase() === newProjectName.toLowerCase());
                if (!proj) {
                    proj = { id: crypto.randomUUID(), name: newProjectName, origin: 'local' };
                    state.projects.push(proj);
                    appendAudit(state, 'project.create', proj.id, { name: proj.name });
                    saveState(state);
                }
                targetProjectId = proj.id;
            }

            const defaultStartUrls = Array.isArray(params.startUrls) && params.startUrls.length > 0
                ? params.startUrls
                : ['https://accounts.google.com'];
            const autoGeo = params.autoGeo !== false;

            const probeProxyGeo = (parsedProxy) => probeExitThroughProxy(parsedProxy, 7);

            const pool = getStudioRandomPresetPool({
                targetOs: params.os || (!CLOUD_MODE && process.platform === 'darwin' ? 'macos' : null),
                cloudMode: CLOUD_MODE,
                headless: Boolean(params.headless)
            });
            const usedPresetIds = new Set(state.profiles.map((x) => x.persona_id));

            const created = [];
            const failed = [];

            for (let i = 0; i < rawItems.length; i++) {
                const item = rawItems[i] || {};
                const email = String(item.email || '').trim();
                const password = String(item.password || '');
                const totp = String(item.totp || '').replace(/\s+/g, '').trim();
                const proxyLine = String(item.proxyLine || '').trim();
                if (!email && !password && !totp) continue;

                try {
                    let useProxyId = params.defaultProxyId || null;
                    let geo = null;

                    if (proxyLine) {
                        const parsed = parseSingleProxyLine(proxyLine);
                        if (parsed) {
                            if (autoGeo) {
                                geo = await probeProxyGeo(parsed);
                            }
                            const finalKind = geo?.kind || parsed.kind || 'socks5';
                            const dupPx = state.proxies.find((x) => x.host === parsed.host && Number(x.port) === Number(parsed.port));
                            const savedPx = await handleRpc('save_proxy', {
                                proxy: {
                                    id: dupPx?.id,
                                    name: geo?.country ? `${geo.country}${geo.city ? ` ${geo.city}` : ''} · ${parsed.host}` : `${parsed.host}:${parsed.port}`,
                                    kind: finalKind,
                                    host: parsed.host,
                                    port: parsed.port,
                                    username: parsed.username,
                                    password: parsed.password,
                                    last_country: geo?.country || null,
                                    last_ip: geo?.ip || null,
                                    last_timezone: geo?.timezone || null
                                }
                            });
                            useProxyId = savedPx.id;
                        }
                    } else if (useProxyId) {
                        const pxObj = state.proxies.find((x) => x.id === useProxyId);
                        if (pxObj) {
                            geo = {
                                country: pxObj.last_country || null,
                                timezone: pxObj.last_timezone || null
                            };
                        }
                    }

                    const unused = pool.filter((x) => !usedPresetIds.has(x.presetId));
                    const chosen = (unused.length ? unused : pool)[i % (unused.length ? unused.length : pool.length)];
                    usedPresetIds.add(chosen.presetId);

                    const countryCode = geo?.country ? String(geo.country).toUpperCase() : null;
                    const countryGeo = countryCode ? resolveCountryGeoProfile(countryCode) : null;
                    const langs = countryGeo?.primaryLang
                        ? expandCompatibleLanguages(countryGeo.primaryLang)
                        : ['en-US', 'en'];
                    const tz = geo?.timezone || countryGeo?.timeZone || null;
                    const tags = ['imported'];
                    if (countryCode) tags.push(countryCode.toLowerCase());
                    if (totp) tags.push('2fa');

                    const savedProf = await handleRpc('save_profile', {
                        profile: {
                            name: String(item.name || '').trim() || email || `Account ${i + 1}`,
                            account_email: email,
                            account_password: password,
                            account_totp: totp,
                            project_id: targetProjectId,
                            persona_id: chosen.presetId,
                            proxy_id: useProxyId,
                            allow_no_proxy: !useProxyId,
                            // When autoGeo is true, keep timezone/languages/ui_locale unpinned (null/omitted)
                            // so resolveProfileGeoAndLocale dynamically follows the proxy's live exit geo!
                            timezone: autoGeo ? null : tz,
                            languages: autoGeo ? null : langs,
                            overrides: autoGeo ? {} : { ui_locale: langs[0] },
                            start_urls: defaultStartUrls,
                            tags,
                            notes: [countryCode ? `${countryCode}${geo?.city ? ` ${geo.city}` : ''}` : null, tz, totp ? '含 2FA 密钥' : null].filter(Boolean).join(' · ')
                        }
                    });
                    created.push({ id: savedProf.id, email, country: countryCode, timezone: tz, hasTotp: Boolean(totp) });
                } catch (err) {
                    failed.push({ index: i + 1, email, error: err?.message || 'Import failed' });
                }
            }
            return { created, failed };
        }

        case 'profile_usage': {
            const dir = resolveSafeProfilePath(profilesDir, params.id);
            let total = 0;
            let files = 0;
            const walk = (target) => {
                if (!fs.existsSync(target)) return;
                for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
                    const full = path.join(target, entry.name);
                    if (entry.isDirectory()) walk(full);
                    else {
                        files++;
                        total += fs.statSync(full).size;
                    }
                }
            };
            try { walk(dir); } catch { /* ignore */ }
            return { total, cache: 0, keep: total, files };
        }

        case 'trim_profile':
            return { bytes: 0, removed: [] };

        // ---- Proxies -------------------------------------------------------
        case 'proxies':
            return state.proxies;

        case 'save_proxy': {
            const incoming = params.proxy || {};
            const existing = incoming.id ? state.proxies.find((x) => x.id === incoming.id) : null;
            const id = existing ? existing.id : crypto.randomUUID();
            const nextKind = normalizeProxyKind(incoming.kind || existing?.kind || 'http');
            const nextHost = String(incoming.host || '').trim();
            const nextPort = Number(incoming.port) || 0;
            const nextUsername = incoming.username ?? null;
            const nextPassword = incoming.password ?? null;
            const endpointChanged = Boolean(
                existing &&
                !proxyEndpointMatches(
                    { kind: nextKind, host: nextHost, port: nextPort, username: nextUsername, password: nextPassword },
                    existing
                )
            );
            const incomingHasFreshIp = Boolean(
                incoming.last_ip &&
                String(incoming.last_ip).trim() &&
                String(incoming.last_ip).trim() !== String(existing?.last_ip || '').trim()
            );
            const clearStaleGeo = endpointChanged && !incomingHasFreshIp;
            const ipChanged = Boolean(
                existing &&
                incomingHasFreshIp &&
                String(incoming.last_ip).trim() !== String(existing.last_ip || '').trim()
            );
            const record = {
                id,
                name: String(incoming.name || '').trim() || `${nextHost}:${nextPort}`,
                kind: nextKind,
                host: nextHost,
                port: nextPort,
                username: nextUsername,
                password: nextPassword,
                last_country: clearStaleGeo
                    ? null
                    : (incoming.last_country !== undefined ? incoming.last_country : (existing?.last_country ?? null)),
                last_ip: clearStaleGeo
                    ? null
                    : (incoming.last_ip !== undefined ? incoming.last_ip : (existing?.last_ip ?? null)),
                last_timezone: clearStaleGeo
                    ? null
                    : (incoming.last_timezone !== undefined ? incoming.last_timezone : (existing?.last_timezone ?? null)),
                last_lat: (clearStaleGeo || ipChanged)
                    ? (incoming.last_lat !== undefined ? incoming.last_lat : null)
                    : (incoming.last_lat !== undefined ? incoming.last_lat : (existing?.last_lat ?? null)),
                last_lon: (clearStaleGeo || ipChanged)
                    ? (incoming.last_lon !== undefined ? incoming.last_lon : null)
                    : (incoming.last_lon !== undefined ? incoming.last_lon : (existing?.last_lon ?? null)),
                last_reputation: (clearStaleGeo || ipChanged)
                    ? (incoming.last_reputation !== undefined ? incoming.last_reputation : null)
                    : (incoming.last_reputation !== undefined ? incoming.last_reputation : (existing?.last_reputation ?? null)),
                rotate_url: incoming.rotate_url ?? existing?.rotate_url ?? null,
                checker_url: incoming.checker_url ?? existing?.checker_url ?? null
            };
            if (!record.host || !record.port) {
                throw new RpcError(400, 'Proxy host and port are required.');
            }
            if (STRICT_NO_DIRECT_EGRESS || CLOUD_MODE) {
                await assertPublicProxyHostForCloud(record.host, {
                    strictMode: true,
                    label: 'Proxy host'
                });
                if (record.rotate_url) {
                    await assertPublicHttpUrlForCloud(record.rotate_url, {
                        strictMode: true,
                        label: 'Proxy rotate_url'
                    });
                }
                if (record.checker_url) {
                    await assertPublicHttpUrlForCloud(record.checker_url, {
                        strictMode: true,
                        label: 'Proxy checker_url'
                    });
                }
            }
            if (existing) {
                Object.assign(existing, record);
            } else {
                state.proxies.unshift(record);
            }
            syncProxiesTxt(state);
            appendAudit(state, existing ? 'proxy.update' : 'proxy.create', id, { display: `${record.kind}://${record.host}:${record.port}` });
            saveState(state);
            return { id };
        }

        case 'delete_proxy': {
            state.proxies = state.proxies.filter((x) => x.id !== params.id);
            for (const p of state.profiles) {
                if (p.proxy_id === params.id) p.proxy_id = null;
            }
            syncProxiesTxt(state);
            appendAudit(state, 'proxy.delete', params.id);
            saveState(state);
            return { ok: true };
        }

        case 'parse_proxy_line':
            return parseSingleProxyLine(params.line);

        case 'sniff_proxy_kind':
            return sniffProxyProtocol(String(params.host || ''), Number(params.port) || 0);

        case 'import_proxies': {
            const lines = String(params.text || '').split(/\r?\n/);
            const prefix = String(params.namePrefix || '').trim();
            const saved = [];
            const rejected = [];
            for (let idx = 0; idx < lines.length; idx += 1) {
                const raw = lines[idx];
                const lineNum = idx + 1;
                const trimmed = raw.trim();
                if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;
                const parsed = parseSingleProxyLine(trimmed);
                if (!parsed) {
                    rejected.push({ line: lineNum, error: 'Unrecognized proxy format' });
                    continue;
                }
                if (STRICT_NO_DIRECT_EGRESS || CLOUD_MODE) {
                    try {
                        await assertPublicProxyHostForCloud(parsed.host, {
                            strictMode: true,
                            label: 'Proxy host'
                        });
                    } catch (err) {
                        rejected.push({ line: lineNum, error: err?.message || 'Proxy host blocked' });
                        continue;
                    }
                }
                // Reuse existing proxy with identical endpoint + credentials to avoid duplicates on paste
                const dup = state.proxies.find((x) =>
                    String(x.host || '').toLowerCase() === parsed.host.toLowerCase() &&
                    Number(x.port) === parsed.port &&
                    (x.username || null) === (parsed.username || null) &&
                    (x.password || null) === (parsed.password || null) &&
                    (parsed.shape !== 'Url' || x.kind === parsed.kind)
                );
                if (dup) {
                    saved.push({ id: dup.id, line: lineNum, host: dup.host, port: dup.port, shape: parsed.shape });
                    continue;
                }
                const id = crypto.randomUUID();
                state.proxies.push({
                    id,
                    name: prefix ? `${prefix} ${saved.length + 1}` : `${parsed.host}:${parsed.port}`,
                    kind: parsed.kind,
                    host: parsed.host,
                    port: parsed.port,
                    username: parsed.username,
                    password: parsed.password,
                    last_country: null,
                    last_ip: null,
                    last_timezone: null,
                    rotate_url: null,
                    checker_url: null
                });
                saved.push({ id, line: lineNum, host: parsed.host, port: parsed.port, shape: parsed.shape });
            }
            if (saved.length > 0) {
                syncProxiesTxt(state);
                appendAudit(state, 'proxy.import', null, { count: saved.length });
                saveState(state);
            }
            return { saved, rejected };
        }

        case 'check_proxy': {
            const diag = await diagnoseProxyTarget(state, { url: params.url, proxyId: params.proxyId });
            const connectStep = diag.steps.find((s) => s.step === 'connect');
            return {
                ok: diag.ok,
                error: diag.ok ? undefined : (diag.notes[0]?.detail || 'Proxy check failed'),
                error_code: diag.ok ? null : (diag.notes[0]?.code || 'connect_failed'),
                ip: diag.exit.ip || undefined,
                country: diag.exit.country || undefined,
                city: diag.exit.city || undefined,
                timezone: diag.exit.timezone || undefined,
                org: diag.exit.org || undefined,
                ms: connectStep?.ms ?? undefined,
                reputation: diag.reputation || null
            };
        }

        case 'diagnose_proxy':
            return diagnoseProxyTarget(state, { url: params.url, proxyId: params.proxyId });

        case 'check_ip_reputation': {
            const rawUrl = String(params.url || '').trim();
            const saved = params.proxyId ? state.proxies.find((x) => x.id === params.proxyId) : null;
            let target = null;
            if (rawUrl) {
                target = parseSingleProxyLine(rawUrl);
            } else if (saved) {
                target = {
                    kind: saved.kind,
                    host: saved.host,
                    port: saved.port,
                    username: saved.username || null,
                    password: saved.password || null
                };
            }
            if (target && (STRICT_NO_DIRECT_EGRESS || CLOUD_MODE)) {
                await assertPublicProxyHostForCloud(target.host, { strictMode: true, label: 'Proxy host' });
            }
            let resolvedIp = params.ip && net.isIP(String(params.ip).trim()) ? String(params.ip).trim() : null;
            let exitTimezone = saved?.last_timezone || null;
            if (!resolvedIp && target) {
                if (saved?.last_ip && net.isIP(saved.last_ip) && !params.force && (!rawUrl || proxyEndpointMatches(target, saved))) {
                    resolvedIp = saved.last_ip;
                } else {
                    const exitGeo = await probeExitThroughProxy(target, 7);
                    if (exitGeo?.ip) {
                        resolvedIp = exitGeo.ip;
                        exitTimezone = exitGeo.timezone || exitTimezone;
                        if (saved && (!rawUrl || proxyEndpointMatches(target, saved))) {
                            saved.last_ip = exitGeo.ip;
                            if (exitGeo.country) saved.last_country = String(exitGeo.country).trim().toUpperCase();
                            if (exitGeo.timezone) saved.last_timezone = String(exitGeo.timezone).trim();
                        }
                    }
                }
            }
            const reputation = await checkIpReputation({
                ip: resolvedIp,
                proxy: target,
                exitTimezone,
                expectedTimezone: params.expectedTimezone || null,
                force: Boolean(params.force),
                timeoutSec: 7
            });
            if (saved && reputation && (!rawUrl || proxyEndpointMatches(target, saved))) {
                saved.last_reputation = reputation;
                if (reputation.ip && !saved.last_ip) saved.last_ip = reputation.ip;
                saveState(state);
            }
            return {
                ok: Boolean(reputation && reputation.sourcesAvailable > 0),
                ip: reputation?.ip || resolvedIp || null,
                reputation
            };
        }

        case 'rotate_proxy': {
            const px = state.proxies.find((x) => x.id === params.id);
            if (!px?.rotate_url) {
                return { ok: false, error: 'No rotation URL configured for this proxy.', error_code: 'no_rotate_url' };
            }
            if (STRICT_NO_DIRECT_EGRESS || CLOUD_MODE) {
                await assertPublicHttpUrlForCloud(px.rotate_url, {
                    strictMode: true,
                    label: 'Proxy rotate_url'
                });
            }
            try {
                const resp = await fetch(px.rotate_url, {
                    redirect: (STRICT_NO_DIRECT_EGRESS || CLOUD_MODE) ? 'manual' : 'follow',
                    signal: AbortSignal.timeout(8000)
                });
                if ((STRICT_NO_DIRECT_EGRESS || CLOUD_MODE) && resp.status >= 300 && resp.status < 400) {
                    throw new RpcError(403, 'Redirect responses are blocked for rotate_url in strict/cloud egress mode.', 'ssrf_blocked');
                }
                if (resp.ok) {
                    px.last_ip = null;
                    px.last_country = null;
                    px.last_timezone = null;
                    px.last_lat = null;
                    px.last_lon = null;
                    px.last_reputation = null;
                    saveState(state);
                }
                return { ok: resp.ok, status: resp.status, error: resp.ok ? undefined : `HTTP ${resp.status}` };
            } catch (err) {
                if (err instanceof RpcError) throw err;
                return { ok: false, error: err.message, error_code: 'rotate_failed' };
            }
        }

        // ---- Credentials / Bookmarks / Templates / Blocklists / Cookies ----
        case 'credentials':
            return state.credentials[params.profileId] || [];

        case 'save_credential': {
            const c = params.credential || {};
            const list = state.credentials[c.profile_id] || [];
            const id = c.id || crypto.randomUUID();
            const existing = list.find((x) => x.id === id);
            const record = { ...c, id };
            if (existing) Object.assign(existing, record);
            else list.push(record);
            state.credentials[c.profile_id] = list;
            saveState(state);
            return { id };
        }

        case 'delete_credential': {
            const list = state.credentials[params.profileId] || [];
            state.credentials[params.profileId] = list.filter((x) => x.id !== params.id);
            saveState(state);
            return { ok: true };
        }

        case 'totp_code': {
            const list = state.credentials[params.profileId] || [];
            const cred = list.find((x) => x.id === params.id);
            if (!cred?.totp) throw new RpcError(404, 'TOTP seed not found');
            const seconds_remaining = 30 - (Math.floor(Date.now() / 1000) % 30);
            return {
                code: generateTotp(cred.totp, 0),
                seconds_remaining,
                next: generateTotp(cred.totp, 1)
            };
        }

        case 'bookmarks_list':
            return { sets: state.bookmarks };

        case 'bookmarks_save': {
            const set = params.set || {};
            const id = set.id || crypto.randomUUID();
            const existing = state.bookmarks.find((x) => x.id === id);
            const record = { ...set, id };
            if (existing) Object.assign(existing, record);
            else state.bookmarks.push(record);
            saveState(state);
            return { id };
        }

        case 'bookmarks_delete':
            state.bookmarks = state.bookmarks.filter((x) => x.id !== params.id);
            saveState(state);
            return { ok: true };

        case 'templates':
            return state.templates;

        case 'save_template': {
            const tpl = params.template;
            state.templates = state.templates.filter((t) => t.name !== tpl.name);
            state.templates.push(tpl);
            saveState(state);
            return { saved: tpl.name };
        }

        case 'delete_template':
            state.templates = state.templates.filter((t) => t.name !== params.name);
            saveState(state);
            return { ok: true };

        case 'blocklists':
            return Object.entries(state.blocklists).map(([name, text]) => {
                const lines = String(text).split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
                return {
                    name,
                    domains: lines.filter((l) => !l.startsWith('@')).length,
                    allow_only: lines[0] === '@allow-only',
                    local: lines[0] === '@local'
                };
            });

        case 'read_blocklist':
            return { name: params.name, text: state.blocklists[params.name] || '' };

        case 'save_blocklist': {
            state.blocklists[params.name] = String(params.text || '');
            saveState(state);
            const all = await handleRpc('blocklists');
            return all.find((x) => x.name === params.name);
        }

        case 'delete_blocklist':
            delete state.blocklists[params.name];
            saveState(state);
            return { ok: true };

        case 'export_cookies': {
            const profileDir = resolveSafeProfilePath(profilesDir, params.id);
            const storagePath = path.join(profileDir, 'storage-state.json');
            try {
                const parsed = JSON.parse(readPrivateFile(storagePath, 'utf8', { requireOwner: true }));
                return { cookies: Array.isArray(parsed.cookies) ? parsed.cookies : [] };
            } catch {
                return { cookies: state.cookies[params.id] || [] };
            }
        }

        case 'import_cookies': {
            const cookies = Array.isArray(params.cookies) ? params.cookies : [];
            state.cookies[params.id] = cookies;
            saveState(state);
            return { imported: cookies.length, session_only: 0, skipped: 0 };
        }

        case 'extensions': {
            const rawList = state.extensions[params.profileId] || [];
            return rawList.map((e) => ({
                id: e.id,
                name: e.name,
                version: e.version,
                path: e.path
            }));
        }

        case 'all_extensions':
        case 'all_extensions_with': {
            const map = new Map();
            for (const [profId, list] of Object.entries(state.extensions || {})) {
                const prof = (state.profiles || []).find((p) => p.id === profId);
                const profName = prof?.name || profId;
                for (const ext of list || []) {
                    if (!map.has(ext.id)) {
                        map.set(ext.id, {
                            id: ext.id,
                            name: ext.name,
                            version: ext.version,
                            profiles: []
                        });
                    }
                    map.get(ext.id).profiles.push({
                        id: profId,
                        name: profName,
                        version: ext.version
                    });
                }
            }
            return Array.from(map.values());
        }

        case 'extension_catalogue': {
            return readExtensionCatalogue();
        }

        case 'install_extension_from_store':
        case 'install_extension_from_store_team': {
            const extId = String(params.extId || '').trim();
            const targetIds = Array.isArray(params.profileIds) ? params.profileIds : [];
            const catalogue = readExtensionCatalogue();
            const catEntry = catalogue.find((c) => c.id === extId);
            const extDir = resolveExtensionDir(extId);
            if (!extDir) {
                throw new RpcError(404, `Extension "${extId}" not found in catalogue.`);
            }
            let extMeta = { id: extId, name: catEntry?.name || extId, version: '1.2.0', path: extDir };
            try {
                const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
                extMeta.name = manifest.name || extMeta.name;
                extMeta.version = manifest.version || extMeta.version;
            } catch {}

            const installed = [];
            const skipped = [];
            for (const pid of targetIds) {
                if (activeSet.has(pid)) {
                    skipped.push({ id: pid, reason: 'open' });
                    continue;
                }
                if (!state.extensions[pid]) state.extensions[pid] = [];
                state.extensions[pid] = state.extensions[pid].filter((x) => x.id !== extId);
                state.extensions[pid].push(extMeta);
                installed.push(pid);
            }
            appendAudit(state, 'extension.install_store', extId, { name: extMeta.name, installed, skipped });
            saveState(state);
            return {
                extension: extMeta,
                installed,
                skipped,
                routes: installed.length
            };
        }

        case 'install_extension': {
            const pid = String(params.profileId || '').trim();
            const prof = state.profiles.find((p) => p.id === pid);
            if (!prof) throw new RpcError(404, 'Profile not found.');
            const resolved = resolveManualExtensionPackage(params);
            const extMeta = { id: resolved.id, name: resolved.name, version: resolved.version, path: resolved.path };
            if (!state.extensions[pid]) state.extensions[pid] = [];
            state.extensions[pid] = state.extensions[pid].filter((x) => x.id !== extMeta.id);
            state.extensions[pid].push(extMeta);
            appendAudit(state, 'extension.install', extMeta.id, { profileId: pid, name: extMeta.name });
            saveState(state);
            return { ...extMeta, key_source: resolved.key_source || 'saved' };
        }

        case 'install_extension_many': {
            const targetIds = Array.isArray(params.profileIds) ? params.profileIds : [];
            const resolved = resolveManualExtensionPackage(params);
            const extMeta = { id: resolved.id, name: resolved.name, version: resolved.version, path: resolved.path };
            const installed = [];
            const skipped = [];
            for (const pid of targetIds) {
                if (activeSet.has(pid)) {
                    skipped.push({ id: pid, reason: 'open' });
                    continue;
                }
                if (!state.extensions[pid]) state.extensions[pid] = [];
                state.extensions[pid] = state.extensions[pid].filter((x) => x.id !== extMeta.id);
                state.extensions[pid].push(extMeta);
                installed.push(pid);
            }
            appendAudit(state, 'extension.install_many', extMeta.id, { name: extMeta.name, installed, skipped });
            saveState(state);
            return {
                extension: extMeta,
                installed,
                skipped,
                key_source: resolved.key_source || 'saved'
            };
        }

        case 'remove_extension': {
            const pid = String(params.profileId || '').trim();
            const extId = String(params.id || '').trim();
            if (state.extensions[pid]) {
                state.extensions[pid] = state.extensions[pid].filter((x) => x.id !== extId);
            }
            if (!activeSet.has(pid) && pid && extId) {
                try {
                    const geckoId = getExtensionGeckoId(extId);
                    const browserDataDir = path.join(getDefaultProfilesDirectory(), pid, 'browser-data');
                    const targetXpi = path.join(browserDataDir, 'extensions', `${geckoId}.xpi`);
                    if (fs.existsSync(targetXpi)) {
                        fs.rmSync(targetXpi, { force: true });
                        for (const staleFile of [
                            path.join(browserDataDir, 'addonStartup.json.lz4'),
                            path.join(browserDataDir, 'startupCache', 'addonStartup.json.lz4'),
                            path.join(browserDataDir, 'startupCache', 'webext.sc.lz4')
                        ]) {
                            try { if (fs.existsSync(staleFile)) fs.rmSync(staleFile, { force: true }); } catch {}
                        }
                    }
                } catch {}
            }
            appendAudit(state, 'extension.remove', extId, { profileId: pid });
            saveState(state);
            return { ok: true };
        }

        case 'copy_extension_with_state': {
            const fromId = String(params.fromProfileId || '').trim();
            const extId = String(params.extId || '').trim();
            const targetIds = Array.isArray(params.profileIds) ? params.profileIds : [];
            const sourceExt = (state.extensions[fromId] || []).find((x) => x.id === extId);
            if (!sourceExt) throw new RpcError(404, 'not_installed');
            const installed = [];
            const skipped = [];
            for (const pid of targetIds) {
                if (activeSet.has(pid)) {
                    skipped.push({ id: pid, reason: 'open' });
                    continue;
                }
                if (!state.extensions[pid]) state.extensions[pid] = [];
                state.extensions[pid] = state.extensions[pid].filter((x) => x.id !== extId);
                state.extensions[pid].push({ ...sourceExt });
                installed.push(pid);
            }
            saveState(state);
            return {
                extension: sourceExt,
                installed,
                skipped
            };
        }

        // ---- Background status stubs for Fury UI polling -------------------
        case 'warm_status':
        case 'farm_due':
            return [];

        case 'warm_defaults':
            return { urls: ['https://example.com', 'https://news.ycombinator.com'] };

        case 'farm_list':
            return { now_ms: Date.now(), farms: [] };

        case 'mirror_status':
            return { active: false, typing: false, members: [], mirrored: 0 };

        case 'audit':
            return state.audit;

        case 'assistants_state':
            return {
                agent: null,
                agent_problem: null,
                clients: [],
                claude_code: null,
                snippet: null,
                skill_installed: false,
                skill_path: ''
            };

        // ---- Camoufox Suite Lab (Donut-inspired components) ----------------
        case 'suite_overview': {
            const camoufoxReady = isCamoufoxModuleResolvable();
            const localBrowser = detectLocalBrowser();
            const traffic = collectTrafficSummary();
            const history = readResultsHistory();
            const envCfg = readEditableEnv();
            let recordingCount = 0;
            for (const entry of activeLocalProcesses.values()) {
                if (isSessionActivelyRecording(entry)) recordingCount++;
            }
            return {
                profileCount: state.profiles.length,
                runningCount: activeSet.size,
                recordingCount,
                projectCount: state.projects.length,
                proxyCount: state.proxies.length,
                presetCount: getStudioUsablePresets().length,
                camoufoxSdkReady: Boolean(camoufoxReady && localBrowser?.kind === 'camoufox'),
                isAntidetectEngine: localBrowser?.kind === 'camoufox',
                baselineStatus: localBrowser?.kind === 'camoufox' ? 'ready' : baselineInstallState.status,
                baselineError: baselineInstallState.error,
                browserLauncher: localBrowser
                    ? { kind: localBrowser.kind, label: localBrowser.label, version: localBrowser.version || null }
                    : null,
                stateDir,
                profilesDir,
                profileService: envCfg.values.PROFILE_SERVICE || process.env.PROFILE_SERVICE || 'camoufox',
                lastCoherence: state.lastCoherence,
                traffic,
                recentResultsCount: history.results.length,
                summaryStats: history.summary?.stats || null
            };
        }

        case 'suite_ensure_baseline': {
            const installed = await ensureCamoufoxEngineInstalledBackground();
            return {
                ok: true,
                status: 'ready',
                browser: installed ? { kind: installed.kind, label: installed.label, version: installed.version || null } : null
            };
        }

        case 'suite_presets':
            return getStudioUsablePresets().map((p) => {
                const [donorVendor, donorRenderer] = selectFpgenDonorWebglTuple(
                    p.os,
                    p.webgl.unmaskedVendor,
                    p.webgl.unmaskedRenderer
                );
                return {
                    presetId: p.presetId,
                    os: p.os,
                    category: p.category,
                    deviceModel: p.deviceModel,
                    cpuModel: p.cpuModel,
                    gpuModel: p.gpuModel,
                    hardwareConcurrency: (p.os === 'macos' && /^Apple\s+M\d/i.test(String(p.webgl.unmaskedRenderer)))
                        ? clampAppleSiliconCores(p.hardwareConcurrency)
                        : p.hardwareConcurrency,
                    ramGb: p.ramGb,
                    storageGb: p.storageGb,
                    architecture: p.architecture,
                    osVersion: p.osVersion,
                    screen: p.screen,
                    webgl: {
                        ...p.webgl,
                        unmaskedVendor: donorVendor || p.webgl.unmaskedVendor,
                        unmaskedRenderer: donorRenderer || p.webgl.unmaskedRenderer
                    }
                };
            });

        case 'suite_run_coherence':
            return runCoherenceDiagnostic(state, params);

        case 'suite_audit_profile':
            return auditSingleSavedProfile(state, params);

        case 'suite_traffic_summary':
            return collectTrafficSummary();

        case 'suite_traffic_profiles':
            return listStudioTrafficProfiles(state);

        case 'suite_traffic_query':
            return queryStudioTraffic(state, params);

        case 'suite_traffic_wire_dump':
            return reconstructStudioWireDump(params);

        case 'suite_traffic_export_har':
            return exportStudioTrafficHar(params);

        case 'suite_traffic_rotate': {
            const profileId = String(params?.profileId || '').trim();
            if (!profileId) throw new RpcError(400, '需要提供 profileId');
            if (activeSet.has(profileId) || activeLocalProcesses.has(profileId)) {
                throw new RpcError(409, '请先关闭该环境的运行窗口，再归档重置录制账本。');
            }
            const storageInfo = ensureProfileStorage(profileId, profilesDir);
            const res = rotateProfileTrafficIfNeeded(storageInfo, { force: true });
            if (res.reason === 'busy') {
                throw new RpcError(409, '该环境的录制账本当前正被占用，请关闭相关浏览器进程后重试。');
            }
            if (res.reason === 'error') {
                throw new RpcError(500, '录制账本归档失败，请检查磁盘权限与空间。');
            }
            appendAudit(state, 'profile.traffic_rotate', profileId, { rotated: res.rotated, reason: res.reason });
            saveState(state);
            return {
                ok: true,
                rotated: res.rotated,
                reason: res.reason,
                archiveCount: countProfileTrafficArchives(storageInfo.profileDir)
            };
        }

        case 'suite_audit_adspower':
            return auditAdsPowerDirectory(params.cacheDir);

        case 'suite_heal_adspower': {
            const report = await auditAdsPowerDirectory(params.cacheDir);
            const selected = Array.isArray(params.fbccIds) && params.fbccIds.length
                ? report.profiles.filter((p) => params.fbccIds.includes(p.fbccId))
                : report.profiles;
            const imported = [];
            for (const item of selected) {
                const healed = item.healed || sanitizeAdsPowerProfileToCoherentPreset(item);
                const healedOs = healed?.healedProfile?.os || healed?.os || 'macos';
                const presetId = healed?.healedPresetId
                    || healed?.healedProfile?.presetId
                    || healed?.preset?.presetId
                    || defaultPresetForOs(healedOs);
                const created = await handleRpc('save_profile', {
                    profile: {
                        name: `Healed ${item.fbccId || item.profileDirName}`,
                        persona_id: presetId,
                        tags: ['adspower-healed', healedOs],
                        notes: `Healed from AdsPower (${item.profileDirName}) -> ${presetId}`,
                        allow_no_proxy: true
                    }
                });
                imported.push({ id: created.id, source: item.profileDirName, presetId });
            }
            return { imported };
        }

        case 'suite_results_history':
            return readResultsHistory();

        case 'suite_get_env':
            return readEditableEnv();

        case 'suite_save_env': {
            const updated = writeEditableEnv(params.values || {});
            appendAudit(state, 'suite.env_update', null, { keys: Object.keys(params.values || {}) });
            saveState(state);
            return updated;
        }

        case 'suite_cli_info': {
            const baseUrl = `http://${HOST}:${getBoundServerPort()}`;
            return {
                endpoint: baseUrl,
                apiBase: `${baseUrl}/api/v1`,
                apiKey: state.apiKey,
                apiKeyCreatedAt: state.apiKeyCreatedAt || null,
                desktopMode: process.env.CAMOUFOX_UI_DESKTOP === '1',
                repoRoot: REPO_ROOT,
                stateDir,
                endpoints: [
                    { method: 'GET', path: '/api/v1/health', desc: '服务健康与版本状态' },
                    { method: 'GET', path: '/api/v1/profiles', desc: '列出全部环境（含运行状态与预设）' },
                    { method: 'POST', path: '/api/v1/profiles', desc: '按预设/代理新建环境' },
                    { method: 'POST', path: '/api/v1/profiles/:id/launch', desc: '拉起指定环境的独立浏览器窗口' },
                    { method: 'POST', path: '/api/v1/profiles/:id/stop', desc: '关闭指定环境的运行中窗口' },
                    { method: 'DELETE', path: '/api/v1/profiles/:id', desc: '将环境移入回收站' },
                    { method: 'GET', path: '/api/v1/proxies', desc: '获取本地代理池列表' },
                    { method: 'GET', path: '/api/v1/presets', desc: '获取 36 套 SKU 硬件预设目录' },
                    { method: 'POST', path: '/api/v1/coherence/run', desc: '触发三端 17 项一致性审计' },
                    { method: 'POST', path: '/api/v1/rpc', desc: '调用任意本地 RPC 方法（{ method, params }）' }
                ],
                cliCommands: [
                    { id: 'coherence', label: '17 项跨平台硬件一致性审计', cmd: 'node scripts/verify-camoufox-coherence.js --dry-run' },
                    { id: 'presets', label: '列出 SKU 实机预设目录', cmd: 'node scripts/audit-adspower-profiles.js --list-presets' },
                    { id: 'cli-help', label: '查看主 CLI 帮助与参数', cmd: 'node bin/gmail-account-creator.js --help' },
                    { id: 'cli-version', label: '检查项目版本与节点环境', cmd: 'node bin/gmail-account-creator.js --version' }
                ]
            };
        }

        case 'suite_rotate_api_key': {
            state.apiKey = generateLocalApiKey();
            state.apiKeyCreatedAt = new Date().toISOString();
            appendAudit(state, 'suite.api_key_rotate', null, { createdAt: state.apiKeyCreatedAt });
            saveState(state, { immediate: true });
            return { apiKey: state.apiKey, apiKeyCreatedAt: state.apiKeyCreatedAt };
        }

        case 'suite_get_keys':
            return readSecretEnvKeys();

        case 'suite_save_keys': {
            const updated = writeSecretEnvKeys(params.values || {});
            appendAudit(state, 'suite.keys_update', null, { keys: Object.keys(params.values || {}) });
            saveState(state);
            return updated;
        }

        case 'suite_run_cli':
            return runAllowlistedCli(params.commandId);

        case 'suite_network_status': {
            const netd = detectNetdAvailability();
            const defaults = normalizeNetworkConfig(state.networkDefaults);
            const activeRelays = [];
            for (const [profileId, entry] of activeLocalProcesses.entries()) {
                if (!entry?.relay) continue;
                const prof = state.profiles.find((p) => p.id === profileId);
                activeRelays.push({
                    profile_id: profileId,
                    profile_name: prof?.name || profileId,
                    engine: entry.relay.engine,
                    proxy_port: entry.relay.port,
                    dns_stub_port: entry.relay.dnsStubPort,
                    doh_port: entry.relay.dohPort || null,
                    doh_url: entry.relay.dohUrl || null,
                    dns_mode: entry.relay.dnsMode || null,
                    dns_disguise: entry.relay.dnsDisguise,
                    tcp2udp_port: entry.relay.tcp2udpPort,
                    udp_mode: entry.relay.udpMode,
                    udp_supported: entry.relay.udpSupported,
                    upstream_mode: entry.relay.upstreamMode
                });
            }
            return {
                netd,
                defaults,
                dns_presets: Object.values(DNS_DISGUISE_PRESETS),
                active_relays: activeRelays,
                host_ephemeral_port_range: checkMacOsEphemeralPortRange()
            };
        }

        case 'suite_save_network_defaults': {
            state.networkDefaults = normalizeNetworkConfig({
                ...(state.networkDefaults || {}),
                ...(params.config || {})
            });
            appendAudit(state, 'suite.network_config', null, {
                engine: state.networkDefaults.engine,
                udp_mode: state.networkDefaults.udp_mode,
                dns_disguise: state.networkDefaults.dns_disguise,
                tcp2udp_enable: state.networkDefaults.tcp2udp_enable
            });
            saveState(state);
            return {
                ok: true,
                defaults: state.networkDefaults
            };
        }

        case 'suite_hot_reload': {
            // Close → restart backend → relaunch with the current code and current XPI.
            return performSuiteHotReload({
                profiles: Array.isArray(params?.profiles) ? params.profiles : null,
                reason: String(params?.reason || 'rpc'),
                restartBackend: params?.restartBackend !== false,
                dryRun: params?.dryRun === true
            });
        }

        case 'cloud_get_config': {
            const cfg = normalizeCloudConfig(state.cloudConfig || {});
            const parsed = decodeKnockToken(cfg.knockToken);
            return {
                ...cfg,
                tokenValid: Boolean(parsed),
                knockHost: parsed?.host || null,
                knockPorts: parsed?.ports || null,
                proxyBase: '/cloud-proxy'
            };
        }

        case 'cloud_save_config': {
            const prev = normalizeCloudConfig(state.cloudConfig || {});
            const next = normalizeCloudConfig({
                ...prev,
                ...(params?.config && typeof params.config === 'object' ? params.config : params),
                serverUrlUserSet: true
            });
            if (prev.serverUrl && next.serverUrl && prev.serverUrl !== next.serverUrl) {
                const prevCookie = getCloudSyncSessionCookie(prev.serverUrl);
                if (prevCookie) {
                    staleCloudProxyCookies.add(prevCookie);
                    setCloudSyncSessionCookie(prev.serverUrl, '');
                }
            }
            state.cloudConfig = next;
            saveState(state);
            const parsed = decodeKnockToken(next.knockToken);
            return {
                ...next,
                tokenValid: Boolean(parsed),
                knockHost: parsed?.host || null,
                knockPorts: parsed?.ports || null,
                proxyBase: '/cloud-proxy'
            };
        }

        case 'cloud_probe': {
            const cfg = normalizeCloudConfig({
                ...(state.cloudConfig || {}),
                ...(params?.serverUrl ? { serverUrl: params.serverUrl } : {}),
                ...(params?.tlsFingerprintSha256 !== undefined ? { tlsFingerprintSha256: params.tlsFingerprintSha256 } : {})
            });
            const health = await probeCloudHealth(cfg.serverUrl, {
                tlsFingerprintSha256: cfg.tlsFingerprintSha256
            });
            return { ...health, serverUrl: cfg.serverUrl };
        }

        case 'cloud_knock': {
            const lockedByAdminGate = isAdminGateEnabled() && !getValidAdminGateSession(state);
            let cfg;
            if (lockedByAdminGate) {
                cfg = resolveAdminGateLoginCloudConfig(state, params).cfg;
            } else {
                const rawOverride = {};
                if (params?.serverUrl) {
                    const parsedInput = normalizeUserServerInput(params.serverUrl);
                    rawOverride.serverUrl = parsedInput.serverUrl;
                    rawOverride.serverUrlUserSet = true;
                    if (parsedInput.knockToken && params?.knockToken === undefined) {
                        rawOverride.knockToken = parsedInput.knockToken;
                    }
                }
                if (params?.knockToken !== undefined) {
                    rawOverride.knockToken = params.knockToken;
                    rawOverride.serverUrlUserSet = true;
                }
                if (params?.tlsFingerprintSha256 !== undefined) {
                    rawOverride.tlsFingerprintSha256 = params.tlsFingerprintSha256;
                }
                cfg = normalizeCloudConfig({
                    ...(state.cloudConfig || {}),
                    ...rawOverride
                });
            }
            const parsed = decodeKnockToken(cfg.knockToken);
            const host = parsed?.host || (!lockedByAdminGate ? String(params?.host || '').trim() : '');
            const ports = parsed?.ports || (!lockedByAdminGate && Array.isArray(params?.ports) ? params.ports.map(Number) : []);
            const secret = parsed?.secret || (!lockedByAdminGate ? String(params?.secret || '').trim() : '');
            if (!host || !secret || ports.length !== 3) {
                throw new RpcError(400, '请先粘贴有效的敲门 Token（包含服务器地址、3 个敲门端口与密钥）。', 'cloud_knock_config_missing');
            }
            let knockResult;
            try {
                knockResult = await sendCloudKnockSequence({
                    host,
                    ports,
                    secret,
                    delayMs: Number(params?.delayMs) || 120
                });
            } catch (err) {
                getAdminTelemetry().capture({
                    level: 'error',
                    category: 'cloud-knock',
                    error: err instanceof Error ? err : null,
                    message: err?.message || String(err),
                    context: { host, ports, serverUrl: cfg.serverUrl }
                });
                if (err && typeof err === 'object') {
                    try { err.__telemetryCaptured = true; } catch {}
                }
                throw err;
            }
            if (knockResult.protocol === 'udp' && knockResult.tcpFallbackError) {
                getAdminTelemetry().capture({
                    level: 'warn',
                    category: 'cloud-knock',
                    message: `TCP knock fell back to UDP (${knockResult.tcpFallbackError})`,
                    context: {
                        host,
                        ports,
                        serverUrl: cfg.serverUrl,
                        protocol: knockResult.protocol,
                        tcpFallbackError: knockResult.tcpFallbackError,
                        elapsedMs: knockResult.elapsedMs
                    }
                });
            }
            // Persist updated token & lastKnockedAt so next launch remembers it
            cfg.lastKnockedAt = new Date().toISOString();
            if (!cfg.serverUrl && parsed?.url) cfg.serverUrl = parsed.url;
            state.cloudConfig = cfg;
            saveState(state);
            // Brief settle for nftables element insertion then verify gateway reachability
            await new Promise((r) => setTimeout(r, 180));
            const probe = await probeCloudHealth(cfg.serverUrl, {
                tlsFingerprintSha256: cfg.tlsFingerprintSha256,
                timeoutMs: 5000
            });
            if (!probe.ok) {
                getAdminTelemetry().capture({
                    level: 'error',
                    category: 'cloud-knock',
                    message: probe.error || `Post-knock cloud health probe failed (HTTP ${probe.status})`,
                    context: {
                        host,
                        ports,
                        serverUrl: cfg.serverUrl,
                        protocol: knockResult.protocol || 'unknown',
                        tcpFallbackError: knockResult.tcpFallbackError || null,
                        elapsedMs: knockResult.elapsedMs,
                        probe
                    }
                });
            }
            return {
                ok: probe.ok,
                knocked: true,
                protocol: knockResult.protocol || 'tcp',
                elapsedMs: knockResult.elapsedMs,
                lastKnockedAt: cfg.lastKnockedAt,
                serverUrl: cfg.serverUrl,
                proxyBase: '/cloud-proxy',
                probe
            };
        }

        case 'export_profile_sync_bundle': {
            return await exportProfileSyncBundle({
                state,
                profileId: params?.profileId,
                resolveProfileDir: (profile) => resolveProfileDataDir(profile, { forExport: true }),
                isProfileRunning: isProfileRunningForSync,
                ...(params?.archiveCodec ? { archiveCodec: params.archiveCodec } : {}),
                ...(params?.clientContentDigest ? { clientContentDigest: params.clientContentDigest } : {}),
                ...(params?.metadataOnly ? { metadataOnly: true } : {})
            });
        }

        case 'import_profile_sync_bundle': {
            return await importProfileSyncBundle({
                state,
                saveState: (nextState) => saveState(nextState, { immediate: true }),
                bundle: params?.bundle,
                resolveProfileDir: (profile) => resolveProfileDataDir(profile, { forExport: false }),
                isProfileRunning: isProfileRunningForSync,
                mode: params?.mode || 'upsert',
                targetProjectId: params?.targetProjectId ?? null,
                allowCreateProject: params?.allowCreateProject !== false,
                allowCreateProxy: params?.allowCreateProxy !== false,
                dataOnly: Boolean(params?.dataOnly)
            });
        }

        case 'cloud_local_status': {
            if (CLOUD_MODE) {
                return {
                    supported: false,
                    localRunnerReady: false,
                    edition: EFFECTIVE_EDITION,
                    reason: 'cloud_backend_mode',
                    autoSyncOnClose: false,
                    activeSessions: [],
                    inFlight: [],
                    pendingQueue: [],
                    manualSyncableIds: [],
                    recentSyncs: []
                };
            }
            const status = getLocalCloudSyncManager().getStatus();
            const detectedLocalBrowser = detectLocalBrowser({ allowStockFallback: false });
            const localRunnerReady = Boolean(detectedLocalBrowser);
            return {
                ...status,
                localRunnerReady,
                browserDetected: localRunnerReady,
                browserLabel: detectedLocalBrowser?.label || null,
                reason: localRunnerReady ? null : 'browser_not_installed',
                edition: EFFECTIVE_EDITION,
                runningLocalIds: [...activeLocalProcesses.keys()],
                proxyAlerts: getPublicProxyAlertsSnapshot()
            };
        }

        case 'cloud_local_set_prefs': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持本地同步配置。', 'cloud_mode_forbidden');
            }
            return getLocalCloudSyncManager().setPrefs({
                autoSyncOnClose: params?.autoSyncOnClose
            });
        }

        case 'cloud_local_pull': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持下载到本地。', 'cloud_mode_forbidden');
            }
            const profileId = String(params?.profileId || '').trim();
            if (!profileId) {
                throw new RpcError(400, '请提供有效的 profileId。', 'missing_profile_id');
            }
            const manager = getLocalCloudSyncManager();
            const pullResult = await manager.pullAndPrepareProfile({
                profileId,
                profileName: String(params?.profileName || '').trim(),
                acquireLease: false,
                forceStopCloud: Boolean(params?.forceStopCloud),
                forceDiscardLocal: Boolean(params?.forceDiscardLocal)
            });
            return {
                ok: true,
                profileId: pullResult.profileId || profileId,
                profileName: pullResult.profileName || String(params?.profileName || '').trim() || profileId,
                pull: pullResult
            };
        }

        case 'cloud_local_launch': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持本地启动。', 'cloud_mode_forbidden');
            }
            const profileId = String(params?.profileId || '').trim();
            if (!profileId) {
                throw new RpcError(400, '请提供有效的 profileId。', 'missing_profile_id');
            }
            const manager = getLocalCloudSyncManager();
            if (activeLocalProcesses.has(profileId)) {
                const running = activeLocalProcesses.get(profileId);
                return {
                    ok: true,
                    profileId,
                    launched: true,
                    alreadyRunning: true,
                    pid: running?.pid || null
                };
            }
            const pullResult = await manager.pullAndPrepareProfile({
                profileId,
                profileName: String(params?.profileName || '').trim(),
                forceStopCloud: Boolean(params?.forceStopCloud),
                forceTakeover: Boolean(params?.forceTakeover)
            });

            // Reload state after pull imported latest profile + proxy metadata
            const refreshedState = loadState();
            const p = (refreshedState.profiles || []).find((x) => x && x.id === profileId);
            if (!p) {
                await manager.releaseCloudLease(profileId, {
                    leaseToken: pullResult.leaseToken,
                    serverUrl: pullResult.serverUrl
                }).catch(() => {});
                throw new RpcError(404, '环境拉取后未在本地找到，请重试。', 'profile_not_found');
            }
            const preset = findPreset(p.persona_id);
            const linkedProxy = p.proxy_id ? refreshedState.proxies.find((px) => px.id === p.proxy_id) : null;
            if (!linkedProxy && p.allow_no_proxy === false && !params?.force) {
                await manager.releaseCloudLease(profileId, {
                    leaseToken: pullResult.leaseToken,
                    serverUrl: pullResult.serverUrl
                }).catch(() => {});
                throw new RpcError(409, `环境「${p.name || p.id}」未绑定有效代理，拒绝直连启动。`, 'err.noProxy');
            }
            try {
                if (linkedProxy && linkedProxy.kind !== 'wireguard' && linkedProxy.host && linkedProxy.port) {
                    if (!params?.force) {
                        await verifyBoundProxyBeforeLaunch(p, linkedProxy);
                    }
                    await ensureProxyExitGeoBeforeLaunch(linkedProxy, refreshedState);
                }
                const projectObj = p.project_id ? refreshedState.projects.find((x) => x.id === p.project_id) : null;
                const launched = await launchLocalBrowserWindow(
                    p,
                    preset,
                    linkedProxy,
                    profilesDir,
                    refreshedState.networkDefaults,
                    projectObj?.name || '',
                    { recordTraffic: params?.recordTraffic }
                );
                p.last_opened_at = new Date().toISOString();
                appendAudit(refreshedState, 'profile.cloud_local_launch', p.id, {
                    name: p.name,
                    pid: launched.pid,
                    cacheHit: pullResult.cacheHit,
                    wireBytes: pullResult.wireBytes
                });
                saveState(refreshedState);
                manager.markSessionLaunched(p.id, {
                    profileName: p.name || pullResult.profileName || p.id,
                    autoSync: params?.autoSync !== false,
                    serverUrl: pullResult.serverUrl,
                    accountUser: pullResult.accountUser || '',
                    leaseToken: pullResult.leaseToken || '',
                    baseArchiveSha256: pullResult.baseArchiveSha256 || '',
                    reusedLocalPending: Boolean(pullResult.reusedLocalPending)
                });
                return {
                    ok: true,
                    profileId: p.id,
                    profileName: p.name || pullResult.profileName || p.id,
                    launched: true,
                    pid: launched.pid,
                    pull: pullResult
                };
            } catch (launchErr) {
                if (pullResult.reusedLocalPending) {
                    manager.resumePendingSync?.(profileId);
                } else {
                    await manager.releaseCloudLease(profileId, {
                        leaseToken: pullResult.leaseToken,
                        serverUrl: pullResult.serverUrl
                    }).catch(() => {});
                }
                throw launchErr;
            }
        }

        case 'cloud_local_stop': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持本地关闭。', 'cloud_mode_forbidden');
            }
            const profileId = String(params?.profileId || '').trim();
            if (!profileId) {
                throw new RpcError(400, '请提供有效的 profileId。', 'missing_profile_id');
            }
            const manager = getLocalCloudSyncManager();
            const entry = activeLocalProcesses.get(profileId);
            // Suppress duplicate background auto-sync from cleanupSession so we can cleanly await & return sync stats here
            if (entry) {
                entry.__localCloudEndedNotified = true;
            }
            const liveMap = await refreshRunningProfilePidsAsync(true);
            if (activeLocalProcesses.has(profileId) || liveMap.has(profileId)) {
                await stopLocalBrowserWindow(profileId);
            } else if (getActiveProfileIds().includes(profileId)) {
                await stopCamoufoxProfile(profileId, { profilesDir });
            }
            const shouldSync = params?.sync !== false;
            const syncResult = await manager.handleProfileSessionEnded(profileId, {
                skipAutoSync: !shouldSync,
                forceSync: shouldSync,
                asyncUpload: params?.async !== false
            });
            return {
                ok: true,
                profileId,
                stopped: true,
                sync: syncResult
            };
        }

        case 'cloud_local_sync_now': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持本地同步。', 'cloud_mode_forbidden');
            }
            const manager = getLocalCloudSyncManager();
            const profileId = String(params?.profileId || '').trim();
            if (profileId) {
                const res = await manager.pushProfileToCloud(profileId, {
                    auto: false,
                    forcePush: params?.force !== false,
                    forceOverwrite: Boolean(params?.forceOverwrite)
                });
                return { ok: true, result: res };
            }
            return await manager.retryPendingQueue();
        }

        case 'cloud_local_retry_pending': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持本地同步。', 'cloud_mode_forbidden');
            }
            return await getLocalCloudSyncManager().retryPendingQueue();
        }

        case 'cloud_local_release_lease': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持本地占用释放。', 'cloud_mode_forbidden');
            }
            const profileId = String(params?.profileId || '').trim();
            if (!profileId) throw new RpcError(400, '请提供有效的 profileId。', 'missing_profile_id');
            return await getLocalCloudSyncManager().releaseCloudLease(profileId);
        }

        case 'cloud_sync_status': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持桌面端双向同步代理 RPC。', 'cloud_mode_forbidden');
            }
            const cfg = normalizeCloudConfig(state.cloudConfig || {});
            const cookie = getCloudSyncSessionCookie(cfg.serverUrl);
            try {
                const res = await requestCloudSyncGatewayJson(cfg, {
                    path: '/api/auth/me',
                    method: 'GET',
                    cookie,
                    timeoutMs: 12_000
                });
                if (res.status === 200 && res.json?.user) {
                    return {
                        connected: true,
                        loggedIn: true,
                        isAdmin: Boolean(res.json.isAdmin),
                        username: res.json.user?.username || null,
                        role: res.json.user?.role || null,
                        serverUrl: cfg.serverUrl,
                        error: null
                    };
                }
                if (res.status === 401) {
                    if (cookie) setCloudSyncSessionCookie(cfg.serverUrl, '');
                    return {
                        connected: true,
                        loggedIn: false,
                        isAdmin: false,
                        username: null,
                        role: null,
                        serverUrl: cfg.serverUrl,
                        error: null
                    };
                }
                return {
                    connected: false,
                    loggedIn: false,
                    isAdmin: false,
                    username: null,
                    role: null,
                    serverUrl: cfg.serverUrl,
                    error: res.json?.error || `HTTP ${res.status}`
                };
            } catch (err) {
                return {
                    connected: false,
                    loggedIn: false,
                    isAdmin: false,
                    username: null,
                    role: null,
                    serverUrl: cfg.serverUrl,
                    error: err?.message || String(err)
                };
            }
        }

        case 'cloud_sync_login': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持桌面端双向同步代理 RPC。', 'cloud_mode_forbidden');
            }
            const username = String(params?.username || '').trim();
            const password = String(params?.password || '');
            if (!username || !password) {
                throw new RpcError(400, '请输入管理员用户名和密码。', 'missing_credentials');
            }
            const cfg = normalizeCloudConfig(state.cloudConfig || {});
            const loginRes = await requestCloudSyncGatewayJson(cfg, {
                path: '/api/auth/login',
                method: 'POST',
                body: { username, password },
                timeoutMs: 15_000
            });
            if (loginRes.status !== 200) {
                throw new RpcError(
                    loginRes.status || 401,
                    loginRes.json?.error || `云端登录失败 (HTTP ${loginRes.status})`,
                    'cloud_sync_login_failed'
                );
            }
            const cookiePair = extractCloudSessionCookieFromHeaders(loginRes.headers);
            if (!cookiePair) {
                throw new RpcError(502, '云端登录响应未包含有效的会话 Cookie。', 'cloud_sync_missing_cookie');
            }
            setCloudSyncSessionCookie(cfg.serverUrl, cookiePair);
            const meRes = await requestCloudSyncGatewayJson(cfg, {
                path: '/api/auth/me',
                method: 'GET',
                cookie: cookiePair,
                timeoutMs: 12_000
            });
            if (meRes.status !== 200 || !meRes.json?.user) {
                setCloudSyncSessionCookie(cfg.serverUrl, '');
                throw new RpcError(
                    meRes.status || 401,
                    meRes.json?.error || '无法验证云端管理员身份。',
                    'cloud_sync_me_failed'
                );
            }
            const isAdmin = Boolean(meRes.json.isAdmin);
            const resolvedUsername = String(meRes.json.user.username || username);
            const role = String(meRes.json.user.role || 'member');
            if (!isAdmin) {
                setCloudSyncSessionCookie(cfg.serverUrl, '');
            } else {
                cfg.lastUsername = resolvedUsername;
                state.cloudConfig = cfg;
                saveState(state);
            }
            return {
                ok: true,
                isAdmin,
                username: resolvedUsername,
                role
            };
        }

        case 'cloud_sync_list_cloud': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持桌面端双向同步代理 RPC。', 'cloud_mode_forbidden');
            }
            const cfg = normalizeCloudConfig(state.cloudConfig || {});
            const cookie = getCloudSyncSessionCookie(cfg.serverUrl);
            if (!cookie) {
                throw new RpcError(401, '请先登录云端管理员账号。', 'cloud_sync_unauthenticated');
            }
            const syncDuplex = getSyncDuplexManager();
            const res = await requestCloudSyncGatewayJson(cfg, {
                path: '/api/admin/sync/profiles',
                method: 'GET',
                cookie,
                headers: buildSyncZstdAcceptHeaders(syncDuplex),
                duplex: syncDuplex,
                timeoutMs: 30_000
            });
            maybeSyncServerDictFromSyncHeaders(res.headers, syncDuplex);
            if (res.status === 401) {
                setCloudSyncSessionCookie(cfg.serverUrl, '');
                throw new RpcError(401, res.json?.error || '云端管理员登录已过期，请重新登录。', 'cloud_sync_unauthenticated');
            }
            if (res.status === 403) {
                throw new RpcError(403, res.json?.error || '仅管理员账号可执行本地与云端双向同步。', 'cloud_sync_forbidden');
            }
            if (res.status !== 200 || !res.json?.ok) {
                throw new RpcError(res.status || 502, res.json?.error || `获取云端环境列表失败 (HTTP ${res.status})`);
            }
            return {
                ok: true,
                profiles: Array.isArray(res.json.profiles) ? res.json.profiles : [],
                projects: Array.isArray(res.json.projects) ? res.json.projects : [],
                proxies: Array.isArray(res.json.proxies) ? res.json.proxies : []
            };
        }

        case 'cloud_sync_push': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持桌面端双向同步代理 RPC。', 'cloud_mode_forbidden');
            }
            const profileIds = Array.isArray(params?.profileIds)
                ? params.profileIds.map((x) => String(x || '').trim()).filter(Boolean)
                : [];
            if (profileIds.length === 0) {
                throw new RpcError(400, '请至少选择一个需要上传的本地环境。', 'missing_profile_ids');
            }
            const mode = params?.mode === 'clone' ? 'clone' : (params?.mode === undefined || params?.mode === 'upsert' ? 'upsert' : null);
            if (!mode) {
                throw new RpcError(400, `不支持的同步模式: ${String(params?.mode)}`, 'invalid_sync_mode');
            }
            const targetProjectId = params?.targetProjectId ?? null;
            const cfg = normalizeCloudConfig(state.cloudConfig || {});
            const cookie = getCloudSyncSessionCookie(cfg.serverUrl);
            if (!cookie) {
                throw new RpcError(401, '请先登录云端管理员账号。', 'cloud_sync_unauthenticated');
            }
            const syncDuplex = getSyncDuplexManager();
            const results = [];
            for (const profileId of profileIds) {
                const currentState = loadState();
                const localMeta = (currentState.profiles || []).find((p) => p && p.id === profileId);
                const fallbackName = localMeta?.name || profileId;
                try {
                    const bundle = await exportProfileSyncBundle({
                        state: currentState,
                        profileId,
                        resolveProfileDir: (profile) => resolveProfileDataDir(profile, { forExport: true }),
                        isProfileRunning: isProfileRunningForSync,
                        archiveCodec: 'tar.zst',
                        returnBinaryBuffer: true
                    });
                    const archiveBuffer = bundle.archiveBuffer || null;
                    let encoded = encodeSyncBinaryFrame({
                        meta: { bundle, mode, targetProjectId },
                        archiveBuffer,
                        duplex: syncDuplex
                    });
                    let usedWireBytes = encoded.wireBytes;
                    let pushRes = await requestCloudSyncGatewayBinary(cfg, {
                        path: '/api/admin/sync/push-profile',
                        method: 'POST',
                        cookie,
                        contentType: SYNC_FRAME_CONTENT_TYPE,
                        accept: 'application/json',
                        headers: buildSyncZstdAcceptHeaders(syncDuplex),
                        body: encoded.frame,
                        duplex: syncDuplex,
                        timeoutMs: 180_000
                    });

                    // Handle 428 Precondition Required when server does not yet hold our client TX dictionary
                    if (pushRes.status === 428 && encoded.metaEncoding === 'zstd-dict') {
                        const missingSha = String(pushRes.json?.dictSha256 || encoded.metaDictSha256 || '').trim().toLowerCase();
                        const dictEntry = syncDuplex?.getDict?.(missingSha) || syncDuplex?.getTxDict?.() || null;
                        const pushedDict = dictEntry ? await pushClientTxDictForSync(cfg, dictEntry, syncDuplex) : false;
                        if (pushedDict && dictEntry.sha256 !== encoded.metaDictSha256) {
                            encoded = encodeSyncBinaryFrame({
                                meta: { bundle, mode, targetProjectId },
                                archiveBuffer,
                                duplex: syncDuplex,
                                preferredDictSha256: dictEntry.sha256,
                                allowDict: true,
                                feedToTrainer: false
                            });
                            usedWireBytes = encoded.wireBytes;
                        } else if (!pushedDict) {
                            encoded = encodeSyncBinaryFrame({
                                meta: { bundle, mode, targetProjectId },
                                archiveBuffer,
                                duplex: syncDuplex,
                                allowDict: false,
                                feedToTrainer: false
                            });
                            usedWireBytes = encoded.wireBytes;
                        }
                        pushRes = await requestCloudSyncGatewayBinary(cfg, {
                            path: '/api/admin/sync/push-profile',
                            method: 'POST',
                            cookie,
                            contentType: SYNC_FRAME_CONTENT_TYPE,
                            accept: 'application/json',
                            headers: buildSyncZstdAcceptHeaders(syncDuplex),
                            body: encoded.frame,
                            duplex: syncDuplex,
                            timeoutMs: 180_000
                        });
                    }

                    // Automatic fallback to legacy application/json if talking to an older gateway (415)
                    if (pushRes.status === 415) {
                        const legacyBundle = {
                            ...bundle,
                            dataArchiveBase64: archiveBuffer ? archiveBuffer.toString('base64') : null
                        };
                        const legacyBody = Buffer.from(JSON.stringify({ bundle: legacyBundle, mode, targetProjectId }), 'utf8');
                        usedWireBytes = legacyBody.length;
                        pushRes = await requestCloudSyncGatewayBinary(cfg, {
                            path: '/api/admin/sync/push-profile',
                            method: 'POST',
                            cookie,
                            contentType: 'application/json; charset=utf-8',
                            accept: 'application/json',
                            body: legacyBody,
                            duplex: syncDuplex,
                            timeoutMs: 180_000
                        });
                    }

                    maybeSyncServerDictFromSyncHeaders(pushRes.headers, syncDuplex);
                    if (pushRes.status === 401) {
                        setCloudSyncSessionCookie(cfg.serverUrl, '');
                    }
                    if (pushRes.status !== 200 || !pushRes.json?.ok) {
                        results.push({
                            profileId,
                            profileName: bundle.profile?.name || fallbackName,
                            ok: false,
                            error: pushRes.json?.error || `上传失败 (HTTP ${pushRes.status})`
                        });
                        continue;
                    }
                    const compressedBytes = Number(pushRes.json.dataBytes ?? bundle.dataArchiveBytes ?? 0);
                    const rawBytes = Number(pushRes.json.rawBytes ?? bundle.dataArchiveRawBytes ?? 0);
                    const wireBytes = Number(pushRes.json.wireBytes ?? usedWireBytes ?? compressedBytes);
                    const codec = pushRes.json.codec || bundle.dataArchiveCodec || (compressedBytes > 0 ? 'tar.zst' : 'none');
                    results.push({
                        profileId: pushRes.json.profileId || profileId,
                        profileName: pushRes.json.profileName || bundle.profile?.name || fallbackName,
                        ok: true,
                        action: pushRes.json.action || 'updated',
                        dataBytes: compressedBytes,
                        codec,
                        rawBytes,
                        compressedBytes,
                        wireBytes,
                        savedPct: computeSyncSavedPct(rawBytes, wireBytes)
                    });
                } catch (err) {
                    results.push({
                        profileId,
                        profileName: fallbackName,
                        ok: false,
                        error: err?.message || String(err)
                    });
                }
            }
            return { ok: true, results };
        }

        case 'cloud_sync_pull': {
            if (CLOUD_MODE) {
                throw new RpcError(403, '云端后端模式不支持桌面端双向同步代理 RPC。', 'cloud_mode_forbidden');
            }
            const profileIds = Array.isArray(params?.profileIds)
                ? params.profileIds.map((x) => String(x || '').trim()).filter(Boolean)
                : [];
            if (profileIds.length === 0) {
                throw new RpcError(400, '请至少选择一个需要拉取的云端环境。', 'missing_profile_ids');
            }
            const mode = params?.mode === 'clone' ? 'clone' : (params?.mode === undefined || params?.mode === 'upsert' ? 'upsert' : null);
            if (!mode) {
                throw new RpcError(400, `不支持的同步模式: ${String(params?.mode)}`, 'invalid_sync_mode');
            }
            const targetProjectId = params?.targetProjectId ?? null;
            const cfg = normalizeCloudConfig(state.cloudConfig || {});
            const cookie = getCloudSyncSessionCookie(cfg.serverUrl);
            if (!cookie) {
                throw new RpcError(401, '请先登录云端管理员账号。', 'cloud_sync_unauthenticated');
            }
            const syncDuplex = getSyncDuplexManager();
            const results = [];
            for (const profileId of profileIds) {
                let profileName = profileId;
                try {
                    const pullRes = await requestCloudSyncGatewayBinary(cfg, {
                        path: '/api/admin/sync/pull-profile',
                        method: 'POST',
                        cookie,
                        contentType: 'application/json; charset=utf-8',
                        accept: `${SYNC_FRAME_CONTENT_TYPE}, application/json`,
                        headers: buildSyncZstdAcceptHeaders(syncDuplex),
                        body: Buffer.from(JSON.stringify({ profileId }), 'utf8'),
                        duplex: syncDuplex,
                        timeoutMs: 180_000
                    });
                    maybeSyncServerDictFromSyncHeaders(pullRes.headers, syncDuplex);
                    if (pullRes.status === 401) {
                        setCloudSyncSessionCookie(cfg.serverUrl, '');
                    }

                    let bundle = null;
                    let archiveBuffer = null;
                    let wireBytes = pullRes.wireBytes || 0;

                    if (pullRes.status === 200 && pullRes.contentType.includes(SYNC_FRAME_CONTENT_TYPE)) {
                        const decoded = decodeSyncBinaryFrame(pullRes.rawBody, { duplex: syncDuplex });
                        bundle = decoded.meta?.bundle || null;
                        archiveBuffer = decoded.archiveBuffer;
                        wireBytes = decoded.wireBytes;
                        try {
                            if (decoded.metaRawBuf && decoded.metaRawBuf.length > 0) {
                                syncDuplex?.feedSample?.(decoded.metaRawBuf);
                            }
                        } catch {}
                    } else if (pullRes.status === 200 && pullRes.json?.ok && pullRes.json?.bundle) {
                        bundle = pullRes.json.bundle;
                    } else {
                        results.push({
                            profileId,
                            profileName,
                            ok: false,
                            error: pullRes.json?.error || `拉取失败 (HTTP ${pullRes.status})`
                        });
                        continue;
                    }

                    if (!bundle || typeof bundle !== 'object') {
                        results.push({
                            profileId,
                            profileName,
                            ok: false,
                            error: '拉取响应缺少有效的环境数据包'
                        });
                        continue;
                    }

                    profileName = bundle.profile?.name || profileId;
                    const imported = await importProfileSyncBundle({
                        state: loadState(),
                        saveState: (nextState) => saveState(nextState, { immediate: true }),
                        bundle,
                        archiveBuffer,
                        resolveProfileDir: (profile) => resolveProfileDataDir(profile, { forExport: false }),
                        isProfileRunning: isProfileRunningForSync,
                        mode,
                        targetProjectId
                    });
                    const compressedBytes = Number(imported.dataBytes ?? bundle.dataArchiveBytes ?? 0);
                    const rawBytes = Number(
                        imported.rawBytes
                        || bundle.dataArchiveRawBytes
                        || Number(pullRes.headers['x-sync-raw-bytes'])
                        || 0
                    );
                    const codec = imported.codec
                        || bundle.dataArchiveCodec
                        || (String(pullRes.headers['x-sync-codec'] || '').trim() || (compressedBytes > 0 ? 'tar.zst' : 'none'));
                    results.push({
                        profileId: imported.profileId || profileId,
                        profileName: imported.profileName || profileName,
                        ok: true,
                        action: imported.action,
                        dataBytes: compressedBytes,
                        codec,
                        rawBytes,
                        compressedBytes,
                        wireBytes,
                        savedPct: computeSyncSavedPct(rawBytes, wireBytes)
                    });
                } catch (err) {
                    results.push({
                        profileId,
                        profileName,
                        ok: false,
                        error: err?.message || String(err)
                    });
                }
            }
            return { ok: true, results };
        }

        case 'suite_restart_bridge': {
            const force = Boolean(params?.force);
            if (!force && activeLocalProcesses.size > 0) {
                pendingCodeReloadInfo = {
                    changedFiles: ['rpc:suite_restart_bridge'],
                    detectedAt: new Date().toISOString()
                };
                return {
                    ok: true,
                    restarting: false,
                    deferred: true,
                    activeSessions: activeLocalProcesses.size,
                    pid: process.pid,
                    reexecGeneration: BRIDGE_REEXEC_GENERATION
                };
            }
            setTimeout(() => {
                void gracefulBridgeRestart('rpc-restart', { force });
            }, 80);
            return {
                ok: true,
                restarting: true,
                deferred: false,
                pid: process.pid,
                reexecGeneration: BRIDGE_REEXEC_GENERATION,
                nextGeneration: BRIDGE_REEXEC_GENERATION + 1
            };
        }

        default:
            throw new RpcError(501, `Operation "${method}" is not enabled in local HTTP mode.`, 'not_supported_local');
    }
}

function readSecretEnvKeys() {
    const file = envFilePath();
    const rawValues = {};
    let exists = false;
    try {
        const raw = readPrivateFile(file, 'utf8', { requireOwner: true });
        exists = true;
        for (const line of raw.split(/\r?\n/)) {
            const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
            if (!m) continue;
            rawValues[m[1]] = m[2].replace(/^['"]|['"]$/g, '');
        }
    } catch {
        // .env absent yet
    }
    return {
        path: file,
        exists,
        items: SECRET_ENV_KEYS.map((meta) => ({
            ...meta,
            configured: Boolean(rawValues[meta.key]),
            value: rawValues[meta.key] || ''
        }))
    };
}

function writeSecretEnvKeys(updates) {
    const allowed = new Set(SECRET_ENV_KEYS.map((k) => k.key));
    const file = envFilePath();
    const existingLines = [];
    const seen = new Set();
    try {
        const raw = readPrivateFile(file, 'utf8', { requireOwner: true });
        for (const line of raw.split(/\r?\n/)) {
            const m = line.match(/^\s*([A-Z0-9_]+)\s*=/);
            if (m && allowed.has(m[1]) && Object.prototype.hasOwnProperty.call(updates, m[1])) {
                const val = String(updates[m[1]] ?? '').replace(/[\r\n]/g, '').trim();
                if (val !== '') existingLines.push(`${m[1]}=${val}`);
                seen.add(m[1]);
            } else {
                existingLines.push(line);
            }
        }
    } catch {
        existingLines.push('# Managed by Camoufox Studio UI');
    }
    for (const meta of SECRET_ENV_KEYS) {
        if (seen.has(meta.key) || !Object.prototype.hasOwnProperty.call(updates, meta.key)) continue;
        const val = String(updates[meta.key] ?? '').replace(/[\r\n]/g, '').trim();
        if (val !== '') existingLines.push(`${meta.key}=${val}`);
    }
    writePrivateFile(file, existingLines.join('\n').replace(/\n+$/, '') + '\n', { requireOwner: true });
    return readSecretEnvKeys();
}

async function runAllowlistedCli(commandId) {
    const map = {
        coherence: {
            cmd: 'node scripts/verify-camoufox-coherence.js --dry-run',
            args: [path.join(REPO_ROOT, 'scripts', 'verify-camoufox-coherence.js'), '--dry-run']
        },
        presets: {
            cmd: 'node scripts/audit-adspower-profiles.js --list-presets',
            args: [path.join(REPO_ROOT, 'scripts', 'audit-adspower-profiles.js'), '--list-presets']
        },
        'cli-help': {
            cmd: 'node bin/gmail-account-creator.js --help',
            args: [path.join(REPO_ROOT, 'bin', 'gmail-account-creator.js'), '--help'],
            fallback: 'Usage: gmail-account-creator [--accounts=N] [--threads=N]\n       gmail-account-creator --help\n       gmail-account-creator --version\n\nCounts can also be set with -a=N and -t=N.'
        },
        'cli-version': {
            cmd: 'node bin/gmail-account-creator.js --version',
            args: [path.join(REPO_ROOT, 'bin', 'gmail-account-creator.js'), '--version'],
            fallback: `Camoufox Studio ${STUDIO_VERSION} (Node ${process.version})`
        }
    };
    const spec = map[commandId];
    if (!spec) throw new RpcError(400, `Unknown CLI command "${commandId}".`);
    const started = Date.now();
    if (!fs.existsSync(spec.args[0])) {
        return {
            commandId,
            cmd: spec.cmd,
            exitCode: 0,
            durationMs: Date.now() - started,
            stdout: spec.fallback || 'Script not included in standalone bundle.',
            stderr: ''
        };
    }
    try {
        const { stdout, stderr } = await execFileAsync(process.execPath, spec.args, {
            cwd: REPO_ROOT,
            timeout: 30000,
            maxBuffer: 4 * 1024 * 1024
        });
        return {
            commandId,
            cmd: spec.cmd,
            exitCode: 0,
            durationMs: Date.now() - started,
            stdout: stdout.trim(),
            stderr: stderr.trim()
        };
    } catch (err) {
        return {
            commandId,
            cmd: spec.cmd,
            exitCode: typeof err?.code === 'number' ? err.code : 1,
            durationMs: Date.now() - started,
            stdout: String(err?.stdout || '').trim(),
            stderr: String(err?.stderr || err?.message || '').trim()
        };
    }
}

function verifyApiKeyHeader(req) {
    const state = loadState();
    const expected = String(state.apiKey || '');
    if (!expected) return false;
    const headerKey = typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'].trim() : '';
    const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
    const bearer = /^Bearer\s+(.+)$/i.exec(authHeader)?.[1]?.trim() || '';
    const supplied = headerKey || bearer;
    if (!supplied) return false;
    const a = Buffer.from(expected, 'utf8');
    const b = Buffer.from(supplied, 'utf8');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
}

async function handleApiV1(req, res, pathname) {
    if (!verifyApiKeyHeader(req)) {
        sendJson(res, 401, {
            ok: false,
            error: 'Invalid or missing API key. Pass Authorization: Bearer <key> or X-API-Key: <key>.'
        });
        return;
    }

    try {
        if (pathname === '/api/v1/health' && req.method === 'GET') {
            sendJson(res, 200, {
                ok: true,
                service: 'camoufox-studio',
                version: STUDIO_VERSION,
                endpoint: `http://${HOST}:${getBoundServerPort()}`,
                node: process.version
            });
            return;
        }
        if (pathname === '/api/v1/profiles' && req.method === 'GET') {
            sendJson(res, 200, { ok: true, profiles: await handleRpc('profiles', {}) });
            return;
        }
        if (pathname === '/api/v1/profiles' && req.method === 'POST') {
            const body = await readJsonBody(req);
            sendJson(res, 201, { ok: true, ...(await handleRpc('save_profile', { profile: body })) });
            return;
        }
        const launchMatch = pathname.match(/^\/api\/v1\/profiles\/([^/]+)\/launch$/);
        if (launchMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(launchMatch[1]);
            sendJson(res, 200, { ok: true, ...(await handleRpc('launch', { profileId })) });
            return;
        }
        const stopMatch = pathname.match(/^\/api\/v1\/profiles\/([^/]+)\/stop$/);
        if (stopMatch && req.method === 'POST') {
            const profileId = decodeURIComponent(stopMatch[1]);
            sendJson(res, 200, { ok: true, ...(await handleRpc('stop', { profileId })) });
            return;
        }
        const profileMatch = pathname.match(/^\/api\/v1\/profiles\/([^/]+)$/);
        if (profileMatch && req.method === 'DELETE') {
            const id = decodeURIComponent(profileMatch[1]);
            sendJson(res, 200, { ok: true, ...(await handleRpc('delete_profile', { id })) });
            return;
        }
        if (pathname === '/api/v1/proxies' && req.method === 'GET') {
            sendJson(res, 200, { ok: true, proxies: await handleRpc('proxies', {}) });
            return;
        }
        if (pathname === '/api/v1/presets' && req.method === 'GET') {
            sendJson(res, 200, { ok: true, presets: await handleRpc('suite_presets', {}) });
            return;
        }
        if (pathname === '/api/v1/network/status' && req.method === 'GET') {
            sendJson(res, 200, { ok: true, ...(await handleRpc('suite_network_status', {})) });
            return;
        }
        if (pathname === '/api/v1/coherence/run' && req.method === 'POST') {
            sendJson(res, 200, { ok: true, result: await handleRpc('suite_run_coherence', {}) });
            return;
        }
        if (pathname === '/api/v1/rpc' && req.method === 'POST') {
            const { method, params } = await readJsonBody(req);
            if (!method || typeof method !== 'string') throw new RpcError(400, 'Missing RPC method name.');
            sendJson(res, 200, { ok: true, result: await handleRpc(method, params || {}) });
            return;
        }
        sendJson(res, 404, { ok: false, error: `Unknown endpoint: ${req.method} ${pathname}` });
    } catch (err) {
        const status = typeof err?.status === 'number' ? err.status : 500;
        sendJson(res, status, { ok: false, status, code: err?.code || null, error: err?.message || 'Internal error' });
    }
}

// ---------------------------------------------------------------------------
// HTTP Server (Loopback-only static UI + same-origin /rpc)
// ---------------------------------------------------------------------------

function resolveSafeProfilePath(profilesDir, rawId) {
    const id = String(rawId || '').trim();
    if (!id || id.includes('/') || id.includes('\\') || id === '.' || id === '..') {
        throw new RpcError(400, 'Invalid profile ID.');
    }
    let canonicalRoot = path.resolve(profilesDir);
    try {
        canonicalRoot = resolveProfilesRoot(profilesDir, true);
    } catch {}
    const resolved = path.resolve(canonicalRoot, id);
    if (!resolved.startsWith(canonicalRoot + path.sep)) {
        throw new RpcError(400, 'Profile path escapes profiles directory.');
    }
    return resolved;
}

function isLoopbackHostname(hostname) {
    return ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(String(hostname || '').toLowerCase());
}

function isAllowedLoopbackRequest(req) {
    const activePort = getBoundServerPort();
    const secFetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
    if (secFetchSite === 'cross-site') {
        return false;
    }
    const hostHeader = req.headers.host;
    if (hostHeader) {
        try {
            const parsedHost = new URL(`http://${hostHeader}`);
            if (!isLoopbackHostname(parsedHost.hostname)) return false;
            if (parsedHost.port && Number(parsedHost.port) !== Number(activePort)) return false;
        } catch {
            return false;
        }
    }
    const origin = req.headers.origin;
    if (!origin) return true;
    if (origin === 'null') return false;
    try {
        const u = new URL(origin);
        if (
            (u.protocol === 'tauri:' && u.hostname === 'localhost') ||
            ((u.protocol === 'http:' || u.protocol === 'https:') && u.hostname === 'tauri.localhost')
        ) {
            return true;
        }
        if (!isLoopbackHostname(u.hostname)) return false;
        const originPort = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80);
        return originPort === Number(activePort);
    } catch {
        return false;
    }
}

const LARGE_RPC_MAX_BODY_BYTES = 192 * 1024 * 1024;
const LARGE_RPC_METHODS = new Set(['import_profile_sync_bundle']);

function readRawBody(req, maxBytes = 48 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        let settled = false;
        const fail = (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        };
        req.on('data', (chunk) => {
            if (settled) return;
            size += chunk.length;
            if (size > maxBytes) {
                fail(new RpcError(413, 'Request body too large'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (settled) return;
            settled = true;
            resolve(Buffer.concat(chunks));
        });
        req.on('error', fail);
    });
}

function parseMultipartFormData(rawBuf, contentType) {
    const m = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(String(contentType || ''));
    if (!m) throw new RpcError(400, 'Missing multipart boundary');
    const boundary = m[1] || m[2];
    const delim = Buffer.from(`--${boundary}`);
    const headerSep = Buffer.from('\r\n\r\n');
    const fields = {};
    const files = {};

    let pos = rawBuf.indexOf(delim);
    while (pos !== -1) {
        pos += delim.length;
        // Closing boundary "--"
        if (rawBuf[pos] === 45 && rawBuf[pos + 1] === 45) break;
        if (rawBuf[pos] === 13 && rawBuf[pos + 1] === 10) pos += 2;
        const nextPos = rawBuf.indexOf(delim, pos);
        if (nextPos === -1) break;
        let partEnd = nextPos;
        if (partEnd >= 2 && rawBuf[partEnd - 2] === 13 && rawBuf[partEnd - 1] === 10) {
            partEnd -= 2;
        }
        const sepIdx = rawBuf.indexOf(headerSep, pos);
        if (sepIdx !== -1 && sepIdx < partEnd) {
            const headerText = rawBuf.subarray(pos, sepIdx).toString('utf8');
            const bodyBuf = rawBuf.subarray(sepIdx + 4, partEnd);
            const dispLine = headerText.split(/\r\n/).find((l) => /^content-disposition:/i.test(l)) || '';
            const nameMatch = /name="([^"]+)"/i.exec(dispLine);
            const fileMatch = /filename="([^"]*)"/i.exec(dispLine);
            const ctLine = headerText.split(/\r\n/).find((l) => /^content-type:/i.test(l)) || '';
            const partMime = ctLine ? ctLine.replace(/^content-type:\s*/i, '').trim() : 'application/octet-stream';
            if (nameMatch) {
                const fieldName = nameMatch[1];
                if (fileMatch) {
                    files[fieldName] = { filename: fileMatch[1], mime: partMime, buffer: Buffer.from(bodyBuf) };
                } else {
                    fields[fieldName] = bodyBuf.toString('utf8');
                }
            }
        }
        pos = nextPos;
    }
    return { fields, files };
}

function detectImageBufferFormat(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 12) return null;
    if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
        return { mime: 'image/jpeg', ext: 'jpg' };
    }
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
        return { mime: 'image/png', ext: 'png' };
    }
    if (buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') {
        return { mime: 'image/webp', ext: 'webp' };
    }
    return null;
}

function writeStudioUrlHint(port) {
    if (!port) return;
    try {
        fs.mkdirSync(FACECAM_ROOT, { recursive: true });
        const target = path.join(FACECAM_ROOT, 'studio-url.txt');
        const nextUrl = `http://${HOST}:${port}`;
        if (!fs.existsSync(target) || fs.readFileSync(target, 'utf8').trim() !== nextUrl) {
            writeFileAtomicSync(target, nextUrl + '\n');
        }
    } catch { /* ignore */ }
}

function inspectFacecamPackStatus(profileKey) {
    const empty = { hasPack: false, actionCount: 0, idleCount: 0, actionNames: [], packSource: null, recordingBatch: null, dir: null };
    if (!profileKey) return empty;
    try {
        const dir = getFacecamDir(profileKey);
        const actionsPath = path.join(dir, 'actions.json');
        const idlePath = path.join(dir, 'idle.json');
        let actionNames = [];
        let idleCount = 0;
        let detectedPackSource = null;
        let recordingBatch = null;
        // Detect packSource from diffusion manifest, config.json, or identity-status.json
        const diffManifestPath = path.join(dir, 'packs', 'diffusion', 'manifest.json');
        if (fs.existsSync(diffManifestPath)) {
            try {
                const dm = JSON.parse(fs.readFileSync(diffManifestPath, 'utf8'));
                if (dm && (dm.packSource === 'diffusion' || (dm.frames && Number(dm.frames.idle) >= 16))) {
                    detectedPackSource = 'diffusion';
                    if (typeof dm.recordingBatch === 'string' && dm.recordingBatch) {
                        recordingBatch = dm.recordingBatch;
                    }
                }
            } catch { /* ignore */ }
        }
        const cfgPath = path.join(dir, 'config.json');
        if (!detectedPackSource && fs.existsSync(cfgPath)) {
            try {
                const cfgDoc = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
                if (cfgDoc?.packSource === 'diffusion' || cfgDoc?.packSource === 'legacy') {
                    detectedPackSource = cfgDoc.packSource;
                }
            } catch { /* ignore */ }
        }
        const statusPath = path.join(dir, 'identity-status.json');
        let statusDoc = null;
        if (fs.existsSync(statusPath)) {
            try {
                statusDoc = JSON.parse(fs.readFileSync(statusPath, 'utf8'));
                if (!detectedPackSource && (statusDoc?.packSource === 'diffusion' || statusDoc?.packSource === 'legacy')) {
                    detectedPackSource = statusDoc.packSource;
                }
                if (!recordingBatch && typeof statusDoc?.recordingBatch === 'string' && statusDoc.recordingBatch) {
                    recordingBatch = statusDoc.recordingBatch;
                }
            } catch { /* ignore */ }
        }
        if (fs.existsSync(actionsPath) && fs.existsSync(idlePath)) {
            const idleDoc = JSON.parse(fs.readFileSync(idlePath, 'utf8'));
            const actionsDoc = JSON.parse(fs.readFileSync(actionsPath, 'utf8'));
            idleCount = Array.isArray(idleDoc) ? idleDoc.filter((x) => typeof x === 'string' && x.length > 0).length : 0;
            if (actionsDoc && typeof actionsDoc === 'object' && !Array.isArray(actionsDoc)) {
                actionNames = Object.entries(actionsDoc)
                    .filter(([, v]) => Array.isArray(v) && v.length > 0)
                    .map(([k]) => k);
            }
        }
        if (idleCount > 0 && actionNames.length > 0) {
            return {
                hasPack: true,
                actionCount: actionNames.length,
                idleCount,
                actionNames,
                packSource: detectedPackSource || 'legacy',
                recordingBatch,
                dir
            };
        }
        if (statusDoc) {
            const st = statusDoc;
            if (st?.state === 'done' && st?.actions && typeof st.actions === 'object') {
                const names = Object.entries(st.actions)
                    .filter(([k, v]) => k !== 'idle' && Number(v) > 0)
                    .map(([k]) => k);
                if (names.length > 0) {
                    return {
                        hasPack: true,
                        actionCount: names.length,
                        idleCount: Number(st.actions.idle || 0),
                        actionNames: names,
                        packSource: detectedPackSource || 'legacy',
                        recordingBatch,
                        dir
                    };
                }
            }
        }
        return { ...empty, packSource: detectedPackSource, recordingBatch, dir };
    } catch {
        return empty;
    }
}

function resolveIdentityProfileId(rawProfileId, rawProfile) {
    const cleanId = String(rawProfileId || '').trim();
    if (cleanId) return cleanId;
    const cleanName = String(rawProfile || '').trim();
    if (cleanName) {
        for (const [id, proc] of activeLocalProcesses.entries()) {
            if (id === cleanName || proc?.profileId === cleanName || proc?.profile?.id === cleanName
                || proc?.profileName === cleanName || proc?.profile?.name === cleanName || proc?.name === cleanName) {
                return id;
            }
        }
        try {
            const state = loadState();
            const found = (state?.profiles || []).find((p) => p?.id === cleanName || p?.name === cleanName);
            if (found?.id) return String(found.id);
        } catch { /* ignore */ }
        return cleanName;
    }
    const runningIds = [...activeLocalProcesses.keys()];
    if (runningIds.length === 1) return runningIds[0];
    return 'default';
}

function writeIdentityStatusDisk(profileId, doc) {
    const dir = getFacecamDir(profileId);
    fs.mkdirSync(dir, { recursive: true });
    writeFileAtomicSync(path.join(dir, 'identity-status.json'), JSON.stringify(doc, null, 2));
}

function readIdentityStatusDisk(profileId) {
    try {
        const statusPath = path.join(getFacecamDir(profileId), 'identity-status.json');
        if (!fs.existsSync(statusPath)) return null;
        return JSON.parse(fs.readFileSync(statusPath, 'utf8'));
    } catch {
        return null;
    }
}

function formatIdentityStatusPublic(rec) {
    if (!rec) return null;
    const startedMs = rec.startedAt ? Date.parse(rec.startedAt) : NaN;
    const elapsedMs = rec.state === 'running' && Number.isFinite(startedMs)
        ? Math.max(0, Date.now() - startedMs)
        : (Number.isFinite(Number(rec.elapsedMs)) ? Number(rec.elapsedMs) : 0);
    return {
        state: rec.state || 'idle',
        kind: rec.kind === 'document' ? 'document' : 'portrait',
        phase: rec.phase || (rec.state === 'done' ? 'done' : rec.state === 'failed' ? 'failed' : rec.state === 'running' ? 'generating' : 'idle'),
        jobId: rec.jobId || null,
        profileId: rec.profileId || null,
        profile: rec.profile || null,
        imagePath: rec.imagePath || null,
        imageBytes: rec.imageBytes ?? null,
        startedAt: rec.startedAt || null,
        updatedAt: rec.updatedAt || null,
        finishedAt: rec.finishedAt || null,
        elapsedMs,
        stage: rec.stage || null,
        facePx: rec.facePx ?? null,
        faceSize: rec.faceSize ?? null,
        faceCount: rec.faceCount ?? null,
        warnings: Array.isArray(rec.warnings) ? rec.warnings : [],
        error: rec.error || null,
        actions: rec.actions || null,
        packSource: rec.packSource || null,
        recordingBatch: rec.recordingBatch || null,
        logTail: Array.isArray(rec.logTail) ? rec.logTail.slice(-3) : []
    };
}

function makeIdleIdentityStatus(profileId, profile, kind = 'portrait') {
    return {
        state: 'idle',
        kind: kind === 'document' ? 'document' : 'portrait',
        phase: 'idle',
        jobId: null,
        profileId,
        profile: profile || profileId,
        imagePath: null,
        imageBytes: null,
        startedAt: null,
        updatedAt: null,
        finishedAt: null,
        elapsedMs: 0,
        stage: null,
        facePx: null,
        faceSize: null,
        faceCount: null,
        warnings: [],
        error: null,
        actions: null,
        logTail: []
    };
}

function getIdentityStoreForProfile(profileId, profile) {
    const mem = cameraIdentityJobs.get(profileId);
    const disk = readIdentityStatusDisk(profileId);
    const base = mem || disk || null;
    const byKind = {
        portrait: formatIdentityStatusPublic(base?.byKind?.portrait || (base?.kind === 'portrait' ? base : null)) || makeIdleIdentityStatus(profileId, profile, 'portrait'),
        document: formatIdentityStatusPublic(base?.byKind?.document || (base?.kind === 'document' ? base : null)) || makeIdleIdentityStatus(profileId, profile, 'document')
    };
    const latestKind = base?.kind === 'document' ? 'document' : (base?.kind === 'portrait' ? 'portrait' : null);
    let active = latestKind ? byKind[latestKind] : null;
    if (!active) {
        const pt = Date.parse(byKind.portrait.updatedAt || byKind.portrait.startedAt || '') || 0;
        const dt = Date.parse(byKind.document.updatedAt || byKind.document.startedAt || '') || 0;
        active = dt > pt ? byKind.document : byKind.portrait;
    }
    return { active, byKind };
}

async function runSshCommandWithRetry(bin, args, { maxRetries = 3, backoffsMs = [1000, 3000, 9000], timeoutMs = 45000 } = {}) {
    let last = { code: 1, stdout: '', stderr: '' };
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
        last = await new Promise((resolve) => {
            const child = spawn(bin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
            let stdout = '';
            let stderr = '';
            let finished = false;
            const timer = timeoutMs > 0 ? setTimeout(() => {
                if (!finished) {
                    finished = true;
                    try { child.kill('SIGKILL'); } catch { /* ignore */ }
                    resolve({ code: 255, stdout, stderr: (stderr || '') + '\ncommand timeout' });
                }
            }, timeoutMs) : null;
            child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
            child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
            child.on('error', (err) => {
                if (finished) return;
                finished = true;
                if (timer) clearTimeout(timer);
                resolve({ code: 255, stdout, stderr: err?.message || String(err) });
            });
            child.on('close', (code) => {
                if (finished) return;
                finished = true;
                if (timer) clearTimeout(timer);
                resolve({ code: code ?? 1, stdout, stderr });
            });
        });
        if (!shouldRetrySshExit(last.code, attempt, maxRetries)) {
            return last;
        }
        const delayMs = backoffsMs[Math.min(attempt, backoffsMs.length - 1)];
        await new Promise((r) => setTimeout(r, delayMs));
    }
    return last;
}

async function distributeGesturesToAllNodes(onLog = null) {
    const log = (m) => { if (typeof onLog === 'function') onLog(m); };
    const remoteSwapCmd = [
        'set -e',
        'rm -rf ~/facecam/gestures_face.new ~/facecam/idle_face.npy.new',
        'mkdir -p ~/facecam/gestures_face.new',
        'tar -C ~/facecam/gestures_face.new -xf -',
        'if [ -f ~/facecam/gestures_face.new/idle_face.npy ]; then mv -f ~/facecam/gestures_face.new/idle_face.npy ~/facecam/idle_face.npy.new; fi',
        'if [ -f ~/facecam/gestures_face.new/identity_face.jpg ]; then mv -f ~/facecam/gestures_face.new/identity_face.jpg ~/facecam/identity_face.jpg; fi',
        'for d in blink down left mouth nod right turn up; do c=$(find ~/facecam/gestures_face.new/$d -maxdepth 1 -name "*.jpg" -size +0c 2>/dev/null | wc -l); [ "$c" -ge 32 ] || { rm -rf ~/facecam/gestures_face.new ~/facecam/idle_face.npy.new; echo "missing_or_short:$d=$c" >&2; exit 1; }; done',
        'ic=$(find ~/facecam/gestures_face.new/idle -maxdepth 1 -name "*.jpg" -size +0c 2>/dev/null | wc -l); [ "$ic" -ge 16 ] || { rm -rf ~/facecam/gestures_face.new ~/facecam/idle_face.npy.new; echo "missing_or_short:idle=$ic" >&2; exit 1; }',
        'rm -rf ~/facecam/gestures_face.old',
        'if [ -d ~/facecam/gestures_face ]; then mv ~/facecam/gestures_face ~/facecam/gestures_face.old; fi',
        'mv ~/facecam/gestures_face.new ~/facecam/gestures_face',
        'if [ -f ~/facecam/idle_face.npy.new ]; then mv -f ~/facecam/idle_face.npy.new ~/facecam/idle_face.npy; fi'
    ].join('; ');

    for (const node of CAMERA_CLUSTER_NODES) {
        if (node === CAMERA_IDENTITY_REMOTE_HOST) continue;
        let synced = false;
        let lastErr = '';
        for (let attempt = 0; attempt <= 3; attempt += 1) {
            const ok = await new Promise((resolve) => {
                const src = spawn('ssh', [
                    ...CAMERA_IDENTITY_SSH_OPTS,
                    CAMERA_IDENTITY_REMOTE_HOST,
                    'tar -C ~/facecam/gestures_face -cf - . -C ~/facecam idle_face.npy identity_face.jpg'
                ], { stdio: ['ignore', 'pipe', 'pipe'] });
                const dst = spawn('ssh', [
                    ...CAMERA_IDENTITY_SSH_OPTS,
                    node,
                    remoteSwapCmd
                ], { stdio: ['pipe', 'pipe', 'pipe'] });
                let errBuf = '';
                src.stderr.on('data', (d) => { errBuf += d.toString('utf8'); });
                dst.stderr.on('data', (d) => { errBuf += d.toString('utf8'); });
                src.stdout.pipe(dst.stdin);
                let srcCode = null;
                let dstCode = null;
                const checkDone = () => {
                    if (srcCode === null || dstCode === null) return;
                    if (srcCode === 0 && dstCode === 0) resolve({ ok: true, code: 0, err: '' });
                    else resolve({ ok: false, code: dstCode === 255 || srcCode === 255 ? 255 : (dstCode || srcCode || 1), err: errBuf.trim() });
                };
                src.on('close', (c) => { srcCode = c ?? 1; checkDone(); });
                dst.on('close', (c) => { dstCode = c ?? 1; checkDone(); });
                src.on('error', (e) => { errBuf += e.message; srcCode = 255; checkDone(); });
                dst.on('error', (e) => { errBuf += e.message; dstCode = 255; checkDone(); });
            });
            if (ok.ok) {
                synced = true;
                break;
            }
            lastErr = ok.err || `exit=${ok.code}`;
            if (!shouldRetrySshExit(ok.code, attempt, 3)) break;
            const delayMs = [1000, 3000, 9000][Math.min(attempt, 2)];
            await new Promise((r) => setTimeout(r, delayMs));
        }
        if (!synced) {
            return { ok: false, message: `分发到节点 ${node} 失败：${lastErr.slice(0, 180)}` };
        }
        log(`分发到 ${node}: ok`);
    }

    // Restart facecam & lbsvc on all 4 nodes
    await Promise.all(CAMERA_CLUSTER_NODES.map((node) => runSshCommandWithRetry('ssh', [
        ...CAMERA_IDENTITY_SSH_OPTS,
        node,
        'systemctl --user restart facecam 2>/dev/null || true; systemctl --user restart lbsvc 2>/dev/null || true; rm -rf ~/facecam/gestures_face.old'
    ], { timeoutMs: 25000 })));
    await new Promise((r) => setTimeout(r, 2000));

    // Fetch manifest.json from all 4 nodes and assert byte-identical sha256 across every file
    const manifestsByNode = {};
    for (const node of CAMERA_CLUSTER_NODES) {
        const res = await runSshCommandWithRetry('ssh', [
            ...CAMERA_IDENTITY_SSH_OPTS,
            node,
            'cat ~/facecam/gestures_face/manifest.json'
        ], { timeoutMs: 20000 });
        if (res.code === 0 && res.stdout.trim()) {
            try {
                manifestsByNode[node] = JSON.parse(res.stdout);
            } catch {
                manifestsByNode[node] = null;
            }
        } else {
            manifestsByNode[node] = null;
        }
    }
    const check = verifyFourNodeManifests(manifestsByNode, CAMERA_CLUSTER_NODES);
    if (!check.ok) {
        return { ok: false, manifestCheck: check, message: check.message };
    }
    log(`四节点 manifest 一致性校验通过（${check.fileCount} 文件全等）`);
    return { ok: true, manifestCheck: check };
}

function resolveCameraRecordingDir(explicitDir = '') {
    const clean = String(explicitDir || '').trim();
    if (clean) {
        const resolved = clean.startsWith('~') ? path.join(os.homedir(), clean.slice(1)) : path.resolve(clean);
        if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) return resolved;
        return null;
    }
    const root = CAMERA_RECORDINGS_ROOT;
    if (!fs.existsSync(root)) return null;
    try {
        const entries = fs.readdirSync(root)
            .map((name) => path.join(root, name))
            .filter((p) => {
                try {
                    if (!fs.statSync(p).isDirectory()) return false;
                    return fs.existsSync(path.join(p, 'idle')) && CAMERA_PACK_REQUIRED_ACTIONS.every((a) => fs.existsSync(path.join(p, a)));
                } catch {
                    return false;
                }
            })
            .sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
        return entries[0] || null;
    } catch {
        return null;
    }
}

function resolveLocalCameraPython() {
    const candidates = [
        process.env.FACESWAP_PYTHON || '',
        path.join(os.homedir(), 'faceswap', 'venv', 'bin', 'python'),
        'python3'
    ].filter(Boolean);
    for (const c of candidates) {
        if (c === 'python3' || fs.existsSync(c)) return c;
    }
    return 'python3';
}

function resolveCameraRepoScript(relPath) {
    const candidates = [
        path.resolve(__dirname, '../..', relPath),
        path.resolve(__dirname, '..', relPath),
        path.resolve(process.cwd(), relPath)
    ];
    return candidates.find((p) => fs.existsSync(p)) || candidates[0];
}

function startCameraIdentityJob({ profileId, profile, imageBuffer, kind = 'portrait', size = '1280x720', frames = 32, recordingDir = '', tier = 'fast' }) {
    const normalizedKind = String(kind || '').toLowerCase() === 'document' ? 'document' : 'portrait';
    const normalizedTier = String(tier || 'fast').toLowerCase() === 'hq' ? 'hq' : 'fast';
    const dir = getFacecamDir(profileId);
    fs.mkdirSync(dir, { recursive: true });
    const imagePath = path.join(dir, 'identity.jpg');
    const kindImagePath = path.join(dir, `identity-${normalizedKind}.jpg`);
    // 原图原分辨率落盘，不做任何预压缩
    for (const targetPath of [imagePath, kindImagePath]) {
        const tmpImg = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
        fs.writeFileSync(tmpImg, imageBuffer);
        fs.renameSync(tmpImg, targetPath);
    }

    const startedMs = Date.now();
    const jobId = `id_${startedMs}_${crypto.randomBytes(3).toString('hex')}`;
    const safeTag = String(profileId || 'default').replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 64) || 'default';
    const localExtractedPath = path.join(dir, `portrait_${startedMs}.jpg`);
    const localStatusPath = `/tmp/facecam/${safeTag}/gen-status.json`;
    const localPidPath = path.join(dir, `gen-${jobId}.pid`);
    const localLogPath = path.join(dir, `gen-${jobId}.log`);
    const diffusionOutDir = path.join(dir, 'packs', 'diffusion');

    const prevStore = getIdentityStoreForProfile(profileId, profile);
    const byKind = {
        portrait: prevStore.byKind.portrait,
        document: prevStore.byKind.document
    };

    const rec = {
        state: 'running',
        kind: normalizedKind,
        packSource: 'diffusion',
        recordingBatch: null,
        phase: normalizedKind === 'document' ? 'extracting' : 'generating',
        jobId,
        profileId,
        profile: profile || profileId,
        imagePath,
        imageBytes: imageBuffer.length,
        startedAt: new Date(startedMs).toISOString(),
        updatedAt: new Date(startedMs).toISOString(),
        finishedAt: null,
        elapsedMs: 0,
        stage: normalizedKind === 'document' ? 'extracting' : 'generating',
        facePx: null,
        faceSize: null,
        faceCount: null,
        warnings: [],
        error: null,
        actions: null,
        logTail: []
    };

    const persist = () => {
        rec.updatedAt = new Date().toISOString();
        rec.elapsedMs = Math.max(0, Date.now() - startedMs);
        const snap = formatIdentityStatusPublic(rec);
        byKind[normalizedKind] = snap;
        const composite = { ...snap, byKind: { portrait: byKind.portrait, document: byKind.document } };
        cameraIdentityJobs.set(profileId, composite);
        try {
            writeIdentityStatusDisk(profileId, composite);
        } catch { /* ignore */ }
        return composite;
    };

    const pushLog = (line) => {
        const clean = String(line || '').trim();
        if (!clean) return;
        rec.logTail = [...rec.logTail, clean].slice(-3);
    };

    const addWarning = (w) => {
        const clean = String(w || '').trim();
        if (clean && !rec.warnings.includes(clean)) rec.warnings.push(clean);
    };

    const initialSnap = persist();
    let restoreUsed = null;
    let emittedExtracting = false;
    let emittedGenerating = false;

    const emitIdentityTelemetry = (phase, { ok = true, errCode = null } = {}) => {
        const actionCnt = rec.actions && typeof rec.actions === 'object'
            ? Object.keys(rec.actions).length
            : null;
        emitCameraTelemetry('camera_identity_job', {
            kind: normalizedKind,
            phase,
            elapsed_ms: Math.max(0, Date.now() - startedMs),
            face_px: Number.isFinite(Number(rec.facePx)) ? Number(rec.facePx) : null,
            face_cnt: Number.isFinite(Number(rec.faceCount)) ? Number(rec.faceCount) : null,
            action_cnt: actionCnt,
            restore_used: restoreUsed,
            ok: Boolean(ok),
            err_code: errCode ? normalizeErrCode(errCode) : null
        }, profileId);
    };

    const finishJob = (state, errMsg = null) => {
        rec.state = state;
        rec.phase = state === 'done' ? 'done' : (state === 'pack_verify_failed' ? 'pack_verify_failed' : 'failed');
        rec.finishedAt = new Date().toISOString();
        rec.elapsedMs = Math.max(0, Date.now() - startedMs);
        if (state === 'done') {
            rec.stage = 'done';
            rec.error = null;
        } else {
            rec.stage = rec.phase;
            rec.error = errMsg || rec.error || 'diffusion 素材生成失败';
        }
        persist();
        if (state === 'done') {
            if (!emittedExtracting) {
                emittedExtracting = true;
                emitIdentityTelemetry('extracting', { ok: true });
            }
            if (!emittedGenerating) {
                emittedGenerating = true;
                emitIdentityTelemetry('generating', { ok: true });
            }
            emitIdentityTelemetry('done', { ok: true });
        } else {
            emitIdentityTelemetry('failed', { ok: false, errCode: rec.error || errMsg || state });
        }
    };

    (async () => {
        try {
            const safeSize = /^\d+x\d+$/i.test(String(size || '')) ? String(size).toLowerCase() : '1280x720';
            const [expectedW, expectedH] = safeSize.split('x').map((n) => Number(n));
            const localPy = resolveLocalCameraPython();
            const extractScript = resolveCameraRepoScript('camera/scripts/extract_portrait.py');
            const diffusionScript = resolveCameraRepoScript('camera/live/diffusion_swap.py');

            const resolvedRecordingDir = resolveCameraRecordingDir(recordingDir);
            if (!resolvedRecordingDir) {
                finishJob(
                    'failed',
                    `未找到已录制的 9 段动作素材批（请先运行 camera/live/record_actions.py 录制动作到 ${CAMERA_RECORDINGS_ROOT}，或通过 recordingDir 指定批次目录）`
                );
                return;
            }
            rec.recordingBatch = path.basename(resolvedRecordingDir);

            let sourceFacePath = imagePath;

            // Step 1.5 (kind=document): local SCRFD portrait extraction (camera/scripts/extract_portrait.py)
            if (normalizedKind === 'document') {
                rec.phase = 'extracting';
                rec.stage = 'extracting';
                pushLog(`已接收证件原图 (${imageBuffer.length} bytes)，开始抠取证件人像`);
                persist();

                const extRes = await runSshCommandWithRetry(localPy, [
                    '-u',
                    extractScript,
                    '--image', imagePath,
                    '--out', localExtractedPath,
                    '--size', safeSize
                ], { maxRetries: 0, timeoutMs: 60000 });

                let extractJson = null;
                for (const line of extRes.stdout.split(/\r?\n/)) {
                    const t = line.trim();
                    if (!t) continue;
                    if (t.startsWith('{') && t.endsWith('}')) {
                        try {
                            const obj = JSON.parse(t);
                            if (typeof obj.ok === 'boolean') extractJson = obj;
                        } catch { /* ignore */ }
                    } else {
                        pushLog(t);
                    }
                }
                if (extractJson) {
                    if (Number.isFinite(Number(extractJson.face_px))) rec.facePx = Number(extractJson.face_px);
                    if (Array.isArray(extractJson.face_size)) rec.faceSize = extractJson.face_size;
                    if (Number.isFinite(Number(extractJson.face_count))) rec.faceCount = Number(extractJson.face_count);
                    if (Array.isArray(extractJson.warnings)) extractJson.warnings.forEach(addWarning);
                    if (extractJson.error) rec.error = String(extractJson.error);
                }

                if (extRes.code !== 0 || extractJson?.ok === false) {
                    try { if (fs.existsSync(localExtractedPath)) fs.unlinkSync(localExtractedPath); } catch { /* ignore */ }
                    const errMsg = extractJson?.error || rec.error || extRes.stderr.trim() || `证件抠图失败 (exit=${extRes.code})`;
                    pushLog(`[err] ${errMsg}`);
                    emittedExtracting = true;
                    emitIdentityTelemetry('extracting', { ok: false, errCode: errMsg });
                    finishJob('failed', errMsg);
                    return;
                }

                pushLog(`证件人像抠图完成（原图人像 ${rec.facePx || '?'}px），开始 diffusion 录播重绘`);
                emittedExtracting = true;
                emitIdentityTelemetry('extracting', { ok: true });
                sourceFacePath = localExtractedPath;
                rec.phase = 'generating';
                rec.stage = 'generating';
                persist();
                emittedGenerating = true;
                emitIdentityTelemetry('generating', { ok: true });
            } else {
                rec.phase = 'generating';
                rec.stage = 'generating';
                pushLog(`已接收人像原图 (${imageBuffer.length} bytes)，动作批=${rec.recordingBatch}，提交 diffusion_swap.py`);
                persist();
            }

            // Step 2: Submit diffusion_swap.py --mode full-pack via idempotent nohup (writes gen-status.json)
            const shellEscape = (v) => `'${String(v).replace(/'/g, "'\\''")}'`;
            const genInnerCmd = [
                shellEscape(localPy),
                '-u',
                shellEscape(diffusionScript),
                '--device', 'gb10',
                '--mode', 'full-pack',
                '--tier', shellEscape(normalizedTier),
                '--recording-dir', shellEscape(resolvedRecordingDir),
                '--source-face', shellEscape(sourceFacePath),
                '--out-dir', shellEscape(diffusionOutDir),
                '--profile', shellEscape(safeTag),
                '--status-file', shellEscape(localStatusPath),
                '--size', shellEscape(safeSize),
                '--host', shellEscape(CAMERA_IDENTITY_REMOTE_HOST),
                '--remote-root', shellEscape(CAMERA_DIFFUSION_REMOTE_ROOT),
                '--publish-remote'
            ].join(' ');
            const launchCmd = [
                `mkdir -p ${shellEscape(path.dirname(localStatusPath))} ${shellEscape(path.dirname(diffusionOutDir))}`,
                `if [ -f ${shellEscape(localPidPath)} ] && kill -0 "$(cat ${shellEscape(localPidPath)})" 2>/dev/null; then cat ${shellEscape(localPidPath)}; else rm -f ${shellEscape(localStatusPath)}; nohup bash -lc "${genInnerCmd.replace(/"/g, '\\"')}" > ${shellEscape(localLogPath)} 2>&1 < /dev/null & echo $! > ${shellEscape(localPidPath)}; cat ${shellEscape(localPidPath)}; fi`
            ].join(' && ');

            const launchRes = await runSshCommandWithRetry('bash', ['-lc', launchCmd], { maxRetries: 0, timeoutMs: 20000 });
            if (launchRes.code !== 0) {
                finishJob('failed', `启动 diffusion 录播重绘任务失败（exit=${launchRes.code}）：${launchRes.stderr.trim().slice(0, 200)}`);
                return;
            }
            const jobPid = Number(launchRes.stdout.trim().split(/\s+/).pop() || 0) || null;
            pushLog(`已通过 nohup 启动 diffusion_swap.py --mode full-pack (pid=${jobPid || '?'}, tier=${normalizedTier})`);
            persist();

            // Step 3: Poll local gen-status.json until done/failed (max 10 minutes)
            const pollDeadline = Date.now() + CAMERA_IDENTITY_POLL_MAX_MS;
            let finalStatus = null;
            while (Date.now() < pollDeadline) {
                await new Promise((r) => setTimeout(r, CAMERA_IDENTITY_POLL_INTERVAL_MS));
                const isAlive = jobPid ? isPidAlive(jobPid) : false;

                if (fs.existsSync(localLogPath)) {
                    try {
                        const tailLines = fs.readFileSync(localLogPath, 'utf8').split(/\r?\n/).map((s) => s.trim()).filter(Boolean).slice(-3);
                        if (tailLines.length > 0) rec.logTail = tailLines;
                    } catch { /* ignore */ }
                }

                let parsedStatus = null;
                if (fs.existsSync(localStatusPath)) {
                    try {
                        parsedStatus = JSON.parse(fs.readFileSync(localStatusPath, 'utf8'));
                    } catch { /* atomic write; ignore transient read error */ }
                }

                if (parsedStatus) {
                    if (Array.isArray(parsedStatus.warnings)) parsedStatus.warnings.forEach(addWarning);
                    if (parsedStatus.frames && typeof parsedStatus.frames === 'object' && Object.keys(parsedStatus.frames).length > 0) {
                        rec.actions = parsedStatus.frames;
                    }
                    if (parsedStatus.phase) {
                        rec.stage = parsedStatus.action ? `${parsedStatus.phase}:${parsedStatus.action}` : parsedStatus.phase;
                        if (!emittedExtracting) {
                            emittedExtracting = true;
                            emitIdentityTelemetry('extracting', { ok: true });
                        }
                        if (!emittedGenerating && ['syncing', 'generating', 'pulling', 'validating', 'gating', 'manifest', 'swapping', 'done'].includes(parsedStatus.phase)) {
                            emittedGenerating = true;
                            emitIdentityTelemetry('generating', { ok: true });
                        }
                    }
                    persist();

                    if (parsedStatus.phase === 'done' || parsedStatus.state === 'done') {
                        finalStatus = parsedStatus;
                        break;
                    }
                    if (parsedStatus.phase === 'failed' || parsedStatus.state === 'failed') {
                        finishJob('failed', parsedStatus.error || 'diffusion 素材生成失败');
                        return;
                    }
                }

                if (!isAlive) {
                    if (fs.existsSync(localStatusPath)) {
                        try {
                            const st = JSON.parse(fs.readFileSync(localStatusPath, 'utf8'));
                            if (st.phase === 'done' || st.state === 'done') {
                                finalStatus = st;
                                if (st.frames) rec.actions = st.frames;
                                if (Array.isArray(st.warnings)) st.warnings.forEach(addWarning);
                                break;
                            }
                            if (st.error) {
                                finishJob('failed', String(st.error));
                                return;
                            }
                        } catch { /* ignore */ }
                    }
                    finishJob('failed', rec.error || rec.logTail[rec.logTail.length - 1] || 'diffusion 生成进程异常退出');
                    return;
                }
            }

            if (!finalStatus) {
                finishJob('failed', 'diffusion 素材生成超时（超过 10 分钟）');
                return;
            }

            // Step 4: Distribute to all 4 cluster nodes, restart services, and verify 4-node manifest consistency
            rec.stage = 'deploying';
            pushLog('diffusion 重绘完成，开始原子分发到四台节点并校验 manifest');
            persist();
            const distRes = await distributeGesturesToAllNodes((m) => { pushLog(m); persist(); });
            if (!distRes.ok) {
                finishJob('failed', distRes.message || '四节点分发或 manifest 校验失败');
                return;
            }

            // Step 5: Pull /pack from cluster and perform strict SHA-256 + 8x32 + idle=16 + JPEG decode/dims verification
            rec.stage = 'verifying_pack';
            persist();
            cameraPackCache.clear();
            const packNodes = resolveCameraPackNodes();
            let verifiedPack = null;
            let lastVerifyErr = null;
            for (const base of packNodes) {
                try {
                    const r = await fetch(`${base}/pack?w=1280&q=90&n=32`, { signal: AbortSignal.timeout(CAMERA_PACK_TIMEOUT_MS || 90000) });
                    if (!r.ok) {
                        lastVerifyErr = `拉取素材包失败 (${base} HTTP ${r.status})`;
                        continue;
                    }
                    const rawBuf = Buffer.from(await r.arrayBuffer());
                    const ver = verifyCameraPackPayload(rawBuf, r.headers, { width: expectedW, height: expectedH });
                    if (!ver.ok) {
                        lastVerifyErr = ver.message || `素材包校验失败 (${ver.reason})`;
                        appendCameraPackLog({ profile: profile || profileId, node: base, status: r.status, bytes: rawBuf.length, ms: 0, idle: 0, actions: 0, ok: false, error: `${ver.code}:${ver.reason}` });
                        continue;
                    }
                    verifiedPack = ver;
                    cameraPackCache.set(profile || profileId, { at: Date.now(), pack: ver.pack, actionCount: ver.actionNames.length });
                    break;
                } catch (err) {
                    lastVerifyErr = err?.message || String(err);
                }
            }

            if (!verifiedPack) {
                // 校验未通过：绝不覆盖本地已有 actions.json / idle.json（保留上一次成功缓存）
                finishJob('pack_verify_failed', `素材传输校验失败（已保留旧缓存）：${lastVerifyErr || 'pack_verify_failed'}`);
                return;
            }

            // 校验全部通过后，原子写盘（临时文件 + rename）并标记 packSource='diffusion'
            const existingCfgPath = path.join(dir, 'config.json');
            let existingCfg = null;
            if (fs.existsSync(existingCfgPath)) {
                try { existingCfg = JSON.parse(fs.readFileSync(existingCfgPath, 'utf8')); } catch { /* ignore */ }
            }
            writeFacecamDiskPack(profileId, {
                width: verifiedPack.dims?.width || expectedW || existingCfg?.width || 1280,
                height: verifiedPack.dims?.height || expectedH || existingCfg?.height || 720,
                fps: existingCfg?.fps || 30,
                label: existingCfg?.label || 'FaceTime HD Camera',
                packSource: 'diffusion'
            }, verifiedPack.pack);
            pushLog(`diffusion 素材校验通过 sha256=${verifiedPack.sha256.slice(0, 16)} (${verifiedPack.dims?.width}x${verifiedPack.dims?.height})`);

            try { if (fs.existsSync(localPidPath)) fs.unlinkSync(localPidPath); } catch { /* ignore */ }
            finishJob('done', null);
        } catch (err) {
            finishJob('failed', err?.message || String(err));
        }
    })();

    return initialSnap;
}

function readJsonBody(req, maxBytes = 4 * 1024 * 1024, { allowLargeRpcMethods = null } = {}) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        let settled = false;
        let effectiveMaxBytes = maxBytes;
        let prefixChecked = !allowLargeRpcMethods;
        let prefixText = '';

        const finishReject = (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        };
        const finishResolve = (val) => {
            if (settled) return;
            settled = true;
            resolve(val);
        };

        req.on('data', (chunk) => {
            if (settled) return;
            if (!prefixChecked) {
                prefixText += chunk.toString('utf8', 0, Math.min(chunk.length, 512));
                const methodMatch = prefixText.match(/^\s*\{\s*"method"\s*:\s*"([^"]+)"/);
                if (methodMatch) {
                    if (allowLargeRpcMethods.has(methodMatch[1])) {
                        effectiveMaxBytes = LARGE_RPC_MAX_BODY_BYTES;
                    }
                    prefixChecked = true;
                } else if (prefixText.length >= 512) {
                    prefixChecked = true;
                }
            }
            size += chunk.length;
            if (size > effectiveMaxBytes) {
                finishReject(new RpcError(413, 'Request body too large'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            if (settled) return;
            try {
                const text = Buffer.concat(chunks).toString('utf8');
                const parsed = text ? JSON.parse(text) : {};
                if (size > maxBytes && (!allowLargeRpcMethods || !allowLargeRpcMethods.has(parsed?.method))) {
                    finishReject(new RpcError(413, 'Request body too large'));
                    return;
                }
                finishResolve(parsed);
            } catch {
                finishReject(new RpcError(400, 'Invalid JSON payload'));
            }
        });
        req.on('error', finishReject);
    });
}

function sendJson(res, status, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Cross-Origin-Resource-Policy': 'same-origin'
    });
    res.end(body);
}

function serveStatic(req, res) {
    const reqUrl = new URL(req.url || '/', `http://${HOST}:${getBoundServerPort()}`);
    let pathname = decodeURIComponent(reqUrl.pathname);
    if (pathname === '/') pathname = '/index.html';

    const resolved = path.resolve(DIST_DIR, '.' + pathname);
    if (!resolved.startsWith(DIST_DIR + path.sep) && resolved !== DIST_DIR) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
    }

    let filePath = resolved;
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(DIST_DIR, 'index.html');
    }

    if (!fs.existsSync(filePath)) {
        res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('UI build missing. Run: npm run ui:build');
        return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const isHashedAsset = pathname.startsWith('/assets/') && filePath !== path.join(DIST_DIR, 'index.html');
    res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': isHashedAsset ? 'public, max-age=31536000, immutable' : 'no-cache',
        'X-Content-Type-Options': 'nosniff',
        'Cross-Origin-Resource-Policy': 'same-origin'
    });
    if (req.method === 'HEAD') {
        res.end();
        return;
    }
    pipeline(fs.createReadStream(filePath), res, () => {});
}

const server = http.createServer(async (req, res) => {
    if (!isAllowedLoopbackRequest(req)) {
        sendJson(res, 403, { status: 403, message: 'Non-loopback Host or cross-origin request forbidden.' });
        return;
    }
    const activePort = getBoundServerPort();
    writeStudioUrlHint(activePort);
    const reqUrl = new URL(req.url || '/', `http://${HOST}:${activePort}`);
    // ---- 摄像头帧包：向节点取缩略帧（cv2 侧缩小），内联给页面，零网络播放 ----
    if (reqUrl.pathname === '/api/camera/pack') {
        const wanted = reqUrl.searchParams.get('profile') || '';
        const pack = await loadCameraPack(wanted);
        if (!pack || pack._packError || !Array.isArray(pack.idle) || pack.idle.length === 0) {
            sendJson(res, 504, {
                ok: false,
                message: `pack upstream failed: ${pack?._packError?.reason || 'empty_pack'}`,
                packError: pack?._packError || null
            });
            return;
        }
        sendJson(res, 200, { ok: true, pack });
        return;
    }

    // ---- 摄像头帧：同源代理（指纹环境里 LAN 直连被代理隔离，页面只能走本机回环） ----
    if (reqUrl.pathname === '/camera/frame.jpg') {
        const target = process.env.CAMERA_FEED_URL || 'http://192.168.3.10:29291/frame.jpg';
        try {
            const upstream = await fetch(target, { cache: 'no-store', signal: AbortSignal.timeout(3000) });
            const buf = Buffer.from(await upstream.arrayBuffer());
            res.writeHead(upstream.ok ? 200 : 502, {
                'Content-Type': upstream.headers.get('content-type') || 'image/jpeg',
                'Content-Length': buf.length,
                'Cache-Control': 'no-store',
                'Access-Control-Allow-Origin': '*'
            });
            res.end(buf);
        } catch (error) {
            sendJson(res, 504, { ok: false, message: `frame upstream failed: ${error?.message}` });
        }
        return;
    }

    // ---- 摄像头：返回与页面注入完全相同的那段脚本（面板 iframe 执行它 → 所见即所得） ----
    if (reqUrl.pathname === '/api/camera/init-script') {
        if (!cameraInject) {
            sendJson(res, 503, { ok: false, message: 'camera module unavailable' });
            return;
        }
        const wanted = reqUrl.searchParams.get('profile') || '';
        let cfg = cameraInject.resolveCameraOptions(undefined, wanted);
        if (!cfg) {
            sendJson(res, 404, { ok: false, message: '该环境还没配摄像头' });
            return;
        }
        // 预览用降载参数：面板里 30fps/720p 拉流会把 UI 主线程拖死
        const fpsOverride = Number(reqUrl.searchParams.get('fps') || 0);
        const wOverride = Number(reqUrl.searchParams.get('w') || 0);
        const hOverride = Number(reqUrl.searchParams.get('h') || 0);
        if (fpsOverride > 0) cfg = { ...cfg, fps: Math.min(30, fpsOverride) };
        if (wOverride > 0 && hOverride > 0) cfg = { ...cfg, width: wOverride, height: hOverride };
        // pack 模式：把缩略帧包内联进脚本，页面零网络即可播放
        if (cfg.mode === 'pack') {
            cfg = { ...cfg, pack: await loadCameraPack(wanted) };
        }
        const source = cameraInject.buildInitSource(cfg);
        res.writeHead(200, {
            'Content-Type': 'text/javascript; charset=utf-8',
            'Content-Length': Buffer.byteLength(source),
            'Cache-Control': 'no-store'
        });
        res.end(source);
        return;
    }

    // ---- 摄像头测试页：在已运行的环境里新开一页自检（内核注入的可视验证） ----
    if (reqUrl.pathname === '/api/camera/test-page') {
        const body = req.method === 'POST'
            ? await readJsonBody(req, 64 * 1024).catch(() => ({}))
            : {};
        const candidates = [
            body.profileId, reqUrl.searchParams.get('profileId'),
            body.profile, reqUrl.searchParams.get('profile'),
            body.profileName
        ].filter((x) => typeof x === 'string' && x.length > 0);
        const target = body.url || reqUrl.searchParams.get('url') || 'http://127.0.0.1:18080/';

        const pick = () => {
            for (const key of candidates) {
                const direct = activeLocalProcesses.get(key);
                if (direct?.pwContext) return direct;
                for (const [id, proc] of activeLocalProcesses.entries()) {
                    if (id === key || proc?.profileId === key || proc?.profile?.id === key
                        || proc?.profileName === key || proc?.profile?.name === key || proc?.name === key) {
                        if (proc?.pwContext) return proc;
                    }
                }
            }
            // 只有一个环境在跑时直接用它，避免键不匹配导致误报
            const running = [...activeLocalProcesses.values()].filter((x) => x?.pwContext);
            return running.length === 1 ? running[0] : null;
        };

        try {
            const session = pick();
            if (!session?.pwContext) {
                sendJson(res, 409, {
                    ok: false,
                    message: '该环境未运行，先启动环境',
                    running: [...activeLocalProcesses.keys()],
                    candidates
                });
                return;
            }
            const pg = await session.pwContext.newPage();
            await pg.goto(target, { waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {});
            await pg.bringToFront().catch(() => {});
            const pageUrls = session.pwContext.pages().map((p) => {
                try { return String(p.url() || ''); } catch { return ''; }
            }).filter(Boolean);
            sendJson(res, 200, { ok: true, url: target, pagesCount: pageUrls.length, pages: pageUrls });
        } catch (error) {
            sendJson(res, 500, { ok: false, message: error?.message });
        }
        return;
    }

    // ---- 摄像头注入诊断：这次启动到底有没有挂上注入器 ----
    if (reqUrl.pathname === '/api/camera/status') {
        const pid = reqUrl.searchParams.get('profileId') || '';
        const state = cameraLaunchState.get(pid) || null;
        const store = cameraStore?.loadStore?.() || { profiles: {} };
        const wanted = reqUrl.searchParams.get('profile') || '';
        let selfcheck = state?.selfcheck || state?.startup || null;
        if (!selfcheck && pid) {
            try {
                const checkPath = path.join(getFacecamDir(pid), 'startup-check.json');
                if (fs.existsSync(checkPath)) {
                    const doc = JSON.parse(fs.readFileSync(checkPath, 'utf8'));
                    selfcheck = {
                        ok: Boolean(doc.ok),
                        checkedAt: doc.checkedAt || null,
                        trigger: doc.trigger || 'startup',
                        durationMs: doc.durationMs ?? null,
                        framesDrawn: doc.framesDrawn || null,
                        realProbe: doc.realProbe || null,
                        lastRealProbe: doc.lastRealProbe || null,
                        permissions: doc.permissions ?? null,
                        gumErr: doc.gumErr ?? null,
                        failures: Array.isArray(doc.failures) ? doc.failures : [],
                        detail: {
                            checks: doc.checks || null,
                            environment: doc.environment || null,
                            cameraModel: doc.cameraModel || null
                        },
                        historyCount: Array.isArray(doc.history) ? doc.history.length : 1,
                        path: checkPath
                    };
                }
            } catch { /* ignore */ }
        }
        sendJson(res, 200, {
            ok: true,
            launch: state,
            startup: selfcheck,
            selfcheck,
            moduleLoaded: Boolean(cameraInject),
            storeHasProfile: Boolean(store.profiles[wanted]),
            profiles: Object.keys(store.profiles)
        });
        return;
    }

    // ---- 摄像头遥测聚合查询（仅 loopback，只返回数值与脱敏短字符串） ----
    if (reqUrl.pathname === '/api/camera/telemetry') {
        if (req.method !== 'GET') {
            sendJson(res, 405, { ok: false, message: 'GET only' });
            return;
        }
        try {
            const tel = getCameraTelemetry();
            if (!tel) {
                sendJson(res, 503, { ok: false, message: 'camera telemetry unavailable' });
                return;
            }
            const win = reqUrl.searchParams.get('window') || '24h';
            const qPid = reqUrl.searchParams.get('profileId') || '';
            const qProf = reqUrl.searchParams.get('profile') || '';
            const recentLimit = Number(reqUrl.searchParams.get('limit') || reqUrl.searchParams.get('recent') || 20) || 20;
            const profileKey = (qPid || qProf) ? resolveIdentityProfileId(qPid, qProf) : null;
            const result = tel.query({
                window: win,
                profileKey,
                recentLimit
            });
            sendJson(res, 200, result);
            return;
        } catch (error) {
            sendJson(res, 500, { ok: false, message: error?.message || 'camera telemetry query failed' });
            return;
        }
    }

    // ---- 摄像头人脸框：拖拽框选后只更新 face 字段 ----
    if (reqUrl.pathname === '/api/camera/face') {
        if (req.method !== 'POST') {
            sendJson(res, 405, { ok: false, message: 'POST only' });
            return;
        }
        if (!cameraStore) {
            sendJson(res, 503, { ok: false, message: 'camera module unavailable in this deployment' });
            return;
        }
        try {
            const body = await readJsonBody(req, 64 * 1024);
            const face = cameraStore.setProfileFace(body.profile, body.face || {});
            sendJson(res, 200, { ok: true, face });
            return;
        } catch (error) {
            sendJson(res, error?.code === 'ENOENTRY' ? 404 : 400, {
                ok: false,
                message: error?.message || 'face update failed',
                code: error?.code
            });
            return;
        }
    }

    // ---- 摄像头动作：把 左/右/上/下/摇头/转头/张嘴 打到正在运行的环境页面 ----
    if (reqUrl.pathname === '/api/camera/gesture') {
        if (req.method !== 'POST') {
            sendJson(res, 405, { ok: false, message: 'POST only' });
            return;
        }
        try {
            const body = await readJsonBody(req, 64 * 1024);
            const action = String(body.action || '');
            const holdMs = Number(body.ms) > 0 ? Number(body.ms) : 900;
            const wanted = String(body.profileId || body.profile || '');
            if (!action) {
                emitCameraTelemetry('camera_gesture', { action: 'unknown', channel: 'none', status: 400, api_ok: false, kernel_applied: false, latency_ms: null, fail_code: 'api_rejected' }, wanted || null);
                sendJson(res, 400, { ok: false, message: 'action required' });
                return;
            }
            const allowed = new Set(['left', 'right', 'turn', 'up', 'down', 'nod', 'shake', 'mouth', 'blink', 'reset']);
            if (!allowed.has(action)) {
                emitCameraTelemetry('camera_gesture', { action, channel: 'none', status: 400, api_ok: false, kernel_applied: false, latency_ms: null, fail_code: 'api_rejected' }, wanted || null);
                sendJson(res, 400, { ok: false, message: `unsupported action: ${action}` });
                return;
            }
            // 找到该环境的运行会话（activeLocalProcesses 以 profileId 为键）
            let session = activeLocalProcesses.get(wanted) || null;
            let resolvedProfileId = session ? wanted : '';
            if (!session) {
                for (const [id, proc] of activeLocalProcesses.entries()) {
                    if (id === wanted || proc?.profileName === wanted || proc?.name === wanted) {
                        session = proc;
                        resolvedProfileId = id;
                        break;
                    }
                }
            }
            const kernelTargetId = resolvedProfileId || wanted;
            const selfTestPrefix = String(process.env.CAMERA_SELFTEST_URL || 'http://127.0.0.1:18080/').trim().replace(/\/+$/, '') || 'http://127.0.0.1:18080';
            const readGestureKernelSnap = async (targetPage) => {
                if (!targetPage || targetPage.isClosed?.()) return null;
                return targetPage.evaluate(() => {
                    let k = window.__CAMERA_KERNEL__;
                    let hasProbeEl = false;
                    if (!k || typeof k !== 'object') {
                        const el = document.getElementById('cfx-probe-state');
                        if (el && el.textContent && el.textContent.trim().startsWith('{')) {
                            hasProbeEl = true;
                            try {
                                const st = JSON.parse(el.textContent);
                                if (st?.kernel && typeof st.kernel === 'object') k = st.kernel;
                            } catch { /* ignore */ }
                        }
                    } else {
                        hasProbeEl = Boolean(document.getElementById('cfx-probe-state'));
                    }
                    if (!k || typeof k !== 'object') return null;
                    return {
                        currentAction: k.currentAction ?? null,
                        actionTriggerCount: Number(k.actionTriggerCount || 0),
                        lastAction: k.lastAction ?? null,
                        lastActionAt: k.lastActionAt ?? null,
                        actionNames: Array.isArray(k.actionNames) ? k.actionNames : null,
                        framesDrawn: Number(k.framesDrawn || 0),
                        streamIssued: Boolean(k.streamIssued),
                        hasProbeEl
                    };
                }).catch(() => null);
            };
            const readFacecamActionAck = (targetId) => {
                if (!targetId) return null;
                try {
                    const ackPath = path.join(getFacecamDir(targetId), 'action-ack.json');
                    if (!fs.existsSync(ackPath)) return null;
                    const parsed = JSON.parse(fs.readFileSync(ackPath, 'utf8'));
                    return parsed && typeof parsed === 'object' ? parsed : null;
                } catch {
                    return null;
                }
            };

            const pages = (session?.pwContext?.pages?.() || []).filter((p) => {
                try { return !p.isClosed?.(); } catch { return false; }
            });
            const httpPages = pages.filter((p) => {
                try { return /^https?:\/\//i.test(String(p.url() || '')); } catch { return false; }
            });
            let page = null;
            let selectedInitialSnap = null;
            if (httpPages.length === 1) {
                page = httpPages[0];
                selectedInitialSnap = await readGestureKernelSnap(page);
            } else if (httpPages.length > 1) {
                // Multi-tab target selection: prefer the tab actively streaming virtual camera / exposing live kernel diag
                const scored = await Promise.all(httpPages.map(async (p, idx) => {
                    let url = '';
                    try { url = String(p.url() || '').replace(/\/+$/, ''); } catch { /* ignore */ }
                    const snap = await readGestureKernelSnap(p);
                    const isSelfTest = Boolean(url && url === selfTestPrefix);
                    let score = 0;
                    if (snap) {
                        score += 50;
                        if (snap.streamIssued || snap.framesDrawn > 0) score += 100;
                        if (snap.hasProbeEl) score += 10;
                    }
                    if (isSelfTest) score += 20;
                    return { page: p, snap, score, idx };
                }));
                scored.sort((a, b) => (b.score - a.score) || (a.idx - b.idx));
                page = scored[0]?.page || null;
                selectedInitialSnap = scored[0]?.snap || null;
            } else {
                page = pages[0] || null;
            }

            // Verify loaded actionNames from live kernel (preferred) or disk actions.json — never lie with ok:true when empty
            let kernelActionNames = Array.isArray(selectedInitialSnap?.actionNames) ? selectedInitialSnap.actionNames : null;
            if (!Array.isArray(kernelActionNames) && page) {
                try {
                    const liveNames = await page.evaluate(() => {
                        const el = document.getElementById('cfx-probe-state');
                        if (el && el.textContent) {
                            try {
                                const st = JSON.parse(el.textContent);
                                if (Array.isArray(st?.kernel?.actionNames)) return st.kernel.actionNames;
                            } catch { /* ignore */ }
                        }
                        if (Array.isArray(window.__CAMERA_KERNEL__?.actionNames)) return window.__CAMERA_KERNEL__.actionNames;
                        return null;
                    });
                    if (Array.isArray(liveNames)) kernelActionNames = liveNames;
                } catch { /* ignore */ }
            }
            if (!Array.isArray(kernelActionNames) && kernelTargetId) {
                try {
                    const diskActionsPath = path.join(getFacecamDir(kernelTargetId), 'actions.json');
                    if (fs.existsSync(diskActionsPath)) {
                        const parsed = JSON.parse(fs.readFileSync(diskActionsPath, 'utf8'));
                        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                            kernelActionNames = Object.entries(parsed)
                                .filter(([, v]) => Array.isArray(v) && v.length > 0)
                                .map(([k]) => k);
                        }
                    }
                } catch { /* ignore */ }
            }
            const availableActions = Array.isArray(kernelActionNames) ? kernelActionNames : [];
            const hasTargetAction = action === 'reset'
                ? availableActions.length > 0
                : availableActions.includes(action) || (action === 'shake' && availableActions.includes('left') && availableActions.includes('right'));
            if (availableActions.length === 0 || !hasTargetAction) {
                emitCameraTelemetry('camera_gesture', { action, channel: 'none', status: 409, api_ok: false, kernel_applied: false, latency_ms: null, fail_code: 'api_rejected' }, kernelTargetId || null);
                sendJson(res, 409, {
                    ok: false,
                    message: '该环境未加载动作帧包，请重启环境',
                    action,
                    availableActions
                });
                return;
            }

            // Snapshot kernel action state right before dispatch so we can verify true kernel application asynchronously
            const beforeKernelSnap = selectedInitialSnap || (await readGestureKernelSnap(page));
            const beforeAck = readFacecamActionAck(kernelTargetId);
            const gestureDispatchedAt = Date.now();

            let kernelAction = { ok: false, path: null };
            try {
                if (kernelTargetId) {
                    kernelAction = writeFacecamAction(kernelTargetId, action, holdMs);
                }
            } catch (error) {
                console.error('[camera.gesture.disk.failed]', JSON.stringify({ profile: kernelTargetId, action, error: error?.message }));
            }
            if (!page && !kernelAction.ok) {
                emitCameraTelemetry('camera_gesture', { action, channel: 'none', status: 409, api_ok: false, kernel_applied: false, latency_ms: null, fail_code: 'api_rejected' }, kernelTargetId || null);
                sendJson(res, 409, { ok: false, message: '该环境未在运行，先启动环境再触发动作' });
                return;
            }
            // 帧源模式下，动作片段由相机服务播放（3D 几何帧），这里把动作转发过去
            let served = null;
            try {
                const store = cameraStore?.loadStore?.() || { profiles: {} };
                const keys = [wanted, body.profile, body.profileName, body.name].filter(Boolean);
                let entry = keys.map((k) => store.profiles[k]).find(Boolean) || null;
                if (!entry) {
                    // 兜底：按 id → name 反查（profileId 与 store 键不同名时）
                    for (const [k, v] of Object.entries(store.profiles)) {
                        if (k && (k === wanted || k === body.profile)) { entry = v; break; }
                    }
                }
                if (entry?.mode === 'frames' && typeof entry.url === 'string') {
                    const base = entry.url.replace(/\/frame\.jpg.*$/, '').replace(/\/$/, '');
                    // 帧流经 LB 落到某台节点，手势请求可能落到另一台 —— 广播到全部节点，谁在出流谁播
                    const nodes = String(process.env.CAMERA_FEED_NODES || '')
                        .split(',').map((x) => x.trim()).filter(Boolean);
                    if (!nodes.length && /^(\d+\.){3}\d+/.test(base)) {
                        const m = base.match(/^(https?:\/\/)((\d+\.){3})\d+(:\d+)?/);
                        if (m) nodes.push(...['10', '11', '12', '13'].map((n) => `${m[1]}${m[2]}${n}${m[4] || ''}`));
                    }
                    if (/^https?:\/\//.test(base)) nodes.push(base);
                    const results = await Promise.all(nodes.map(async (n) => {
                        try {
                            const r = await fetch(`${n}/gesture?action=${encodeURIComponent(action)}`, {
                                method: 'GET', signal: AbortSignal.timeout(3000)
                            });
                            return await r.json().catch(() => null);
                        } catch { return null; }
                    }));
                    served = results.find((x) => x && x.ok) || null;
                }
            } catch (error) {
                served = { ok: false, message: error?.message };
            }

            let applied = false;
            if (page) {
                try {
                    applied = await page.evaluate(
                        ({ a, ms }) => (typeof window.__CAMERA_GESTURE__ === 'function'
                            ? window.__CAMERA_GESTURE__(a, ms)
                            : false),
                        { a: action, ms: holdMs }
                    );
                } catch {
                    applied = false;
                }
            }
            const ok = Boolean(kernelAction.ok) || Boolean(applied) || Boolean(served?.ok);
            const gestureChannel = kernelAction.ok
                ? 'kernel'
                : (served?.ok ? 'frames' : (applied ? 'page' : 'none'));
            const gestureStatus = ok ? 200 : 409;
            sendJson(res, gestureStatus, ok
                ? { ok: true, action, ms: holdMs, kernelFile: kernelAction.ok ? kernelAction.path : null, page: Boolean(applied), clip: served?.ok ? served.frames : null }
                : { ok: false, message: '页面里没有摄像头注入（先给该环境配摄像头并重启）' });
            const gestureResponseSentAt = Date.now();

            // Async non-blocking measurement: API response -> kernel currentAction change (target tab preferred, kernel actor ack fallback for isolated-world sites)
            void (async () => {
                let kernelApplied = false;
                let measuredLatencyMs = null;
                let failCode = ok ? 'kernel_not_applied' : 'api_rejected';
                try {
                    const hasPageTarget = Boolean(page && !page.isClosed?.());
                    if (ok && (hasPageTarget || kernelAction.ok)) {
                        const deadline = gestureResponseSentAt + 2500;
                        const prevCount = Number(beforeKernelSnap?.actionTriggerCount || 0);
                        const prevLastAt = beforeKernelSnap?.lastActionAt ?? null;
                        const prevCur = beforeKernelSnap?.currentAction ?? null;
                        const prevAckSeq = Number(beforeAck?.seq || 0);
                        const prevAckAt = Number(beforeAck?.appliedAt || 0);
                        let sawKernelDiag = Boolean(beforeKernelSnap || beforeAck);
                        while (Date.now() < deadline) {
                            if (page && !page.isClosed?.()) {
                                const cur = await readGestureKernelSnap(page);
                                if (cur) {
                                    sawKernelDiag = true;
                                    const countBumped = cur.actionTriggerCount > prevCount;
                                    const timeBumped = cur.lastActionAt !== null && cur.lastActionAt !== prevLastAt;
                                    const actionChanged = action === 'reset'
                                        ? ((prevCur !== null && cur.currentAction === null) || countBumped || timeBumped)
                                        : (
                                            (cur.currentAction === action && (cur.currentAction !== prevCur || countBumped || timeBumped))
                                            || (action === 'shake' && (countBumped || timeBumped || (cur.currentAction && cur.currentAction !== prevCur && (cur.currentAction === 'shake' || cur.currentAction === 'left' || cur.currentAction === 'right'))))
                                            || (countBumped && (cur.lastAction === action || cur.currentAction === action))
                                        );
                                    if (actionChanged) {
                                        kernelApplied = true;
                                        measuredLatencyMs = Math.max(1, Date.now() - gestureResponseSentAt);
                                        failCode = null;
                                        break;
                                    }
                                }
                            }
                            // Fallback when target tab is a real site without #cfx-probe-state (Camoufox isolated world)
                            if (kernelAction.ok && kernelTargetId) {
                                const ack = readFacecamActionAck(kernelTargetId);
                                if (ack && ack.ok === true) {
                                    sawKernelDiag = true;
                                    const ackSeq = Number(ack.seq || 0);
                                    const ackAt = Number(ack.appliedAt || 0);
                                    const isFreshAck = (ackSeq > prevAckSeq && ackAt >= gestureDispatchedAt - 50)
                                        || (ackAt >= gestureDispatchedAt && ackAt !== prevAckAt);
                                    const ackMatches = action === 'reset'
                                        ? (ack.currentAction === null || ack.action === 'reset')
                                        : (ack.action === action || ack.currentAction === action);
                                    if (isFreshAck && ackMatches) {
                                        kernelApplied = true;
                                        measuredLatencyMs = Math.max(1, Date.now() - gestureResponseSentAt);
                                        failCode = null;
                                        break;
                                    }
                                }
                            }
                            await new Promise((r) => setTimeout(r, 25));
                        }
                        if (!kernelApplied) {
                            measuredLatencyMs = null;
                            failCode = sawKernelDiag ? 'timeout' : 'kernel_not_applied';
                        }
                    }
                } catch {
                    kernelApplied = false;
                    measuredLatencyMs = null;
                    failCode = ok ? 'kernel_not_applied' : 'api_rejected';
                }
                emitCameraTelemetry('camera_gesture', {
                    action,
                    channel: gestureChannel,
                    status: gestureStatus,
                    api_ok: ok,
                    kernel_applied: kernelApplied,
                    latency_ms: kernelApplied ? measuredLatencyMs : null,
                    fail_code: failCode
                }, kernelTargetId || null);
            })();
            return;
        } catch (error) {
            emitCameraTelemetry('camera_gesture', { action: 'unknown', channel: 'none', status: 500, api_ok: false, kernel_applied: false, latency_ms: null, fail_code: 'api_rejected' }, null);
            sendJson(res, 500, { ok: false, message: error?.message || 'gesture failed' });
            return;
        }
    }

    // ---- 摄像头动作素材异步生成：接收原图（multipart 或 JSON dataUrl）原分辨率落盘并调度 diffusion_swap.py --mode full-pack ----
    if (reqUrl.pathname === '/api/camera/identity/status') {
        if (req.method !== 'GET') {
            sendJson(res, 405, { ok: false, message: 'GET only' });
            return;
        }
        const qPid = reqUrl.searchParams.get('profileId') || '';
        const qProf = reqUrl.searchParams.get('profile') || '';
        const qKind = String(reqUrl.searchParams.get('kind') || '').toLowerCase();
        let targetPid = (qPid || qProf) ? resolveIdentityProfileId(qPid, qProf) : '';
        if (!targetPid) {
            // Find most recent job in memory or on disk
            let best = null;
            let bestTs = -1;
            for (const [k, v] of cameraIdentityJobs.entries()) {
                const ts = Date.parse(v.updatedAt || v.startedAt || '') || 0;
                if (ts >= bestTs) { bestTs = ts; best = k; }
            }
            if (!best && fs.existsSync(FACECAM_ROOT)) {
                try {
                    for (const entry of fs.readdirSync(FACECAM_ROOT)) {
                        const sp = path.join(FACECAM_ROOT, entry, 'identity-status.json');
                        if (fs.existsSync(sp)) {
                            const mt = fs.statSync(sp).mtimeMs;
                            if (mt >= bestTs) { bestTs = mt; best = entry; }
                        }
                    }
                } catch { /* ignore */ }
            }
            targetPid = best || resolveIdentityProfileId('', '');
        }
        const { active, byKind } = getIdentityStoreForProfile(targetPid, qProf || targetPid);
        const selected = (qKind === 'portrait' || qKind === 'document') ? byKind[qKind] : active;
        const packInfo = inspectFacecamPackStatus(targetPid);
        sendJson(res, 200, {
            ok: true,
            ...selected,
            byKind,
            hasPack: packInfo.hasPack,
            packActionCount: packInfo.actionCount,
            packSource: packInfo.packSource,
            recordingBatch: packInfo.recordingBatch || selected?.recordingBatch || null
        });
        return;
    }

    if (reqUrl.pathname === '/api/camera/identity') {
        if (req.method !== 'POST') {
            sendJson(res, 405, { ok: false, message: 'POST only' });
            return;
        }
        try {
            const ct = String(req.headers['content-type'] || '');
            let rawProfileId = reqUrl.searchParams.get('profileId') || '';
            let rawProfile = reqUrl.searchParams.get('profile') || '';
            let rawKind = reqUrl.searchParams.get('kind') || 'portrait';
            let size = reqUrl.searchParams.get('size') || '1280x720';
            let frames = Number(reqUrl.searchParams.get('frames') || 32) || 32;
            let recordingDir = reqUrl.searchParams.get('recordingDir') || '';
            let tier = reqUrl.searchParams.get('tier') || 'fast';
            let imageBuffer = null;

            if (/multipart\/form-data/i.test(ct)) {
                const rawBuf = await readRawBody(req, 48 * 1024 * 1024);
                const { fields, files } = parseMultipartFormData(rawBuf, ct);
                if (fields.profileId) rawProfileId = fields.profileId;
                if (fields.profile || fields.name) rawProfile = fields.profile || fields.name;
                if (fields.kind) rawKind = fields.kind;
                if (fields.size) size = fields.size;
                if (fields.frames) frames = Number(fields.frames) || 32;
                if (fields.recordingDir) recordingDir = fields.recordingDir;
                if (fields.tier) tier = fields.tier;
                const fileEntry = files.image || Object.values(files)[0];
                if (fileEntry?.buffer?.length) {
                    imageBuffer = fileEntry.buffer;
                }
            } else {
                const body = await readJsonBody(req, 48 * 1024 * 1024);
                if (body.profileId) rawProfileId = String(body.profileId);
                if (body.profile || body.name) rawProfile = String(body.profile || body.name);
                if (body.kind) rawKind = String(body.kind);
                if (body.size) size = String(body.size);
                if (body.frames) frames = Number(body.frames) || 32;
                if (body.recordingDir) recordingDir = String(body.recordingDir);
                if (body.tier) tier = String(body.tier);
                const rawDataUrl = String(body.dataUrl || body.image || '');
                const m = /^data:image\/(?:jpeg|jpg|png|webp);base64,(.+)$/i.exec(rawDataUrl.trim());
                if (m) {
                    imageBuffer = Buffer.from(m[1], 'base64');
                }
            }

            const kind = String(rawKind || '').toLowerCase() === 'document' ? 'document' : 'portrait';
            if (!imageBuffer || imageBuffer.length === 0) {
                sendJson(res, 400, { ok: false, message: '缺少图片数据（请通过 multipart image 字段或 JSON dataUrl 提交）' });
                return;
            }
            const fmt = detectImageBufferFormat(imageBuffer);
            if (!fmt) {
                sendJson(res, 400, { ok: false, message: '不支持的图片格式（仅支持 JPEG / PNG / WebP）' });
                return;
            }

            const profileId = resolveIdentityProfileId(rawProfileId, rawProfile);
            const cur = cameraIdentityJobs.get(profileId);
            if (cur && (cur.state === 'running' || cur.byKind?.portrait?.state === 'running' || cur.byKind?.document?.state === 'running')) {
                sendJson(res, 409, {
                    ok: false,
                    message: '该环境正在生成视频素材，请等待当前任务完成',
                    status: formatIdentityStatusPublic(cur),
                    byKind: cur.byKind || null
                });
                return;
            }

            const status = startCameraIdentityJob({
                profileId,
                profile: rawProfile || profileId,
                imageBuffer,
                kind,
                size,
                frames,
                recordingDir,
                tier
            });
            sendJson(res, 202, { ok: true, accepted: true, ...status });
            return;
        } catch (error) {
            const code = Number(error?.statusCode || error?.status) || 400;
            sendJson(res, code, { ok: false, message: error?.message || 'camera identity submit failed' });
            return;
        }
    }

    // ---- 实时换脸摄像头权限探测（--probe-permission）----
    const probeLiveCameraPermission = async () => {
        const pyBin = process.env.FACESWAP_PYTHON || path.join(os.homedir(), 'faceswap', 'venv', 'bin', 'python');
        const daemonScriptCandidates = [
            process.env.FACESWAP_DAEMON_SCRIPT || '',
            path.resolve(__dirname, '../../camera/live/daemon.py'),
            path.resolve(__dirname, '../camera/live/daemon.py'),
            path.resolve(process.cwd(), 'camera/live/daemon.py')
        ].filter(Boolean);
        const daemonScript = daemonScriptCandidates.find((p) => fs.existsSync(p));
        if (!fs.existsSync(pyBin) || !daemonScript) {
            return {
                ok: false,
                exitCode: -1,
                code: 'LIVE_ENV_MISSING',
                message: '未找到实时换脸运行环境（~/faceswap/venv 或 camera/live/daemon.py），已保持预生成帧模式'
            };
        }
        return await new Promise((resolve) => {
            execFile(pyBin, [daemonScript, '--probe-permission'], { timeout: 5000, maxBuffer: 512 * 1024 }, (err, stdout) => {
                const rawOut = String(stdout || '').trim();
                const lastLine = rawOut.split(/\r?\n/).filter(Boolean).pop() || '';
                let parsed = null;
                try {
                    if (lastLine.startsWith('{')) parsed = JSON.parse(lastLine);
                } catch { /* ignore */ }
                const exitCode = err ? (typeof err.code === 'number' ? err.code : 1) : 0;
                if (!err && parsed?.ok) {
                    resolve({ ok: true, exitCode: 0, ...parsed });
                    return;
                }
                if (parsed && parsed.ok === false) {
                    resolve({ ok: false, exitCode, ...parsed });
                    return;
                }
                resolve({
                    ok: false,
                    exitCode,
                    code: exitCode === 3 ? 'TCC_DENIED' : 'PROBE_FAILED',
                    message: parsed?.message || err?.message || '摄像头权限探测失败'
                });
            });
        });
    };

    const readLiveRuntimeStatus = (key) => {
        if (!key) return null;
        try {
            const p = path.join(getFacecamDir(key), 'live-runtime.json');
            if (!fs.existsSync(p)) return null;
            const parsed = JSON.parse(fs.readFileSync(p, 'utf8'));
            return parsed && typeof parsed === 'object' ? parsed : null;
        } catch {
            return null;
        }
    };

    if (reqUrl.pathname === '/api/camera/live/probe') {
        if (req.method !== 'GET' && req.method !== 'POST') {
            sendJson(res, 405, { ok: false, message: 'GET / POST only' });
            return;
        }
        const probe = await probeLiveCameraPermission();
        sendJson(res, probe.ok ? 200 : (probe.exitCode === 3 ? 403 : 500), probe);
        return;
    }

    // ---- 摄像头接入：上传图片 / 远端帧源 / 动作素材，按环境生效（loopback 已在上面校验） ----
    if (reqUrl.pathname === '/api/camera/source') {
        if (!cameraStore) {
            sendJson(res, 503, { ok: false, message: 'camera module unavailable in this deployment' });
            return;
        }
        let sourceTelemetryMode = 'unknown';
        let sourceTelemetryProfile = null;
        try {
            const { loadStore, setProfileSource, clearProfileSource, setDefaultSource, summarize } = cameraStore;
            if (req.method === 'GET') {
                // ?preview=1&profile=X 直接回图片字节，供 UI 显示缩略图
                if (reqUrl.searchParams.get('preview') === '1') {
                    const shot = cameraStore.getProfileImage?.(reqUrl.searchParams.get('profile') || '');
                    if (!shot) {
                        sendJson(res, 404, { ok: false, message: 'no image for this profile' });
                        return;
                    }
                    res.writeHead(200, {
                        'Content-Type': shot.mime,
                        'Content-Length': shot.buffer.length,
                        'Cache-Control': 'no-store'
                    });
                    res.end(shot.buffer);
                    return;
                }
                const store = loadStore();
                const summary = summarize(store);
                const qPid = reqUrl.searchParams.get('profileId') || '';
                const qProf = reqUrl.searchParams.get('profile') || '';
                const packStatus = {};
                const keysToCheck = new Set([
                    ...Object.keys(summary.profiles || {}),
                    ...[qPid, qProf].filter(Boolean)
                ]);
                for (const k of keysToCheck) {
                    const info = inspectFacecamPackStatus(k);
                    packStatus[k] = {
                        hasPack: info.hasPack,
                        actionCount: info.actionCount,
                        idleCount: info.idleCount,
                        packSource: info.packSource,
                        recordingBatch: info.recordingBatch
                    };
                }
                const directPack = qPid
                    ? inspectFacecamPackStatus(qPid)
                    : (qProf ? inspectFacecamPackStatus(qProf) : null);
                const fallbackPack = (!directPack?.hasPack && qProf && qPid && qProf !== qPid)
                    ? inspectFacecamPackStatus(qProf)
                    : null;
                const resolvedPack = directPack?.hasPack ? directPack : (fallbackPack?.hasPack ? fallbackPack : directPack);
                let liveDaemon = { online: false };
                try {
                    const lr = await fetch('http://127.0.0.1:18765/health', {
                        cache: 'no-store',
                        signal: AbortSignal.timeout(300)
                    });
                    if (lr.ok) {
                        const lj = await lr.json();
                        liveDaemon = {
                            online: Boolean(lj?.ok),
                            captureMode: lj?.captureMode || 'camera',
                            measuredFps: lj?.measuredFps ?? null,
                            e2eP50Ms: lj?.e2eP50Ms ?? null,
                            e2eP95Ms: lj?.e2eP95Ms ?? null,
                            faceDetected: Boolean(lj?.faceDetected),
                            width: lj?.width ?? 1280,
                            height: lj?.height ?? 720,
                            sourceFace: lj?.sourceFace ?? null
                        };
                    }
                } catch {
                    liveDaemon = { online: false };
                }
                const liveRuntime = {};
                for (const k of keysToCheck) {
                    const rt = readLiveRuntimeStatus(k);
                    if (rt) liveRuntime[k] = rt;
                }
                const activeRuntime = (qPid ? liveRuntime[qPid] : null) || (qProf ? liveRuntime[qProf] : null) || null;
                sendJson(res, 200, {
                    ok: true,
                    ...summary,
                    packStatus,
                    liveDaemon,
                    liveRuntime,
                    ...(activeRuntime ? { effectiveRuntime: activeRuntime } : {}),
                    ...(resolvedPack ? {
                        hasPack: resolvedPack.hasPack,
                        packActionCount: resolvedPack.actionCount,
                        packSource: resolvedPack.packSource,
                        recordingBatch: resolvedPack.recordingBatch
                    } : {})
                });
                return;
            }
            if (req.method === 'POST') {
                const body = await readJsonBody(req, 32 * 1024 * 1024);
                const scope = body.scope === 'default' ? 'default' : 'profile';
                const profileKey = String(body.profile || '').trim();
                const profileIdKey = String(body.profileId || '').trim();
                const facecamKey = profileIdKey || profileKey;
                sourceTelemetryProfile = scope === 'default' ? 'default' : (facecamKey || null);
                sourceTelemetryMode = body.off ? 'off' : String(body?.source?.mode || 'unknown').toLowerCase();

                const prepareSource = (rawSource) => {
                    if (!rawSource || typeof rawSource !== 'object') return rawSource;
                    const next = { ...rawSource };
                    const nextMode = String(next.mode || '').toLowerCase();
                    if (nextMode === 'pack') {
                        if (!next.url) next.url = DEFAULT_CAMERA_LIVE_FEED_URL;
                    } else if (nextMode === 'live') {
                        if (!next.liveUrl) next.liveUrl = next.url || 'http://127.0.0.1:18765/stream.bin';
                        next.liveCapture = String(next.liveCapture || 'daemon').toLowerCase() === 'browser' ? 'browser' : 'daemon';
                        next.swapUrl = next.swapUrl || next.liveUrl.replace(/\/stream\.bin(?:\?.*)?$/i, '/swap');
                        next.url = next.liveUrl;
                        if (!next.width) next.width = 1280;
                        if (!next.height) next.height = 720;
                        if (!next.fps) next.fps = 30;
                    } else if (nextMode === 'frames') {
                        if (!next.url) next.url = DEFAULT_CAMERA_LIVE_FEED_URL;
                    } else if (nextMode === 'image') {
                        if (!next.image) {
                            // 切回图片模式时，优先复用已存图片或上次备份的图片，避免丢失静帧
                            const existing = profileKey ? cameraStore.getProfileImage?.(profileKey) : null;
                            if (existing?.buffer?.length) {
                                next.image = `data:${existing.mime};base64,${existing.buffer.toString('base64')}`;
                            } else {
                                const candidates = [
                                    facecamKey ? path.join(getFacecamDir(facecamKey), 'last-image.jpg') : '',
                                    profileKey && profileKey !== facecamKey ? path.join(getFacecamDir(profileKey), 'last-image.jpg') : '',
                                    facecamKey ? path.join(getFacecamDir(facecamKey), 'identity.jpg') : '',
                                    profileKey && profileKey !== facecamKey ? path.join(getFacecamDir(profileKey), 'identity.jpg') : ''
                                ].filter(Boolean);
                                for (const fp of candidates) {
                                    if (fs.existsSync(fp)) {
                                        const buf = fs.readFileSync(fp);
                                        const fmt = detectImageBufferFormat(buf);
                                        if (fmt) {
                                            next.image = `data:${fmt.mime};base64,${buf.toString('base64')}`;
                                            break;
                                        }
                                    }
                                }
                            }
                            if (!next.image) {
                                throw Object.assign(new Error('尚无已上传的图片，请先选择一张图片'), { code: 'ENOIMAGE' });
                            }
                        } else if (facecamKey) {
                            // 备份图片，便于在 image / frames / pack 之间自由切换不丢原图（且不删除已有素材）
                            try {
                                const m = /^data:image\/(?:jpeg|jpg|png|webp);base64,(.+)$/i.exec(String(next.image));
                                if (m) {
                                    const dir = getFacecamDir(facecamKey);
                                    fs.mkdirSync(dir, { recursive: true });
                                    writeFileAtomicSync(path.join(dir, 'last-image.jpg'), Buffer.from(m[1], 'base64'));
                                }
                            } catch { /* ignore */ }
                        }
                    }
                    return next;
                };

                if (scope === 'default') {
                    const prepared = body.off ? null : prepareSource(body.source);
                    const saved = setDefaultSource(prepared);
                    emitCameraTelemetry('camera_source_set', {
                        mode: body.off ? 'off' : (saved?.mode || 'off'),
                        ok: true,
                        err_code: null
                    }, 'default');
                    sendJson(res, 200, { ok: true, scope, source: saved ? { mode: saved.mode, size: `${saved.width}x${saved.height}` } : null });
                    return;
                }
                if (body.off) {
                    // 注意：关闭或切换模式均保留 /tmp/facecam/<profile>/ 素材目录，不删除已生成素材
                    const existed = clearProfileSource(body.profile);
                    emitCameraTelemetry('camera_source_set', {
                        mode: 'off',
                        ok: true,
                        err_code: null
                    }, facecamKey || body.profile || null);
                    sendJson(res, 200, { ok: true, profile: body.profile, removed: existed });
                    return;
                }
                const prepared = prepareSource(body.source);
                // Pre-check macOS camera TCC permission before switching to daemon-captured live mode
                if (prepared?.mode === 'live' && prepared.liveCapture !== 'browser' && !body.skipPermissionProbe) {
                    let daemonCameraOnline = false;
                    try {
                        const hr = await fetch('http://127.0.0.1:18765/health', {
                            cache: 'no-store',
                            signal: AbortSignal.timeout(300)
                        });
                        if (hr.ok) {
                            const hj = await hr.json();
                            daemonCameraOnline = Boolean(hj?.ok && hj?.captureMode !== 'swap-only');
                        }
                    } catch { /* probe locally below */ }

                    if (!daemonCameraOnline) {
                        const probe = await probeLiveCameraPermission();
                        if (!probe.ok) {
                            const reason = probe.message || '摄像头权限被拒';
                            if (facecamKey) {
                                try {
                                    const dir = getFacecamDir(facecamKey);
                                    fs.mkdirSync(dir, { recursive: true });
                                    writeFileAtomicSync(
                                        path.join(dir, 'live-runtime.json'),
                                        JSON.stringify({
                                            mode: 'live-fallback',
                                            configuredMode: 'live',
                                            liveCapture: 'daemon',
                                            liveFallbackReason: reason,
                                            liveLastFrameAgeMs: null,
                                            updatedAt: new Date().toISOString()
                                        })
                                    );
                                } catch { /* ignore */ }
                            }
                            emitCameraTelemetry('camera_source_set', {
                                mode: 'live',
                                ok: false,
                                err_code: probe.code || 'TCC_DENIED'
                            }, facecamKey || body.profile || null);
                            sendJson(res, probe.exitCode === 3 ? 403 : 400, {
                                ok: false,
                                code: probe.code || 'CAMERA_TCC_DENIED',
                                effectiveMode: 'pack',
                                liveFallbackReason: reason,
                                message: reason,
                                probe
                            });
                            return;
                        }
                    }
                }
                const saved = setProfileSource(body.profile, prepared);
                // Persist kernel mode ('live' | 'pack') to /tmp/facecam/<profile>/config.json so restarting the profile takes effect immediately
                if (facecamKey && (saved.mode === 'live' || saved.mode === 'pack')) {
                    try {
                        if (saved.mode === 'pack' && saved.packSource === 'diffusion') {
                            const localDiff = readLocalDiffusionPackDir(getFacecamDir(facecamKey));
                            if (localDiff) {
                                writeFacecamDiskPack(facecamKey, saved, localDiff, { preserveAction: true, packSource: 'diffusion' });
                                cameraPackCache.delete(body.profile);
                                cameraPackCache.delete(facecamKey);
                            } else {
                                prepareFacecamDiskConfig(facecamKey, saved);
                            }
                        } else {
                            prepareFacecamDiskConfig(facecamKey, saved);
                        }
                        if (saved.mode === 'pack') {
                            // Clear stale live-fallback runtime marker when explicitly switching back to pack
                            writeFileAtomicSync(
                                path.join(getFacecamDir(facecamKey), 'live-runtime.json'),
                                JSON.stringify({
                                    mode: 'pack',
                                    configuredMode: 'pack',
                                    packSource: saved.packSource || null,
                                    liveCapture: 'daemon',
                                    liveFallbackReason: null,
                                    liveLastFrameAgeMs: null,
                                    updatedAt: new Date().toISOString()
                                })
                            );
                        }
                    } catch { /* ignore disk seed error */ }
                }
                const packInfo = inspectFacecamPackStatus(facecamKey || body.profile);
                emitCameraTelemetry('camera_source_set', {
                    mode: saved.mode,
                    ok: true,
                    err_code: null
                }, facecamKey || body.profile || null);
                sendJson(res, 200, {
                    ok: true,
                    profile: body.profile,
                    effectiveMode: saved.mode,
                    source: {
                        mode: saved.mode,
                        liveCapture: saved.liveCapture || 'daemon',
                        size: `${saved.width}x${saved.height}`,
                        fps: saved.fps,
                        label: saved.label,
                        url: saved.url,
                        liveUrl: saved.liveUrl,
                        swapUrl: saved.swapUrl
                    },
                    hasPack: packInfo.hasPack,
                    packActionCount: packInfo.actionCount
                });
                return;
            }
            sendJson(res, 405, { ok: false, message: 'GET / POST only' });
            return;
        } catch (error) {
            if (req.method === 'POST') {
                emitCameraTelemetry('camera_source_set', {
                    mode: sourceTelemetryMode,
                    ok: false,
                    err_code: normalizeErrCode(error?.code || error?.message)
                }, sourceTelemetryProfile);
            }
            sendJson(res, 400, { ok: false, message: error?.message || 'camera source failed', code: error?.code });
            return;
        }
    }


    if (reqUrl.pathname === '/api/health' && req.method === 'GET') {
        // Avoid spawning a synchronous `sysctl` child process on the critical health-probe path
        // during cold launch; return cached port-range info if already computed.
        const portRangeStatus = cachedMacEphemeralPortCheck || {
            supported: process.platform === 'darwin',
            platform: process.platform,
            first: null,
            last: null,
            expectedMin: 49152,
            expectedMax: 65535,
            healthy: true,
            warning: null,
            remediationCommand: null
        };
        sendJson(res, 200, {
            ok: true,
            service: 'camoufox-studio-ui',
            edition: EFFECTIVE_EDITION,
            localRunnerReady: !CLOUD_MODE,
            version: STUDIO_VERSION,
            port: activePort,
            pid: process.pid,
            bootedAt: BRIDGE_BOOTED_AT,
            reexecGeneration: BRIDGE_REEXEC_GENERATION,
            codeUpdatePending: Boolean(pendingCodeReloadInfo),
            strictNoDirectEgress: STRICT_NO_DIRECT_EGRESS,
            cloudMode: CLOUD_MODE,
            hostEphemeralPortRange: portRangeStatus,
            nonce: process.env.CAMOUFOX_UI_HEALTH_NONCE || null
        });
        return;
    }

    if (!CLOUD_MODE && (reqUrl.pathname === '/cloud-proxy' || reqUrl.pathname.startsWith('/cloud-proxy/'))) {
        // /cloud-proxy/* only proxies to the trusted configured Cloud Gateway with pinned TLS SHA-256,
        // and the Cloud Gateway itself enforces full user/admin RBAC on every request — so both
        // User Mode (non-admin accounts) and Admin Mode can authenticate through it.
        const state = loadState();
        const cloudCfg = normalizeCloudConfig(state.cloudConfig || {});
        proxyCloudHttpRequest(req, res, {
            serverUrl: cloudCfg.serverUrl,
            tlsFingerprintSha256: cloudCfg.tlsFingerprintSha256,
            proxyPrefix: '/cloud-proxy',
            blockedCookiePairs: staleCloudProxyCookies,
            onCloudSessionCookie: (cookiePair) => {
                if (cookiePair) {
                    staleCloudProxyCookies.delete(cookiePair);
                }
                setCloudSyncSessionCookie(cloudCfg.serverUrl, cookiePair);
                if (_localCloudSync) {
                    _localCloudSync.notifyAuthCookieUpdated(cloudCfg.serverUrl, cookiePair);
                }
            }
        });
        return;
    }

    if (reqUrl.pathname.startsWith('/api/v1/')) {
        if (IS_CLIENT_EDITION) {
            sendJson(res, 403, { ok: false, status: 403, error: 'Client edition does not expose local admin REST API.' });
            return;
        }
        if (STUDIO_INTERNAL_TOKEN && !verifyInternalTokenHeader(req, STUDIO_INTERNAL_TOKEN)) {
            sendJson(res, 401, { ok: false, status: 401, error: 'Invalid or missing internal studio token.' });
            return;
        }
        if (isAdminGateEnabled() && !getValidAdminGateSession(loadState())) {
            sendJson(res, 401, {
                ok: false,
                status: 401,
                code: 'admin_gate_locked',
                error: '请先使用管理员账号登录解锁管理端。'
            });
            return;
        }
        await handleApiV1(req, res, reqUrl.pathname);
        return;
    }

    if (reqUrl.pathname === '/rpc' && req.method === 'POST') {
        if (STUDIO_INTERNAL_TOKEN && !verifyInternalTokenHeader(req, STUDIO_INTERNAL_TOKEN)) {
            sendJson(res, 401, { ok: false, status: 401, message: 'Invalid or missing internal studio token.' });
            return;
        }
        const ct = String(req.headers['content-type'] || '').toLowerCase();
        if (!ct.includes('application/json')) {
            sendJson(res, 415, { ok: false, status: 415, message: 'Content-Type must be application/json.' });
            return;
        }
        let rpcMethod = null;
        let rpcParams = null;
        try {
            const { method, params } = await readJsonBody(req, 4 * 1024 * 1024, {
                allowLargeRpcMethods: LARGE_RPC_METHODS
            });
            rpcMethod = method;
            rpcParams = params || {};
            if (!method || typeof method !== 'string') {
                throw new RpcError(400, 'Missing RPC method name.');
            }
            const result = await handleRpc(method, rpcParams);
            const extraHeaders = {};
            let cleanResult = result;
            if (result && typeof result === 'object' && ('_setCloudCookie' in result || '_clearCloudCookie' in result)) {
                const { _setCloudCookie, _clearCloudCookie, ...rest } = result;
                cleanResult = rest;
                if (typeof _setCloudCookie === 'string' && _setCloudCookie.includes('=')) {
                    const sanitizedCookie = _setCloudCookie.split(';')[0].trim();
                    if (sanitizedCookie) {
                        extraHeaders['Set-Cookie'] = `${sanitizedCookie}; Path=/; HttpOnly; SameSite=Lax`;
                    }
                } else if (_clearCloudCookie) {
                    extraHeaders['Set-Cookie'] = 'cfx_cloud_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax';
                }
            }
            if (Object.keys(extraHeaders).length > 0) {
                res.writeHead(200, {
                    'Content-Type': 'application/json; charset=utf-8',
                    'Cache-Control': 'no-store',
                    ...extraHeaders
                });
                res.end(JSON.stringify({ ok: true, result: cleanResult }));
            } else {
                sendJson(res, 200, { ok: true, result: cleanResult });
            }
        } catch (err) {
            const status = typeof err?.status === 'number' ? err.status : 500;
            if (!err?.__telemetryCaptured && rpcMethod !== 'telemetry_report' && err?.code !== 'update_in_progress') {
                try {
                    const telemetryParams = (rpcMethod === 'cloud_sync_login' || rpcMethod === 'admin_gate_login')
                        ? { username: rpcParams?.username || null, password: '[redacted]' }
                        : rpcMethod === 'import_profile_sync_bundle'
                            ? {
                                mode: rpcParams?.mode || 'upsert',
                                targetProjectId: rpcParams?.targetProjectId ?? null,
                                profileId: rpcParams?.bundle?.profile?.id || null,
                                dataArchiveBytes: rpcParams?.bundle?.dataArchiveBytes ?? null
                            }
                            : rpcParams;
                    getAdminTelemetry().capture({
                        level: status >= 500 ? 'error' : 'warn',
                        category: 'rpc-error',
                        message: err?.message || 'Internal bridge error',
                        error: err instanceof Error ? err : null,
                        context: {
                            method: rpcMethod,
                            params: telemetryParams,
                            status,
                            code: err?.code || null,
                            body: err?.body || null
                        }
                    });
                } catch {}
            }
            sendJson(res, status, {
                ok: false,
                status,
                code: err?.code || null,
                message: err?.message || 'Internal bridge error',
                body: err?.body || null
            });
        }
        return;
    }

    if (req.method === 'GET' || req.method === 'HEAD') {
        serveStatic(req, res);
        return;
    }

    res.writeHead(405);
    res.end('Method Not Allowed');
});

server.on('upgrade', (req, socket, head) => {
    try {
        if (CLOUD_MODE || !isAllowedLoopbackRequest(req)) {
            socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
            socket.destroy();
            return;
        }
        const activePort = getBoundServerPort();
        const reqUrl = new URL(req.url || '/', `http://${HOST}:${activePort}`);
        if (reqUrl.pathname.startsWith('/cloud-proxy/')) {
            const state = loadState();
            if (isAdminGateEnabled() && !getValidAdminGateSession(state)) {
                socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
                socket.destroy();
                return;
            }
            const cloudCfg = normalizeCloudConfig(state.cloudConfig || {});
            proxyCloudWebSocketUpgrade(req, socket, head, {
                serverUrl: cloudCfg.serverUrl,
                tlsFingerprintSha256: cloudCfg.tlsFingerprintSha256,
                proxyPrefix: '/cloud-proxy'
            });
            return;
        }
        socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
        socket.destroy();
    } catch {
        try { socket.destroy(); } catch {}
    }
});

const BRIDGE_BOOTED_AT = new Date().toISOString();
const BRIDGE_REEXEC_GENERATION = Number.parseInt(String(process.env.CAMOUFOX_REEXEC_GENERATION || '0'), 10) || 0;
const BRIDGE_RESTART_EXIT_CODE = 75;
const BRIDGE_WATCHED_DIRS = [
    { dir: 'desktop', extRe: /\.mjs$/i },
    { dir: 'src/camoufox', extRe: /\.js$/i },
    { dir: 'src/utils', extRe: /\.js$/i }
];
const BRIDGE_WATCHED_EXTRA_FILES = [
    'scripts/query-traffic-attribution.js'
];
// The bundled QR helper is hot-reloadable too: editing its sources or repacking the XPI must
// invalidate the running backend/extension pair, otherwise a window keeps the old behaviour.
const BRIDGE_WATCHED_TREES = [
    'desktop/vendor/extensions'
];
const BRIDGE_WATCHED_TREE_EXT_RE = /\.(?:js|mjs|json|xpi)$/i;
let pendingCodeReloadInfo = null;
let codeWatchPollTimer = null;
let codeWatchDebounceTimer = null;

function listBridgeWatchedRelPaths() {
    const out = new Set();
    for (const { dir, extRe } of BRIDGE_WATCHED_DIRS) {
        const absDir = path.join(REPO_ROOT, dir);
        try {
            for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
                if (!entry.isFile()) continue;
                if (entry.name.startsWith('.') || entry.name.includes('.sync-')) continue;
                if (!extRe.test(entry.name)) continue;
                out.add(`${dir}/${entry.name}`);
            }
        } catch {
            // Optional directory absent
        }
    }
    for (const rel of BRIDGE_WATCHED_EXTRA_FILES) {
        if (fs.existsSync(path.join(REPO_ROOT, rel))) {
            out.add(rel);
        }
    }
    for (const relDir of BRIDGE_WATCHED_TREES) {
        const absRoot = path.join(REPO_ROOT, relDir);
        const walk = (dirAbs, dirRel) => {
            let entries = [];
            try {
                entries = fs.readdirSync(dirAbs, { withFileTypes: true });
            } catch {
                return;
            }
            for (const entry of entries) {
                if (entry.name.startsWith('.') || entry.name.includes('.sync-')) continue;
                const childAbs = path.join(dirAbs, entry.name);
                const childRel = `${dirRel}/${entry.name}`;
                if (entry.isDirectory()) {
                    walk(childAbs, childRel);
                } else if (entry.isFile() && BRIDGE_WATCHED_TREE_EXT_RE.test(entry.name)) {
                    out.add(childRel);
                }
            }
        };
        if (fs.existsSync(absRoot)) walk(absRoot, relDir);
    }
    return [...out].sort();
}

function captureWatchedCodeSignatures() {
    const map = new Map();
    for (const rel of listBridgeWatchedRelPaths()) {
        const abs = path.join(REPO_ROOT, rel);
        try {
            const st = fs.statSync(abs);
            map.set(rel, `${st.size}:${Math.trunc(st.mtimeMs)}`);
        } catch {
            // Optional file absent
        }
    }
    return map;
}

async function verifyJsFilesSyntaxOk(relPaths) {
    for (const rel of relPaths) {
        if (!/\.(?:m?js|cjs)$/i.test(rel)) continue;
        const abs = path.join(REPO_ROOT, rel);
        try {
            await execFileAsync(process.execPath, ['--check', abs], { timeout: 5000 });
        } catch (err) {
            console.warn(`[Camoufox Studio] Auto-restart skipped: syntax check failed for ${rel}: ${err?.message || err}`);
            return false;
        }
    }
    return true;
}

let bridgeShutdownPromise = null;
const closeAllBridgeResources = async () => {
    if (codeWatchPollTimer) {
        clearInterval(codeWatchPollTimer);
        codeWatchPollTimer = null;
    }
    if (codeWatchDebounceTimer) {
        clearTimeout(codeWatchDebounceTimer);
        codeWatchDebounceTimer = null;
    }
    try { server.close(); } catch {}
    try { server.closeAllConnections?.(); } catch {}
    if (_localCloudSync) {
        // Persist write-ahead pending entries BEFORE killing browsers so SIGKILL/crash never drops local edits
        try { _localCloudSync.persistActiveSessionsForShutdown(); } catch {}
    }
    try { flushPendingStateSync(); } catch {}
    const entries = [...activeLocalProcesses.values()];
    await Promise.allSettled(
        entries.map(async (entry) => {
            try { entry?.flushLiveSessionTabsNow?.({ explicitStop: true }); } catch {}
            const waitForChildExit = async (child) => {
                if (!child || child.exitCode !== null || child.signalCode !== null) return;
                await new Promise((resolve) => {
                    const timer = setTimeout(resolve, 1500);
                    timer.unref?.();
                    child.once('exit', () => {
                        clearTimeout(timer);
                        resolve();
                    });
                });
            };
            if (typeof entry?.closeAsync === 'function') {
                if (entry?.child && !entry.child.killed) {
                    try { entry.child.kill('SIGTERM'); } catch {}
                }
                try { await entry.closeAsync({ explicitStop: true }); } catch {}
                await waitForChildExit(entry?.child);
                return;
            }
            try { entry?.hud?.close?.(); } catch {}
            if (entry?.pwContext) {
                try { await entry.pwContext.close(); } catch {}
            }
            if (entry?.child && !entry.child.killed) {
                try { entry.child.kill('SIGTERM'); } catch {}
            }
            await waitForChildExit(entry?.child);
            if (entry?.trafficRecorder) {
                try {
                    await entry.trafficRecorder.stop({ nativeLogsClosed: false });
                } catch {
                    try { await entry.trafficRecorder.abandon(); } catch {}
                }
            }
            try { await entry?.relay?.close?.(); } catch {}
        })
    );
    // Close any remaining pinned relays not referenced by an active session
    const remainingPinned = [...pinnedRelays.entries()];
    pinnedRelays.clear();
    await Promise.allSettled(
        remainingPinned.map(async ([, pinnedRelay]) => {
            try { await pinnedRelay?.close?.(); } catch {}
        })
    );
    try { flushPendingStateSync(); } catch {}
    if (_localCloudSync) {
        try {
            await _localCloudSync.flushOnShutdown({ timeoutMs: 4500 });
        } catch {}
        try { _localCloudSync.dispose(); } catch {}
    }
    if (_adminTelemetry && _adminTelemetry.isEnabled()) {
        try {
            await Promise.race([
                Promise.allSettled([_adminTelemetry.flush(), _adminTelemetry.flushLogs()]),
                new Promise((r) => setTimeout(r, 800))
            ]);
        } catch {}
        try { _adminTelemetry.dispose(); } catch {}
    }
};

const gracefulBridgeShutdown = () => {
    if (bridgeShutdownPromise) return bridgeShutdownPromise;
    bridgeShutdownPromise = (async () => {
        await closeAllBridgeResources();
        process.exit(0);
    })();
    return bridgeShutdownPromise;
};

const gracefulBridgeRestart = (reason = 'code-update', info = {}) => {
    if (bridgeShutdownPromise) return bridgeShutdownPromise;
    bridgeShutdownPromise = (async () => {
        const activePort = getBoundServerPort();
        const changedList = Array.isArray(info?.changedFiles) && info.changedFiles.length > 0
            ? ` (${info.changedFiles.join(', ')})`
            : '';
        console.log(`[Camoufox Studio] Auto-restarting backend [${reason}]${changedList} on http://${HOST}:${activePort} (gen ${BRIDGE_REEXEC_GENERATION} -> ${BRIDGE_REEXEC_GENERATION + 1})...`);
        await closeAllBridgeResources();

        if (process.env.CAMOUFOX_SUPERVISED_RESTART === '1') {
            process.exit(BRIDGE_RESTART_EXIT_CODE);
            return;
        }

        try {
            const child = spawn(process.execPath, process.argv.slice(1), {
                cwd: process.cwd(),
                detached: true,
                stdio: ['ignore', 'ignore', 'inherit'],
                env: {
                    ...process.env,
                    CAMOUFOX_UI_HOST: HOST,
                    CAMOUFOX_UI_PORT: String(activePort),
                    CAMOUFOX_REEXEC_GENERATION: String(BRIDGE_REEXEC_GENERATION + 1)
                }
            });
            child.unref();
        } catch (err) {
            console.error(`[Camoufox Studio] Failed to spawn replacement backend process: ${err?.message || err}`);
        }
        process.exit(0);
    })();
    return bridgeShutdownPromise;
};

// ---------------------------------------------------------------------------
// Hot reload: close managed windows (tabs flushed), restart the backend so edited
// desktop/*.mjs / extension sources apply, then relaunch the very same profiles.
// ---------------------------------------------------------------------------

const HOT_RELOAD_RESUME_MAX_AGE_MS = 10 * 60 * 1000;

export function normalizeHotReloadPlan(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const profiles = [...new Set((Array.isArray(raw.profiles) ? raw.profiles : [])
        .map((entry) => String(entry || '').trim())
        .filter(Boolean))];
    if (profiles.length === 0) return null;
    const parsed = Date.parse(String(raw.requestedAt || ''));
    const requestedAtMs = Number.isFinite(parsed) ? parsed : 0;
    return {
        profiles: profiles.slice(0, 64),
        requestedAtMs,
        requestedAt: new Date(requestedAtMs || Date.now()).toISOString(),
        reason: String(raw.reason || 'manual').slice(0, 64),
        generation: Number.isInteger(raw.generation) ? raw.generation : null
    };
}

export function isHotReloadPlanFresh(plan, nowMs = Date.now()) {
    if (!plan || !plan.requestedAtMs) return false;
    const age = nowMs - plan.requestedAtMs;
    return age >= 0 && age <= HOT_RELOAD_RESUME_MAX_AGE_MS;
}

/**
 * Relaunch the profiles recorded by a hot reload. The launch path re-installs the current
 * google-qr-sms-helper.xpi and clears addon startup caches, so the windows come back with the
 * new backend + new extension while keeping their saved tabs.
 */
export async function resumeHotReloadAfterBoot() {
    let state;
    try {
        state = loadState();
    } catch {
        return { resumed: 0, skipped: 'state-unavailable' };
    }
    const plan = normalizeHotReloadPlan(state.hotReload);
    if (!plan) return { resumed: 0, skipped: 'no-plan' };

    // Clear first: a crash mid-relaunch must never turn into an endless restart loop.
    delete state.hotReload;
    saveState(state);

    if (!isHotReloadPlanFresh(plan)) {
        console.log('[Camoufox Studio] Hot reload resume skipped: the request is older than 10 minutes.');
        return { resumed: 0, skipped: 'stale' };
    }

    const profilesDir = getDefaultProfilesDirectory();
    const results = [];
    for (const profileId of plan.profiles) {
        const profile = (state.profiles || []).find((entry) => entry.id === profileId);
        if (!profile) {
            results.push({ id: profileId, ok: false, reason: 'missing' });
            continue;
        }
        try {
            const preset = findPreset(profile.persona_id);
            const linkedProxy = profile.proxy_id
                ? (state.proxies || []).find((px) => px.id === profile.proxy_id)
                : null;
            if (STRICT_NO_DIRECT_EGRESS && (!linkedProxy || !linkedProxy.host || !linkedProxy.port || linkedProxy.kind === 'wireguard')) {
                results.push({ id: profileId, ok: false, reason: 'no-proxy' });
                continue;
            }
            if (!linkedProxy && profile.allow_no_proxy === false) {
                results.push({ id: profileId, ok: false, reason: 'no-proxy' });
                continue;
            }
            if (linkedProxy && linkedProxy.kind !== 'wireguard' && linkedProxy.host && linkedProxy.port) {
                await ensureProxyExitGeoBeforeLaunch(linkedProxy, state);
            }
            const projectObj = profile.project_id
                ? (state.projects || []).find((entry) => entry.id === profile.project_id)
                : null;
            await launchLocalBrowserWindow(
                profile,
                preset,
                linkedProxy,
                profilesDir,
                state.networkDefaults,
                projectObj?.name || ''
            );
            profile.last_opened_at = new Date().toISOString();
            results.push({ id: profileId, ok: true });
        } catch (err) {
            results.push({ id: profileId, ok: false, reason: String(err?.message || err) });
        }
    }
    try {
        appendAudit(state, 'suite.hot_reload_resume', null, {
            requested: plan.profiles.length,
            resumed: results.filter((entry) => entry.ok).length,
            generation: BRIDGE_REEXEC_GENERATION
        });
        saveState(state);
    } catch {}
    const okCount = results.filter((entry) => entry.ok).length;
    console.log(`[Camoufox Studio] Hot reload resumed ${okCount}/${results.length} environment(s) on gen ${BRIDGE_REEXEC_GENERATION}.`);
    return { resumed: okCount, results };
}

/**
 * Close + relaunch managed windows against the current code. Shared by the RPC and the watcher.
 */
async function performSuiteHotReload({ profiles = null, reason = 'manual', restartBackend = true, dryRun = false } = {}) {
    const state = loadState();
    const running = [...new Set([...activeLocalProcesses.keys(), ...getActiveProfileIds()])];
    const requested = Array.isArray(profiles) ? profiles.map((entry) => String(entry || '').trim()).filter(Boolean) : [];
    const targets = [...new Set(requested.length > 0 ? requested : running)];

    if (dryRun) {
        // Report what a real hot reload would do without closing anything.
        return {
            ok: true,
            dryRun: true,
            profiles: targets,
            stopped: 0,
            restarting: false,
            reexecGeneration: BRIDGE_REEXEC_GENERATION,
            extensionXpi: resolveExtensionXpi('google-qr-sms-helper')
        };
    }

    if (targets.length > 0) {
        state.hotReload = {
            profiles: targets,
            requestedAt: new Date().toISOString(),
            reason: String(reason || 'manual'),
            generation: BRIDGE_REEXEC_GENERATION
        };
        saveState(state);
    }

    const stopped = targets.length > 0
        ? await stopManyLocalBrowserWindows(targets)
        : { stopped: 0, total: 0 };

    try {
        appendAudit(state, 'suite.hot_reload', null, {
            profiles: targets.length,
            stopped: stopped.stopped,
            restartBackend,
            reason: String(reason || 'manual').slice(0, 64)
        });
        saveState(state);
    } catch {}

    if (restartBackend) {
        setTimeout(() => {
            void gracefulBridgeRestart('hot-reload', { changedFiles: [`rpc:${reason}`] });
        }, 150);
    }
    return {
        ok: true,
        profiles: targets,
        stopped: stopped.stopped,
        restarting: restartBackend,
        reexecGeneration: BRIDGE_REEXEC_GENERATION
    };
}

function shouldDisableAutoRestartWatcher(dirPath = __dirname, env = process.env) {
    return (
        env?.CAMOUFOX_DISABLE_AUTO_RESTART === '1' ||
        env?.CAMOUFOX_CLOUD_MODE === '1' ||
        env?.NODE_ENV === 'test' ||
        String(dirPath || '').includes('.app/Contents/Resources')
    );
}

function startBackendCodeAutoRestartWatcher() {
    if (shouldDisableAutoRestartWatcher(__dirname, process.env)) return;
    let baseline = captureWatchedCodeSignatures();
    let checking = false;

    const scheduleVerifiedReload = (changedFiles) => {
        if (codeWatchDebounceTimer) clearTimeout(codeWatchDebounceTimer);
        codeWatchDebounceTimer = setTimeout(async () => {
            codeWatchDebounceTimer = null;
            if (bridgeShutdownPromise || checking) return;
            checking = true;
            try {
                // Re-scan after debounce so multi-file copies are all included
                const current = captureWatchedCodeSignatures();
                const allChanged = [];
                for (const [rel, sig] of current.entries()) {
                    if (baseline.get(rel) !== sig) allChanged.push(rel);
                }
                const targetFiles = allChanged.length > 0 ? allChanged : changedFiles;
                const syntaxOk = await verifyJsFilesSyntaxOk(targetFiles);
                if (!syntaxOk) return;
                // Update baseline only after syntax succeeds or when we queue/trigger reload
                baseline = current;
                if (activeLocalProcesses.size > 0 && process.env.CAMOUFOX_HOT_RELOAD === '1') {
                    // Opt-in hot reload: close the managed windows, re-exec, relaunch them.
                    console.log(`[Camoufox Studio] Code update detected (${targetFiles.join(', ')}); hot-reloading ${activeLocalProcesses.size} environment(s).`);
                    void performSuiteHotReload({ reason: 'watch' }).catch((err) => {
                        console.warn(`[Camoufox Studio] Hot reload failed: ${err?.message || err}`);
                    });
                    return;
                }
                if (activeLocalProcesses.size > 0 && process.env.CAMOUFOX_AUTO_RESTART_FORCE !== '1') {
                    pendingCodeReloadInfo = {
                        changedFiles: targetFiles,
                        detectedAt: new Date().toISOString()
                    };
                    console.log(`[Camoufox Studio] Code update detected (${targetFiles.join(', ')}); queued backend auto-restart until ${activeLocalProcesses.size} active browser(s) close.`);
                    return;
                }
                void gracefulBridgeRestart('code-update', { changedFiles: targetFiles });
            } finally {
                checking = false;
            }
        }, 650);
        codeWatchDebounceTimer.unref?.();
    };

    codeWatchPollTimer = setInterval(() => {
        if (bridgeShutdownPromise || checking) return;
        const current = captureWatchedCodeSignatures();
        const changed = [];
        for (const [rel, sig] of current.entries()) {
            if (baseline.get(rel) !== sig) {
                changed.push(rel);
            }
        }
        if (changed.length > 0) {
            scheduleVerifiedReload(changed);
        }
    }, 2000);
    codeWatchPollTimer.unref?.();
}

process.once('SIGINT', () => { void gracefulBridgeShutdown(); });
process.once('SIGTERM', () => { void gracefulBridgeShutdown(); });

const parentDesktopPid = Number.parseInt(String(process.env.CAMOUFOX_UI_PARENT_PID || ''), 10);
if (Number.isInteger(parentDesktopPid) && parentDesktopPid > 1) {
    const parentWatchdog = setInterval(() => {
        try {
            process.kill(parentDesktopPid, 0);
        } catch (err) {
            if (err && err.code === 'ESRCH') {
                clearInterval(parentWatchdog);
                void gracefulBridgeShutdown();
            }
        }
    }, 3000);
    parentWatchdog.unref();
}

let reexecBindRetries = 0;
server.on('error', (err) => {
    if (err && err.code === 'EADDRINUSE' && BRIDGE_REEXEC_GENERATION > 0 && reexecBindRetries < 30) {
        reexecBindRetries += 1;
        setTimeout(() => {
            try { server.listen(PORT, HOST); } catch {}
        }, 100);
        return;
    }
    console.error(`[Camoufox Studio] HTTP server failed to bind ${HOST}:${PORT}: ${err?.message || err}`);
    process.exit(1);
});

export const __serverTestHooks = {
    TIMEZONE_METRO_COORDINATES,
    TZ_COUNTRY_MAP,
    ISO2_TO_ISO3_COUNTRY,
    ALLOWED_UI_PREF_KEYS,
    APPLE_SILICON_VALID_CORES,
    STUDIO_WIN_ARM_REMAPPED_PRESET_ID,
    SMS_CAPTURE_INIT_SCRIPT,
    clampAppleSiliconCores,
    toPosixUtf8Locale,
    buildSanitizedDesktopBrowserEnv,
    resolveProfileCameraOptions,
    sanitizeProxyForTelemetry,
    isAllowedInteractiveLoopbackRequest,
    handleSanitizedTelemetryRoute,
    sanitizeMacOsSpeechVoices,
    normalizeNonMacSpeechVoices,
    ensureSingleDefaultSpeechVoice,
    normalizeVoiceNameKey,
    getHostAppleSiliconInfo,
    getHostAppleSiliconGeneration,
    resolveHostWebgpuBlacklistPolicy,
    resolveStudioCanvasNoise,
    buildCoherentStudioMediaDevices,
    clampXulStoreWindowBounds,
    getStudioUsablePresets,
    getStudioRandomPresetPool,
    findPreset,
    buildCamoufoxLaunchBundle,
    writeFirefoxUserJs,
    writeCloudFirefoxPolicies,
    purgeLegacyAppGlobalExtensions,
    resolveRouteInterceptionEnabled,
    launchBundleCache,
    pinnedRelays,
    hydrateBundledCamoufoxAssets,
    discoverInstalledCamoufoxCandidates,
    getLocalGeoipReader,
    ensureProxyExitGeoBeforeLaunch,
    ensureProxyIpReputationBeforeLaunch,
    checkIpReputation,
    evaluateIpAdoption,
    resolveProfileGeoAndLocale,
    buildProxyPrefsObject,
    buildPreview,
    parseSingleProxyLine,
    buildCurlProxyConfigLines,
    getProxyProbeProtocolOrder,
    proxyEndpointMatches,
    diagnoseProxyTarget,
    shouldDisableAutoRestartWatcher,
    verifyInternalTokenHeader,
    assertPublicProxyHostForCloud,
    assertPublicHttpUrlForCloud,
    isCloudBlockedNavigationUrl,
    getCloudProtectedPorts,
    launchLocalBrowserWindowImpl,
    openHttpsSocketViaLocalRelay,
    googleTranslateBatch,
    translateProfileActivePage,
    handleRpc,
    isAdminGateEnabled,
    getValidAdminGateSession,
    getAdminGateStatusSnapshot,
    reverifyAdminGateSessionOnline,
    clearAdminGateSession,
    resetAdminGateRateLimitForTests,
    ADMIN_GATE_SESSION_TTL_MS,
    loadState,
    saveState,
    flushPendingStateSync,
    server
};

const isDirectEntry =
    Boolean(process.argv[1]) &&
    (path.resolve(process.argv[1]) === fileURLToPath(import.meta.url) ||
        process.argv[1].endsWith('desktop/server.mjs'));

if (isDirectEntry || process.env.CAMOUFOX_STUDIO_FORCE_LISTEN === '1') {
    if (!CLOUD_MODE) {
        getAdminTelemetry().installGlobalHooks();
    }
    server.listen(PORT, HOST, () => {
        const addr = server.address();
        if (addr && typeof addr === 'object' && Number.isInteger(addr.port) && addr.port > 0) {
            boundServerPort = addr.port;
        }
        // Defer all filesystem hydration, browser detection, and sysctl checks off the
        // synchronous listen() callback so /api/health answers immediately on cold boots.
        setImmediate(() => {
            const stateDir = ensureStateDirectory();
            cachedCanonicalStateDir = stateDir;
            cleanActiveDockStack();
            hydrateBundledCamoufoxAssets();
            void ensureBundledFontsHydrated().catch(() => {});
            const detected = detectLocalBrowser({ allowStockFallback: false });
            if (detected?.kind === 'camoufox' && !process.env.CAMOUFOX_EXECUTABLE_PATH) {
                process.env.CAMOUFOX_EXECUTABLE_PATH = detected.executable;
            }
            if (!detected && isCamoufoxModuleResolvable()) {
                void ensureCamoufoxEngineInstalledBackground().catch(() => {});
            }
            const pyobjcBinAtBoot = (!CLOUD_MODE && process.platform === 'darwin')
                ? resolvePyObjcPythonSync()
                : null;
            if (!CLOUD_MODE && process.platform === 'darwin' && !pyobjcBinAtBoot) {
                void ensureHudPyObjcInstalledBackground({
                    onTelemetry: (ev) => {
                        try { getAdminTelemetry().capture(ev); } catch {}
                    }
                }).catch(() => {});
            }
            try { loadState(); } catch {}
            if (!CLOUD_MODE) {
                getAdminTelemetry().capture({
                    level: 'info',
                    category: 'app-boot',
                    message: `Camoufox Studio v${STUDIO_VERSION} booted`,
                    context: {
                        port: getBoundServerPort(),
                        pid: process.pid,
                        reexecGeneration: BRIDGE_REEXEC_GENERATION,
                        stateDir,
                        camoufoxReady: Boolean(detected),
                        camoufoxVersion: detected?.version || null,
                        pyobjcHudReady: Boolean(pyobjcBinAtBoot)
                    }
                });
            }
            void refreshRunningProfilePidsAsync(true).catch(() => {});
            if (!CLOUD_MODE && isCamoufoxModuleResolvable()) {
                void installPersistentHostGpuCache(stateDir).catch(() => {});
            }
            startBackendCodeAutoRestartWatcher();
            // A hot reload that just restarted this process relaunches its windows once the
            // HTTP bridge is actually listening again.
            setTimeout(() => {
                void resumeHotReloadAfterBoot().catch((err) => {
                    console.warn(`[Camoufox Studio] Hot reload resume failed: ${err?.message || err}`);
                });
            }, 600);
            console.log('================================================================');
            console.log('  Camoufox Studio (HTTP Web UI Mode)');
            console.log(`  URL        : http://${HOST}:${getBoundServerPort()}`);
            console.log(`  State Dir  : ${stateDir}`);
            console.log(`  Presets    : ${getStudioUsablePresets().length} SKU-verified hardware models`);
            console.log(`  Camoufox   : ${detected ? detected.label : 'Auto-installing baseline Camoufox engine in background...'}`);
            console.log(`  AutoReload : enabled (pid=${process.pid}, gen=${BRIDGE_REEXEC_GENERATION})`);
            const bootPortRange = checkMacOsEphemeralPortRange();
            if (bootPortRange.warning) {
                console.log(`  PortRange  : WARN (${bootPortRange.first}..${bootPortRange.last}) -> ${bootPortRange.remediationCommand}`);
            }
            console.log('================================================================');
        });
    });
}
