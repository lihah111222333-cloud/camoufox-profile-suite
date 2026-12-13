/**
 * 摄像头来源存储（sources.json）—— CLI 与 Studio 服务端共用。
 *
 * 数据结构：
 *   { "profiles": { "<环境名>": <source> }, "default": <source> | null }
 * 主推两条路线：mode = 'live'（实时换脸） | 'pack'（diffusion 录播素材包）
 * 兼容旧 sources.json 中的 'image' | 'frames' 读取与保留。
 */
import { readFileSync, writeFileSync, existsSync, renameSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const STORE_PATH = path.join(HERE, 'sources.json');

const DEFAULTS = {
    fps: 30,
    width: 1280,
    height: 720,
    label: 'FaceTime HD Camera',
    deviceId: 'default',
    noise: 2.0,
    liveUrl: 'http://127.0.0.1:18765/stream.bin'
};
export const PRIMARY_MODES = new Set(['live', 'pack']);
export const LEGACY_MODES = new Set(['image', 'frames']);
const MODES = new Set(['live', 'pack', 'image', 'frames']);

export function loadStore() {
    try {
        const raw = JSON.parse(readFileSync(STORE_PATH, 'utf8'));
        return { profiles: raw.profiles && typeof raw.profiles === 'object' ? raw.profiles : {}, default: raw.default ?? null };
    } catch {
        return { profiles: {}, default: null };
    }
}

function safeNum(v) {
    if (typeof v === 'symbol') return NaN;
    try {
        return Number(v);
    } catch {
        return NaN;
    }
}

function safeStr(v) {
    if (v === null || v === undefined || typeof v === 'symbol') return '';
    try {
        return String(v);
    } catch {
        return '';
    }
}

function normalize(source, { requirePayload = true } = {}) {
    if (!source || typeof source !== 'object') throw Object.assign(new Error('source 必须是对象'), { code: 'EBADSOURCE' });
    const mode = safeStr(source.mode).toLowerCase();
    if (!MODES.has(mode)) throw Object.assign(new Error("mode 仅支持主路线 'live' / 'pack'（兼容 'image' / 'frames'）"), { code: 'EBADMODE' });
    const num = (v, f, max = Infinity) => {
        const n = safeNum(v);
        return Number.isFinite(n) && n >= 1 ? Math.min(max, Math.round(n)) : f;
    };
    const noiseNum = safeNum(source.noise);
    const out = {
        mode,
        fps: num(source.fps, DEFAULTS.fps, 30),
        width: num(source.width, DEFAULTS.width, 1280),
        height: num(source.height, DEFAULTS.height, 720),
        label: safeStr(source.label) || DEFAULTS.label,
        deviceId: safeStr(source.deviceId) || DEFAULTS.deviceId,
        noise: Number.isFinite(noiseNum) ? noiseNum : DEFAULTS.noise
    };
    // 人脸框（归一化 cx/cy/w/h），用于把动作限制在人脸区域，而不是整张图平移
    if (source.face && typeof source.face === 'object') {
        const f = source.face;
        const clamp = (v, lo, hi, dflt) => {
            const n = safeNum(v);
            return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : dflt;
        };
        out.face = {
            cx: clamp(f.cx, 0.05, 0.95, 0.5),
            cy: clamp(f.cy, 0.05, 0.95, 0.42),
            w: clamp(f.w, 0.08, 0.9, 0.34),
            h: clamp(f.h, 0.08, 0.9, 0.44)
        };
    }
    if (mode === 'image') {
        const image = safeStr(source.image);
        if (requirePayload && !/^data:image\/(jpeg|png|webp);base64,/.test(image)) {
            throw Object.assign(new Error('image 需要 data:image/jpeg|png|webp;base64,... 形式'), { code: 'EBADIMAGE' });
        }
        if (image) out.image = image;
    } else if (mode === 'live') {
        const rawLive = safeStr(source.liveUrl || source.url || DEFAULTS.liveUrl).trim();
        if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//i.test(rawLive)) {
            throw Object.assign(new Error('liveUrl 必须是本机 loopback http://127.0.0.1:... 地址'), { code: 'EBADURL' });
        }
        const rawCap = safeStr(source.liveCapture || 'daemon').trim().toLowerCase();
        out.liveCapture = rawCap === 'browser' ? 'browser' : 'daemon';
        out.liveUrl = rawLive;
        out.swapUrl = safeStr(source.swapUrl || rawLive.replace(/\/stream\.bin(?:\?.*)?$/i, '/swap')).trim();
        out.url = rawLive;
        if (typeof source.sourceFace === 'string' && source.sourceFace.trim()) {
            out.sourceFace = source.sourceFace.trim();
        }
    } else if (mode === 'pack') {
        const url = safeStr(source.url);
        if (requirePayload && url && !/^https?:\/\/|^\/\//.test(url)) {
            throw Object.assign(new Error('url 需要 http(s)://'), { code: 'EBADURL' });
        }
        if (url) out.url = url;
        const rawPackSrc = safeStr(source.packSource).trim().toLowerCase();
        if (rawPackSrc === 'diffusion' || rawPackSrc === 'legacy') {
            out.packSource = rawPackSrc;
        }
        if (typeof source.recordingBatch === 'string' && source.recordingBatch.trim()) {
            out.recordingBatch = source.recordingBatch.trim();
        }
    } else {
        const url = safeStr(source.url);
        if (requirePayload && !/^https?:\/\/|^\/\//.test(url)) {
            throw Object.assign(new Error('url 需要 http(s)://'), { code: 'EBADURL' });
        }
        if (url) out.url = url;
    }
    return out;
}

export function setProfileSource(profile, source) {
    const name = String(profile || '').trim();
    if (!name) throw Object.assign(new Error('缺少环境名'), { code: 'EBADPROFILE' });
    const store = loadStore();
    store.profiles[name] = normalize(source);
    saveStore(store);
    return store.profiles[name];
}

export function clearProfileSource(profile) {
    const store = loadStore();
    const existed = Boolean(store.profiles[String(profile)]);
    delete store.profiles[String(profile)];
    saveStore(store);
    return existed;
}

export function setDefaultSource(source) {
    const store = loadStore();
    store.default = source ? normalize(source) : null;
    saveStore(store);
    return store.default;
}

export function saveStore(store) {
    mkdirSync(path.dirname(STORE_PATH), { recursive: true });
    const tmp = `${STORE_PATH}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(store, null, 2), { mode: 0o600 });
    renameSync(tmp, STORE_PATH);
}

/** 给 UI 用的摘要（不把 base64 整段吐回去）。 */
export function summarize(store = loadStore()) {
    const brief = (cfg) => (cfg ? {
        mode: cfg.mode,
        fps: cfg.fps,
        size: `${cfg.width}x${cfg.height}`,
        label: cfg.label,
        url: cfg.url,
        liveUrl: cfg.liveUrl,
        swapUrl: cfg.swapUrl,
        liveCapture: cfg.liveCapture || 'daemon',
        sourceFace: cfg.sourceFace,
        packSource: cfg.packSource || undefined,
        recordingBatch: cfg.recordingBatch || undefined,
        legacyMode: LEGACY_MODES.has(String(cfg.mode || '').toLowerCase()) || undefined,
        imageBytes: cfg.image ? Math.round((cfg.image.length * 3) / 4) : undefined,
        face: cfg.face || null
    } : null);
    return {
        default: brief(store.default),
        profiles: Object.fromEntries(Object.entries(store.profiles).map(([k, v]) => [k, brief(v)]))
    };
}

/** 取出某个环境已存的图片（data URL -> { mime, buffer }），没有则 null。 */
export function getProfileImage(profile) {
    const cfg = loadStore().profiles[String(profile || '')];
    const url = cfg?.image;
    if (typeof url !== 'string') return null;
    const m = /^data:(image\/(?:jpeg|png|webp));base64,(.+)$/.exec(url);
    if (!m) return null;
    return { mime: m[1], buffer: Buffer.from(m[2], 'base64') };
}

/** 只更新某个环境的人脸框（归一化 cx/cy/w/h），不动图片本身。 */
export function setProfileFace(profile, face) {
    const name = String(profile || '').trim();
    if (!name) throw Object.assign(new Error('缺少环境名'), { code: 'EBADPROFILE' });
    const store = loadStore();
    const cur = store.profiles[name];
    if (!cur) throw Object.assign(new Error('该环境还没配摄像头'), { code: 'ENOENTRY' });
    const merged = normalize({ ...cur, face });
    store.profiles[name] = merged;
    saveStore(store);
    return merged.face;
}
