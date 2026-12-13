/**
 * Historical Camera & Device Surface Chaos Test Suite (v1.0.56 .. v1.0.100)
 *
 * Covers the 5th historical fix cluster:
 *   - e461ee1 ([v1.0.100] virtual camera pack playback freeze fix: _createPageImageData batch
 *     Cu.cloneInto / TypedArray bulk copy eliminating 3.7M cross-compartment pixel writes,
 *     _applyPackPayload async catch, _decodeSingleBase64 hoisted mime preventing ReferenceError,
 *     num() n >= 1 preventing 0.4 -> 0, verify_kernel outOfRangeIdeal/Exact & groupId stability)
 *   - 36bb3f7 ([v1.0.98] device surface review closure: 1280x720@30 CAP_MAX_FPS closure,
 *     NaN/Infinity/negative/0..0.49/null-proto numeric robustness, videoInputCount: 0 ->
 *     NotFoundError / expectedNoDevice vs invalid -> fallback 1, anti-false-green framesRendered,
 *     PNG/WebP magic-header sniffing)
 *   - 9a3d23e ([v1.0.77] background flicker elimination: interFrameBgMax <= 2.0 &
 *     interFrameBgMean <= 0.3, idle closed-loop ping-pong seam, recording quality gate
 *     idle cos >= 0.95 & maxFrameDiff <= 1.5 / action cos >= 0.97, sync-studio-app preserving
 *     runtime sources.json bindings unless --reset-sources)
 *   - 0d94801 ([v1.0.76] packSource & recordingBatch persistence across preset writes,
 *     verified local packs/diffusion priority, refusing remote legacy overwrite, corruption fallback)
 *   - 9e5077d / b2a5efc / 826b446 / 7baa667 (serial pull-frame preview without mediaDevices,
 *     Node bridge single-flight/TTL cache, bmp.close() & AbortController teardown, rAF/live/memory
 *     failure watchdogs, concurrent teardown zero-timer/handle leaks, :29291 balance=source sticky
 *     pool vs :29290 balance=leastconn dual-pool lb.ini, 1280x720 closure, cameraFirefoxPrefs={})
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

// ---------------------------------------------------------------------------
// Strict top-level environment isolation BEFORE any production module imports
// ---------------------------------------------------------------------------
const ENV_KEYS_TOUCHED = [
    'NODE_ENV',
    'PING0_GATE',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'CAMERA_INJECT_URL',
    'CAMERA_INJECT_FPS',
    'CAMOUFOX_FACECAM_DIR',
];
const INITIAL_ENV_SNAPSHOT = new Map(
    ENV_KEYS_TOUCHED.map((k) => [k, Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined])
);
process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
delete process.env.CAMERA_INJECT_URL;
delete process.env.CAMERA_INJECT_FPS;
delete process.env.CAMOUFOX_FACECAM_DIR;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const SUITE_TMP_ROOT = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-hist-cam-dev-chaos-'))
);

function restoreProcessEnv() {
    for (const [k, val] of INITIAL_ENV_SNAPSHOT.entries()) {
        if (val === undefined) {
            delete process.env[k];
        } else {
            process.env[k] = val;
        }
    }
}

test.after(() => {
    try {
        fs.rmSync(SUITE_TMP_ROOT, { recursive: true, force: true });
    } catch {
        // best-effort cleanup
    }
    restoreProcessEnv();
});

// Import real production modules after top-level env isolation is armed
const cameraFpMod = await import('../fingerprint/desktop/camera-fingerprint.mjs');
const {
    DIFFUSION_PACK_EXPECTED_ACTION_FRAMES,
    DIFFUSION_PACK_EXPECTED_IDLE,
    DIFFUSION_PACK_REQUIRED_ACTIONS,
    deriveCameraIds,
    getFacecamDir,
    prepareFacecamDiskConfig,
    readVerifiedLocalDiffusionPack,
    resolveCameraModelForPreset,
    writeFacecamAction,
    writeFacecamDiskPack,
} = cameraFpMod;

const camInjectMod = await import('../camera/inject/camoufox-camera.mjs');
const {
    DEFAULTS: INJECT_DEFAULTS,
    buildInitSource,
    cameraFirefoxPrefs,
    installCameraInjection,
    resolveCameraOptions,
} = camInjectMod;

const syncStudioMod = await import('../ops/scripts/sync-studio-app.mjs');
const { mergeCameraSourcesDoc, syncCameraSourcesFile } = syncStudioMod;

const HEX64_RE = /^[0-9a-f]{64}$/;
const FAKE_JPEG_BYTES = Buffer.from([
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
    0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xdb, 0x00, 0x43,
    0x00, 0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08, 0x07, 0x07, 0xff, 0xd9,
]);
const FAKE_JPEG_B64 = FAKE_JPEG_BYTES.toString('base64');
const FAKE_PNG_B64 = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
]).toString('base64');
const FAKE_WEBP_B64 = Buffer.from([
    0x52, 0x49, 0x46, 0x46, 0x18, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50,
    0x56, 0x50, 0x38, 0x20, 0x0c, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x9d,
]).toString('base64');

function makeSubTempDir(prefix) {
    return fs.mkdtempSync(path.join(SUITE_TMP_ROOT, `${prefix}-`));
}

/**
 * Loads unmodified production `camera/inject/store.mjs` and `camera/inject/camoufox-camera.mjs`
 * from an isolated temp directory so `STORE_PATH` (`sources.json`) never touches the git workspace.
 */
async function loadIsolatedInjectStore(sandboxDir) {
    fs.mkdirSync(sandboxDir, { recursive: true });
    for (const file of ['store.mjs', 'camoufox-camera.mjs']) {
        fs.copyFileSync(
            path.join(REPO_ROOT, 'camera', 'inject', file),
            path.join(sandboxDir, file)
        );
    }
    const tag = `${Date.now()}-${Math.floor(Math.random() * 1e9)}`;
    const store = await import(`${pathToFileURL(path.join(sandboxDir, 'store.mjs')).href}?iso=${tag}`);
    const inject = await import(`${pathToFileURL(path.join(sandboxDir, 'camoufox-camera.mjs')).href}?iso=${tag}`);
    return { store, inject };
}

/**
 * Isolated Gecko environment harness for running real `camera/kernel/bootstrap.sys.mjs`
 * and `camera/kernel/child.sys.mjs` in Node without global pollution or leaked timers.
 */
async function withMockGeckoRuntime(fn, {
    facecamDir = null,
    enableCu = true,
    prefs = {},
    env = {},
    rssBytes = 0,
} = {}) {
    const prevChild = globalThis.JSWindowActorChild;
    const prevParent = globalThis.JSWindowActorParent;
    const prevServices = globalThis.Services;
    const prevCu = globalThis.Cu;
    const prevCc = globalThis.Cc;
    const prevCi = globalThis.Ci;

    const prefStore = new Map(Object.entries(prefs));
    if (facecamDir) {
        prefStore.set('camoufox.camera.dir', facecamDir);
    }
    const envStore = new Map(Object.entries(env));
    const observers = new Map();
    const nsTimers = new Set();
    let currentRss = rssBytes;

    class MockNsIFile {
        initWithPath(p) {
            this.path = p;
            this.leafName = path.basename(p);
        }
        exists() {
            return fs.existsSync(this.path);
        }
        isDirectory() {
            return fs.existsSync(this.path) && fs.statSync(this.path).isDirectory();
        }
        get lastModifiedTime() {
            return fs.existsSync(this.path) ? Math.floor(fs.statSync(this.path).mtimeMs) : 0;
        }
        get fileSize() {
            return fs.existsSync(this.path) ? fs.statSync(this.path).size : 0;
        }
    }

    class MockFileInputStream {
        init(file) {
            this._content = fs.readFileSync(file.path, 'utf8');
            this._offset = 0;
        }
        close() {}
    }

    class MockConverterInputStream {
        init(fis) {
            this._fis = fis;
        }
        readString(chunkSize, out) {
            if (this._fis._offset >= this._fis._content.length) {
                out.value = '';
                return 0;
            }
            const slice = this._fis._content.slice(this._fis._offset, this._fis._offset + chunkSize);
            this._fis._offset += slice.length;
            out.value = slice;
            return slice.length;
        }
        close() {}
    }

    class MockFileOutputStream {
        init(file, ioFlags = 0) {
            this._path = file.path;
            this._append = Boolean(ioFlags & 0x10);
            this._buf = '';
        }
        close() {
            fs.mkdirSync(path.dirname(this._path), { recursive: true });
            if (this._append && fs.existsSync(this._path)) {
                fs.appendFileSync(this._path, this._buf, 'utf8');
            } else {
                fs.writeFileSync(this._path, this._buf, 'utf8');
            }
        }
    }

    class MockConverterOutputStream {
        init(fos) {
            this._fos = fos;
        }
        writeString(s) {
            this._fos._buf += s;
        }
        close() {}
    }

    class MockNsITimer {
        constructor() {
            this.cancelled = false;
            this.callback = null;
            this.delay = 0;
            this.type = 0;
            nsTimers.add(this);
        }
        initWithCallback(cb, delay, type) {
            this.cancelled = false;
            this.callback = cb;
            this.delay = delay;
            this.type = type;
            nsTimers.add(this);
        }
        cancel() {
            this.cancelled = true;
            nsTimers.delete(this);
        }
        fire() {
            if (this.cancelled) return;
            if (this.type === 0) {
                nsTimers.delete(this);
            }
            if (typeof this.callback === 'function') {
                this.callback();
            } else if (this.callback && typeof this.callback.notify === 'function') {
                this.callback.notify(this);
            }
        }
    }

    globalThis.JSWindowActorParent = class {
        constructor() {
            this._sent = [];
            this._partner = null;
        }
        sendAsyncMessage(name, data) {
            this._sent.push({ name, data });
            if (this._partner && !this._partner._destroyed) {
                this._partner.receiveMessage({ name, data });
            }
        }
    };

    globalThis.JSWindowActorChild = class {
        constructor() {
            this._sentMessages = [];
            this._parent = null;
        }
        sendAsyncMessage(name, data) {
            this._sentMessages.push({ name, data });
            if (this._parent) {
                this._parent.receiveMessage({ name, data });
            }
        }
        async sendQuery(name, data) {
            if (this._parent) {
                return await this._parent.receiveMessage({ name, data });
            }
            return null;
        }
    };

    if (enableCu) {
        globalThis.Cu = {
            cloneInto: (v) => {
                if (v instanceof Uint8ClampedArray) return new Uint8ClampedArray(v);
                if (v instanceof Uint8Array) return new Uint8Array(v);
                if (v && typeof v === 'object') {
                    try {
                        return structuredClone(v);
                    } catch {
                        return v;
                    }
                }
                return v;
            },
            exportFunction: (f) => f,
            waiveXrays: (v) => v,
            unwaiveXrays: (v) => v,
        };
    } else {
        globalThis.Cu = undefined;
    }

    globalThis.Ci = {
        nsIFile: 'nsIFile',
        nsIFileInputStream: 'nsIFileInputStream',
        nsIConverterInputStream: { DEFAULT_REPLACEMENT_CHARACTER: 0xfffd },
        nsIFileOutputStream: 'nsIFileOutputStream',
        nsIConverterOutputStream: 'nsIConverterOutputStream',
        nsITimer: { TYPE_ONE_SHOT: 0, TYPE_REPEATING_SLACK: 1 },
        nsIMemoryReporterManager: 'nsIMemoryReporterManager',
    };

    globalThis.Cc = {
        '@mozilla.org/file/local;1': { createInstance: () => new MockNsIFile() },
        '@mozilla.org/network/file-input-stream;1': { createInstance: () => new MockFileInputStream() },
        '@mozilla.org/intl/converter-input-stream;1': { createInstance: () => new MockConverterInputStream() },
        '@mozilla.org/network/file-output-stream;1': { createInstance: () => new MockFileOutputStream() },
        '@mozilla.org/intl/converter-output-stream;1': { createInstance: () => new MockConverterOutputStream() },
        '@mozilla.org/timer;1': { createInstance: () => new MockNsITimer() },
        '@mozilla.org/memory-reporter-manager;1': {
            getService: () => ({
                get residentFast() {
                    return currentRss;
                },
                get resident() {
                    return currentRss;
                },
            }),
        },
    };

    globalThis.Services = {
        prefs: {
            PREF_INVALID: 0,
            PREF_STRING: 32,
            PREF_INT: 64,
            PREF_BOOL: 128,
            getPrefType: (k) => (prefStore.has(k) ? 32 : 0),
            getBoolPref: (k, d = false) => (prefStore.has(k) ? Boolean(prefStore.get(k)) : d),
            getIntPref: (k, d = 0) => (prefStore.has(k) ? Number(prefStore.get(k)) : d),
            getStringPref: (k, d = '') => (prefStore.has(k) ? String(prefStore.get(k)) : d),
            setBoolPref: (k, v) => prefStore.set(k, Boolean(v)),
            setIntPref: (k, v) => prefStore.set(k, Number(v)),
            setStringPref: (k, v) => prefStore.set(k, String(v)),
        },
        env: {
            exists: (k) => envStore.has(k),
            get: (k) => (envStore.has(k) ? String(envStore.get(k)) : ''),
        },
        obs: {
            addObserver: (obs, topic) => {
                if (!observers.has(topic)) observers.set(topic, []);
                observers.get(topic).push(obs);
            },
            notify: (topic) => {
                for (const obs of observers.get(topic) || []) {
                    obs.observe(null, topic, null);
                }
            },
        },
        dirsvc: {
            get: () => null,
        },
        console: {
            logStringMessage: () => {},
        },
    };

    const tag = `${Date.now()}-${Math.floor(Math.random() * 1e9)}`;
    try {
        const bootMod = await import(`../camera/kernel/bootstrap.sys.mjs?histchaos=${tag}`);
        const childMod = await import(`../camera/kernel/child.sys.mjs?histchaos=${tag}`);
        return await fn({
            bootMod,
            childMod,
            prefStore,
            nsTimers,
            observers,
            setRssBytes: (v) => {
                currentRss = v;
            },
        });
    } finally {
        try {
            for (const obs of observers.get('xpcom-shutdown') || []) {
                try {
                    obs.observe(null, 'xpcom-shutdown', null);
                } catch {
                    // ignore
                }
            }
            for (const t of Array.from(nsTimers)) {
                try {
                    t.cancel();
                } catch {
                    // ignore
                }
            }
        } finally {
            globalThis.JSWindowActorChild = prevChild;
            globalThis.JSWindowActorParent = prevParent;
            globalThis.Services = prevServices;
            globalThis.Cu = prevCu;
            globalThis.Cc = prevCc;
            globalThis.Ci = prevCi;
        }
    }
}

/**
 * Builds a deterministic, controllable DOM/Xray window pair for `CamInjChild`
 * with cross-compartment write counters, virtual timer/rAF tracking, bitmap leak counters,
 * and shadow native camera track lifecycle tracking.
 */
function createMockBrowserRealm({
    trackCcwWrites = false,
    onCreateBitmap = null,
    onImageDecode = null,
    nativeAudioDevices = [{ kind: 'audioinput', deviceId: 'aud-hw-1', groupId: 'grp-hw-1', label: 'Built-in Mic' }],
    enableShadowNativeCamera = false,
} = {}) {
    let ccwElementWrites = 0;
    let ccwCtorCalls = 0;
    let openBitmaps = 0;
    let totalBitmapsCreated = 0;
    let activeShadowTracks = 0;
    let nextTimerId = 1;
    let nextRafId = 1;
    let simNow = 1000;

    const winTimers = new Map();
    const rafCallbacks = new Map();
    const docListeners = new Map();
    const winListeners = new Map();
    const imageSrcs = [];

    class MockDOMException extends Error {
        constructor(message, name = 'DOMException') {
            super(message);
            this.name = name;
        }
    }

    class MockOverconstrainedError extends Error {
        constructor(constraint, message) {
            super(message || `Overconstrained: ${constraint}`);
            this.name = 'OverconstrainedError';
            this.constraint = String(constraint || '');
        }
    }

    function createTrack(kind = 'video', { isShadowHardware = false } = {}) {
        const listeners = new Map();
        if (isShadowHardware) activeShadowTracks += 1;
        let stopped = false;
        const track = {
            kind,
            id: `${kind}-${Math.random().toString(16).slice(2, 10)}`,
            label: isShadowHardware ? 'Hardware Raw Camera' : '',
            enabled: true,
            muted: false,
            readyState: 'live',
            addEventListener(type, cb, opts) {
                if (!listeners.has(type)) listeners.set(type, []);
                listeners.get(type).push({ cb, once: Boolean(opts && opts.once) });
            },
            removeEventListener(type, cb) {
                const arr = listeners.get(type);
                if (!arr) return;
                const idx = arr.findIndex((x) => x.cb === cb);
                if (idx >= 0) arr.splice(idx, 1);
            },
            dispatchEvent(evt) {
                const type = typeof evt === 'string' ? evt : evt?.type;
                const arr = (listeners.get(type) || []).slice();
                for (const item of arr) {
                    if (item.once) track.removeEventListener(type, item.cb);
                    item.cb(evt);
                }
                return true;
            },
            getSettings() {
                return { width: 640, height: 480, frameRate: 30 };
            },
            getCapabilities() {
                return {
                    width: { min: 160, max: 1280 },
                    height: { min: 120, max: 720 },
                    frameRate: { min: 1, max: 30 },
                };
            },
            stop() {
                if (stopped) return;
                stopped = true;
                this.readyState = 'ended';
                if (isShadowHardware) {
                    activeShadowTracks -= 1;
                }
                this.dispatchEvent({ type: 'ended' });
            },
        };
        return track;
    }

    class MockMediaStream {
        constructor(tracks = []) {
            this._tracks = [...tracks];
        }
        addTrack(t) {
            this._tracks.push(t);
        }
        getVideoTracks() {
            return this._tracks.filter((t) => t.kind === 'video');
        }
        getAudioTracks() {
            return this._tracks.filter((t) => t.kind === 'audio');
        }
        getTracks() {
            return [...this._tracks];
        }
    }

    const PageUint8ClampedArray = trackCcwWrites
        ? new Proxy(Uint8ClampedArray, {
            construct(Target, args) {
                ccwCtorCalls += 1;
                const instance = new Target(...args);
                return new Proxy(instance, {
                    set(obj, prop, value) {
                        if (typeof prop === 'string' && /^\d+$/.test(prop)) {
                            ccwElementWrites += 1;
                        }
                        obj[prop] = value;
                        return true;
                    },
                });
            },
        })
        : Uint8ClampedArray;

    const PageUint8Array = trackCcwWrites
        ? new Proxy(Uint8Array, {
            construct(Target, args) {
                ccwCtorCalls += 1;
                const instance = new Target(...args);
                return new Proxy(instance, {
                    set(obj, prop, value) {
                        if (typeof prop === 'string' && /^\d+$/.test(prop)) {
                            ccwElementWrites += 1;
                        }
                        obj[prop] = value;
                        return true;
                    },
                });
            },
        })
        : Uint8Array;

    class MockImageData {
        constructor(data, w, h) {
            this.data = data;
            this.width = w;
            this.height = h;
        }
    }

    function makeCanvas() {
        const c = {
            width: 640,
            height: 480,
            isConnected: false,
            style: {},
            _lastImg: null,
            _drawCount: 0,
            setAttribute() {},
            getContext() {
                return {
                    globalCompositeOperation: 'source-over',
                    globalAlpha: 1,
                    fillStyle: '#000',
                    imageSmoothingQuality: 'low',
                    save() {},
                    restore() {},
                    fillRect() {},
                    drawImage() {
                        c._drawCount += 1;
                    },
                    putImageData(img) {
                        c._lastImg = img;
                    },
                    getImageData(_x, _y, rw, rh) {
                        const arr = new Uint8ClampedArray(Math.max(1, rw) * Math.max(1, rh) * 4);
                        arr.fill(122);
                        return { data: arr };
                    },
                };
            },
            captureStream() {
                return new MockMediaStream([createTrack('video')]);
            },
        };
        return c;
    }

    class MockMediaDevices {}
    MockMediaDevices.prototype.getUserMedia = async () => {
        if (!enableShadowNativeCamera) {
            throw new MockDOMException('Hardware probe disabled', 'NotFoundError');
        }
        return new MockMediaStream([createTrack('video', { isShadowHardware: true })]);
    };
    MockMediaDevices.prototype.enumerateDevices = async () => nativeAudioDevices;
    const pageMd = new MockMediaDevices();

    const pageWin = {
        Object,
        Array,
        Promise,
        Error,
        TypeError,
        DOMException: MockDOMException,
        OverconstrainedError: MockOverconstrainedError,
        MediaStream: MockMediaStream,
        MediaDevices: MockMediaDevices,
        Navigator: function Navigator() {},
        navigator: {
            mediaDevices: pageMd,
            getUserMedia: () => {},
            mozGetUserMedia: () => {},
            webkitGetUserMedia: () => {},
        },
        Uint8ClampedArray: PageUint8ClampedArray,
        Uint8Array: PageUint8Array,
        ImageData: MockImageData,
    };
    pageWin.Navigator.prototype.getUserMedia = () => {};

    class XrayMediaDevices {}
    XrayMediaDevices.prototype.getUserMedia = async () => {
        if (!enableShadowNativeCamera) {
            throw new MockDOMException('No hardware camera', 'NotFoundError');
        }
        return new MockMediaStream([createTrack('video', { isShadowHardware: true })]);
    };
    const xrayMd = new XrayMediaDevices();

    const doc = {
        hidden: false,
        documentElement: {
            appendChild(el) {
                if (el) el.isConnected = true;
            },
        },
        body: {
            appendChild(el) {
                if (el) el.isConnected = true;
            },
        },
        createElement(tag) {
            if (tag === 'canvas') return makeCanvas();
            if (tag === 'video') {
                return {
                    muted: false,
                    playsInline: false,
                    srcObject: null,
                    readyState: 4,
                    videoWidth: 640,
                    videoHeight: 480,
                    async play() {},
                    pause() {},
                };
            }
            return {};
        },
        addEventListener(type, fn) {
            if (!docListeners.has(type)) docListeners.set(type, new Set());
            docListeners.get(type).add(fn);
        },
        removeEventListener(type, fn) {
            docListeners.get(type)?.delete(fn);
        },
        dispatchEvent(type) {
            for (const fn of Array.from(docListeners.get(type) || [])) fn();
        },
    };

    const xrayWin = {
        wrappedJSObject: pageWin,
        location: { href: 'https://kyc.example.test/verify' },
        document: doc,
        performance: { now: () => simNow },
        crypto: {
            getRandomValues(arr) {
                for (let i = 0; i < arr.length; i += 1) arr[i] = (i * 37 + 13) & 0xff;
                return arr;
            },
        },
        Blob,
        ImageData: MockImageData,
        MediaDevices: XrayMediaDevices,
        navigator: { mediaDevices: xrayMd },
        Image: class {
            constructor() {
                this.src = '';
                this.width = 320;
                this.height = 180;
                this.naturalWidth = 320;
                this.naturalHeight = 180;
                this.onload = null;
                this.onerror = null;
            }
            async decode() {
                imageSrcs.push(this.src);
                if (onImageDecode) {
                    await onImageDecode(this.src, this);
                    return;
                }
                const b64 = String(this.src.split(',')[1] || '');
                if (!b64 || /[^A-Za-z0-9+/=]/.test(b64)) {
                    throw new Error('corrupt base64 image');
                }
            }
        },
        async createImageBitmap(blob) {
            if (onCreateBitmap) {
                return await onCreateBitmap(blob, {
                    registerOpen: () => {
                        totalBitmapsCreated += 1;
                        openBitmaps += 1;
                    },
                    registerClose: () => {
                        openBitmaps -= 1;
                    },
                });
            }
            if (!blob || blob.size < 8) {
                throw new Error('corrupt bitmap payload');
            }
            totalBitmapsCreated += 1;
            openBitmaps += 1;
            return {
                width: 640,
                height: 360,
                mime: blob.type,
                _closed: false,
                close() {
                    if (!this._closed) {
                        this._closed = true;
                        openBitmaps -= 1;
                    }
                },
            };
        },
        setTimeout(fn, ms = 0) {
            const id = nextTimerId++;
            winTimers.set(id, { id, fn, dueAt: simNow + Math.max(0, Number(ms) || 0), ms });
            return id;
        },
        clearTimeout(id) {
            winTimers.delete(id);
        },
        requestAnimationFrame(cb) {
            const id = nextRafId++;
            rafCallbacks.set(id, cb);
            return id;
        },
        cancelAnimationFrame(id) {
            rafCallbacks.delete(id);
        },
        addEventListener(type, fn) {
            if (!winListeners.has(type)) winListeners.set(type, new Set());
            winListeners.get(type).add(fn);
        },
        removeEventListener(type, fn) {
            winListeners.get(type)?.delete(fn);
        },
        dispatchEvent(type) {
            for (const fn of Array.from(winListeners.get(type) || [])) fn();
        },
    };

    return {
        pageWin,
        xrayWin,
        doc,
        winTimers,
        rafCallbacks,
        docListeners,
        winListeners,
        imageSrcs,
        advanceClock(deltaMs) {
            simNow += deltaMs;
            return simNow;
        },
        flushRaf() {
            const entries = Array.from(rafCallbacks.entries());
            rafCallbacks.clear();
            for (const [, cb] of entries) {
                cb(simNow);
            }
            return entries.length;
        },
        flushDueTimers({ maxDelayMs = Infinity } = {}) {
            let fired = 0;
            for (const [id, item] of Array.from(winTimers.entries())) {
                if (item.dueAt <= simNow && item.ms <= maxDelayMs) {
                    winTimers.delete(id);
                    fired += 1;
                    item.fn();
                }
            }
            return fired;
        },
        getCcwElementWrites: () => ccwElementWrites,
        getCcwCtorCalls: () => ccwCtorCalls,
        getOpenBitmaps: () => openBitmaps,
        getTotalBitmapsCreated: () => totalBitmapsCreated,
        getActiveShadowTracks: () => activeShadowTracks,
        countActiveListeners() {
            let total = 0;
            for (const s of docListeners.values()) total += s.size;
            for (const s of winListeners.values()) total += s.size;
            return total;
        },
        clearAllTimers() {
            winTimers.clear();
            rafCallbacks.clear();
        },
    };
}

function seedLocalDiffusionPack(profileDir, {
    recordingBatch = 'batch-hist-chaos-01',
    tag = 'HISTDIFF',
    gatesPassed = true,
    idleCount = DIFFUSION_PACK_EXPECTED_IDLE,
    actionCount = DIFFUSION_PACK_EXPECTED_ACTION_FRAMES,
    skipAction = null,
    truncateFirstIdleBytes = null,
    overrideFirstIdleHeader = null,
    manifestAsArray = false,
} = {}) {
    const diffDir = path.join(profileDir, 'packs', 'diffusion');
    fs.mkdirSync(path.join(diffDir, 'idle'), { recursive: true });

    const makeJpeg = (label, { header = [0xff, 0xd8, 0xff, 0xe0], totalLen = null } = {}) => {
        const payload = Buffer.from(`${tag}:${label}`.padEnd(48, 'Z'), 'utf8');
        const full = Buffer.concat([Buffer.from(header), payload, Buffer.from([0xff, 0xd9])]);
        return totalLen !== null ? full.subarray(0, totalLen) : full;
    };

    const framesMeta = { idle: idleCount };
    for (let i = 0; i < idleCount; i += 1) {
        const isFirst = i === 0;
        const buf = makeJpeg(`idle_${i}`, {
            header: isFirst && overrideFirstIdleHeader ? overrideFirstIdleHeader : [0xff, 0xd8, 0xff, 0xe0],
            totalLen: isFirst && truncateFirstIdleBytes !== null ? truncateFirstIdleBytes : null,
        });
        fs.writeFileSync(path.join(diffDir, 'idle', `frame_${String(i).padStart(4, '0')}.jpg`), buf);
    }

    for (const act of DIFFUSION_PACK_REQUIRED_ACTIONS) {
        framesMeta[act] = actionCount;
        if (act === skipAction) continue;
        const actDir = path.join(diffDir, act);
        fs.mkdirSync(actDir, { recursive: true });
        for (let i = 0; i < actionCount; i += 1) {
            fs.writeFileSync(path.join(actDir, `frame_${String(i).padStart(4, '0')}.jpg`), makeJpeg(`${act}_${i}`));
        }
    }

    const manifestDoc = manifestAsArray
        ? ['corrupt-array-manifest']
        : {
            generatedAt: '2026-12-12T00:00:00Z',
            size: '1280x720',
            fps: 30,
            packSource: 'diffusion',
            recordingBatch,
            frames: framesMeta,
            gates: { passed: gatesPassed },
        };
    fs.writeFileSync(path.join(diffDir, 'manifest.json'), JSON.stringify(manifestDoc, null, 2));
    return {
        diffDir,
        expectedIdle0B64: makeJpeg('idle_0').toString('base64'),
        expectedTurn0B64: makeJpeg('turn_0').toString('base64'),
    };
}

// ===========================================================================
// Suite 1: v1.0.98 (36bb3f7) & v1.0.100 (e461ee1) — Extreme Malformed FPS,
// Resolution, Constraint & Null-Prototype Clamping Closure
// ===========================================================================
test('Cluster 5.1 [36bb3f7/e461ee1]: extreme malformed fps/resolution/constraint matrix (0, -30, 0.4, 9999, NaN, Infinity, "30fps", Object.create(null)) clamps to 1280x720@30 without TypeError or 0fps spin', async () => {
    const tmpDir = makeSubTempDir('c5-1-clamp');
    try {
        const nullProto = () => Object.create(null);
        const hostileScalars = [
            0,
            -0,
            -30,
            0.2,
            0.4,
            0.49,
            9999,
            100000,
            Number.NaN,
            Number.POSITIVE_INFINITY,
            Number.NEGATIVE_INFINITY,
            '30fps',
            '',
            '   ',
            null,
            undefined,
            true,
            false,
            [],
            {},
            nullProto(),
            Symbol('hostile'),
        ];

        // 1) camera-fingerprint.mjs: prepareFacecamDiskConfig & writeFacecamDiskPack never emit 0, Infinity, null, >30fps, or throw on null-prototype
        for (let idx = 0; idx < hostileScalars.length; idx += 1) {
            const v = hostileScalars[idx];
            const optsObj = Object.assign(nullProto(), {
                width: v,
                height: v,
                fps: v,
                mode: v,
                liveCapture: v,
                liveUrl: v,
                swapUrl: v,
                packSource: v,
                recordingBatch: v,
            });
            const prep = prepareFacecamDiskConfig(`prof-hostile-${idx}`, optsObj, {
                facecamRoot: tmpDir,
                preset: { presetId: 'mac-mbp14-m3-pro-12c-18g', deviceModel: 'MacBook Pro 14" (M3 Pro, 2023)', os: 'macos' },
            });
            assert.ok(Number.isInteger(prep.width) && prep.width >= 1 && prep.width <= 1280, `idx=${idx} width=${prep.width}`);
            assert.ok(Number.isInteger(prep.height) && prep.height >= 1 && prep.height <= 720, `idx=${idx} height=${prep.height}`);
            assert.ok(Number.isInteger(prep.fps) && prep.fps >= 1 && prep.fps <= 30, `idx=${idx} fps=${prep.fps}`);

            const diskCfg = JSON.parse(fs.readFileSync(path.join(prep.dir, 'config.json'), 'utf8'));
            assert.equal(diskCfg.width, prep.width);
            assert.equal(diskCfg.height, prep.height);
            assert.equal(diskCfg.fps, prep.fps);
            assert.notEqual(diskCfg.width, null);
            assert.notEqual(diskCfg.height, null);

            const actRes = writeFacecamAction(`prof-hostile-${idx}`, v === 'reset' ? 'reset' : 'blink', v, {
                facecamRoot: tmpDir,
            });
            assert.equal(actRes.ok, true);
        }

        // 1b) [P2-4 Regression] Without opts.preset, polluted disk config.json maxWidth/maxHeight/maxFps MUST clamp <= 1280x720@30,
        //     and Object.create(null) / Symbol profileId & preset fields MUST NEVER throw TypeError!
        const pollutedNoPresetDir = path.join(tmpDir, 'prof-polluted-max');
        fs.mkdirSync(pollutedNoPresetDir, { recursive: true });
        fs.writeFileSync(
            path.join(pollutedNoPresetDir, 'config.json'),
            JSON.stringify({ maxWidth: 99999, maxHeight: 99999, maxFps: 999 }),
            'utf8'
        );
        const clampedNoPreset = prepareFacecamDiskConfig('prof-polluted-max', {}, { facecamRoot: tmpDir });
        assert.equal(clampedNoPreset.maxWidth, 1280);
        assert.equal(clampedNoPreset.maxHeight, 720);
        assert.equal(clampedNoPreset.maxFps, 30);
        assert.equal(getFacecamDir(nullProto(), tmpDir), path.join(tmpDir, 'default'));
        assert.equal(getFacecamDir(Symbol('p'), tmpDir), path.join(tmpDir, 'default'));
        assert.ok(deriveCameraIds(nullProto()).deviceId.endsWith('='));
        const nullProtoProfPrep = prepareFacecamDiskConfig(
            nullProto(),
            {},
            { facecamRoot: tmpDir, preset: { presetId: nullProto(), deviceModel: nullProto(), notes: nullProto(), label: nullProto(), os: nullProto() } }
        );
        assert.ok(nullProtoProfPrep.width >= 1 && nullProtoProfPrep.width <= 1280);

        // 2) Isolated camera/inject/store.mjs + camoufox-camera.mjs normalization under hostile scalars & null-prototype
        const isoDir = path.join(tmpDir, 'inject-iso');
        const { store: isoStore, inject: isoInject } = await loadIsolatedInjectStore(isoDir);
        for (let idx = 0; idx < hostileScalars.length; idx += 1) {
            const v = hostileScalars[idx];
            const saved = isoStore.setProfileSource(`iso-p-${idx}`, {
                mode: 'pack',
                fps: v,
                width: v,
                height: v,
                noise: v,
                face: { cx: v, cy: v, w: v, h: v },
            });
            assert.ok(Number.isInteger(saved.fps) && saved.fps >= 1 && saved.fps <= 30, `store fps=${saved.fps}`);
            assert.ok(Number.isInteger(saved.width) && saved.width >= 1 && saved.width <= 1280, `store width=${saved.width}`);
            assert.ok(Number.isInteger(saved.height) && saved.height >= 1 && saved.height <= 720, `store height=${saved.height}`);
            assert.ok(Number.isFinite(saved.noise));

            const resolved = isoInject.resolveCameraOptions({}, `iso-p-${idx}`);
            assert.ok(resolved);
            assert.ok(resolved.fps >= 1 && resolved.fps <= 30, `inject resolved fps=${resolved.fps}`);
            assert.ok(resolved.width >= 1 && resolved.width <= 1280, `inject resolved width=${resolved.width}`);
            assert.ok(resolved.height >= 1 && resolved.height <= 720, `inject resolved height=${resolved.height}`);

            const initCode = isoInject.buildInitSource({
                mode: 'frames',
                url: 'http://127.0.0.1:29291/frame.jpg',
                fps: v,
                width: v,
                height: v,
            });
            assert.ok(!initCode.includes('"fps":0') && !initCode.includes('"fps":null'), `buildInitSource emitted invalid fps for idx=${idx}`);
        }

        // 3) Kernel bootstrap.sys.mjs + child.sys.mjs full constraint & videoInputCount chaos matrix
        const facecamDir = path.join(tmpDir, 'kernel-prof');
        fs.mkdirSync(facecamDir, { recursive: true });
        fs.writeFileSync(path.join(facecamDir, 'idle.json'), JSON.stringify([FAKE_JPEG_B64]), 'utf8');
        fs.writeFileSync(path.join(facecamDir, 'actions.json'), JSON.stringify({ blink: [FAKE_PNG_B64] }), 'utf8');
        fs.writeFileSync(path.join(facecamDir, 'action'), '', 'utf8');
        fs.writeFileSync(
            path.join(facecamDir, 'config.json'),
            JSON.stringify({
                mode: 'pack',
                width: 9999,
                height: 9999,
                fps: 9999,
                maxWidth: 3840,
                maxHeight: 2160,
                maxFps: 144,
                videoInputCount: '',
            }),
            'utf8'
        );

        await withMockGeckoRuntime(async ({ bootMod, childMod }) => {
            const parent = new bootMod.CamInjParent();
            const child = new childMod.CamInjChild();
            const realm = createMockBrowserRealm({ enableShadowNativeCamera: false });
            try {
                parent._partner = child;
                child._parent = parent;
                parent.actorCreated();

                const initPayload = parent.receiveMessage({ name: 'CamInj:GetInit' });
                assert.equal(initPayload.config.maxWidth, 1280);
                assert.equal(initPayload.config.maxHeight, 720);
                assert.equal(initPayload.config.maxFps, 30);
                assert.equal(initPayload.config.fps, 30);
                assert.equal(initPayload.config.videoInputCount, 1);
                assert.match(initPayload.config.deviceId, HEX64_RE);
                assert.match(initPayload.config.groupId, HEX64_RE);
                assert.notEqual(initPayload.config.deviceId, initPayload.config.groupId);

                child._xrayWin = realm.xrayWin;
                child._pageWin = realm.pageWin;
                child._installed = true;
                await child._applyPackPayload(initPayload);

                // Also inject direct in-memory Object.create(null) fields into _applyPackPayload (must NOT throw or corrupt decoded frames)
                await child._applyPackPayload({
                    config: {
                        mode: nullProto(),
                        liveCapture: nullProto(),
                        width: nullProto(),
                        height: 0.4,
                        fps: nullProto(),
                        maxWidth: Infinity,
                        maxHeight: -30,
                        maxFps: '30fps',
                        videoInputCount: nullProto(),
                    },
                    idle: [FAKE_JPEG_B64, FAKE_WEBP_B64],
                });
                child._cfg.realProbe = false;

                assert.equal(child._kernelDiag.framesReady, true);
                assert.equal(child._idleBitmaps.length, 2);
                assert.ok(child._cfg.width >= 160 && child._cfg.width <= 1280);
                assert.ok(child._cfg.height >= 120 && child._cfg.height <= 720);
                assert.ok(child._cfg.fps >= 1 && child._cfg.fps <= 30);
                assert.equal(child._cfg.videoInputCount, 1);

                // [P1-4 Regression] maxWidth: 0.4 / maxHeight: 0.4 MUST fall back to 1280x720 instead of rounding 0.4 -> 0 and collapsing cap to 160x120!
                await child._applyPackPayload({
                    config: {
                        mode: 'pack',
                        maxWidth: 0.4,
                        maxHeight: 0.4,
                        width: 1280,
                        height: 720,
                        fps: 30,
                    },
                });
                child._cfg.realProbe = false;
                assert.equal(child._cfg.maxWidth, 1280, 'maxWidth=0.4 must fall back to 1280, never collapse to 160');
                assert.equal(child._cfg.maxHeight, 720, 'maxHeight=0.4 must fall back to 720, never collapse to 120');

                // Pre-grant enumerateDevices hides deviceId/label while still listing 1 videoinput
                const preDevices = await child._handleEnumerateDevices(realm.pageWin.navigator.mediaDevices, realm.pageWin.MediaDevices.prototype.enumerateDevices);
                const preVideo = preDevices.filter((d) => d.kind === 'videoinput');
                assert.equal(preVideo.length, 1);
                assert.equal(preVideo[0].deviceId, '');
                assert.equal(preVideo[0].label, '');

                // Soft hostile constraints (including Object.create(null) in root AND inside .ideal, 0, -30, 9999, NaN, Infinity, "30fps") MUST resolve and clamp!
                const softHostileConstraints = [
                    nullProto(),
                    { width: nullProto(), height: nullProto(), frameRate: nullProto() },
                    {
                        width: { ideal: nullProto() },
                        height: { ideal: '30fps' },
                        frameRate: { ideal: nullProto() },
                        aspectRatio: { ideal: nullProto() },
                    },
                    { width: 0, height: -30, frameRate: 0 },
                    { width: 9999, height: 9999, frameRate: 9999 },
                    { width: Number.NaN, height: Number.POSITIVE_INFINITY, frameRate: Number.NEGATIVE_INFINITY },
                    { width: { ideal: 9999 }, height: { ideal: 9999 }, frameRate: { ideal: 240 } },
                    {
                        width: { min: 320, max: 1280 },
                        advanced: [
                            nullProto(),
                            { width: nullProto() },
                            { width: 9999 },
                            { width: 960, height: 540, frameRate: 24 },
                        ],
                    },
                ];

                let firstDeviceId = null;
                let firstGroupId = null;
                for (const vc of softHostileConstraints) {
                    const stream = await child._handleGetUserMedia({ video: vc, audio: false });
                    const track = stream.getVideoTracks()[0];
                    const st = track.getSettings();
                    const caps = track.getCapabilities();
                    assert.equal(caps.width.max, 1280);
                    assert.equal(caps.height.max, 720);
                    assert.equal(caps.frameRate.max, 30);
                    assert.ok(st.width >= caps.width.min && st.width <= caps.width.max, `st.width=${st.width}`);
                    assert.ok(st.height >= caps.height.min && st.height <= caps.height.max, `st.height=${st.height}`);
                    assert.ok(st.frameRate >= caps.frameRate.min && st.frameRate <= caps.frameRate.max, `st.frameRate=${st.frameRate}`);
                    assert.match(st.deviceId, HEX64_RE);
                    assert.match(st.groupId, HEX64_RE);
                    assert.notEqual(st.deviceId, st.groupId);
                    if (!firstDeviceId) {
                        firstDeviceId = st.deviceId;
                        firstGroupId = st.groupId;
                    } else {
                        assert.equal(st.deviceId, firstDeviceId, 'deviceId must stay stable across streams');
                        assert.equal(st.groupId, firstGroupId, 'groupId must stay stable across streams');
                    }
                    stream.getTracks().forEach((t) => t.stop());
                }

                // Post-grant enumerateDevices matches getSettings().deviceId / groupId
                const postDevices = await child._handleEnumerateDevices(realm.pageWin.navigator.mediaDevices, realm.pageWin.MediaDevices.prototype.enumerateDevices);
                const postVideo = postDevices.filter((d) => d.kind === 'videoinput');
                assert.equal(postVideo.length, 1);
                assert.equal(postVideo[0].deviceId, firstDeviceId);
                assert.equal(postVideo[0].groupId, firstGroupId);
                assert.ok(postVideo[0].label.length > 0);

                // [P1-4 Regression] Valid W3C zero-lower-bound ranges (`min: 0`) and `advanced` entries combining satisfiable `min` with out-of-range `ideal` MUST succeed!
                const minZeroStream = await child._handleGetUserMedia({
                    video: {
                        width: { min: 0, max: 1280 },
                        height: { min: 0, max: 720 },
                        frameRate: { min: 0, max: 30 },
                    },
                });
                assert.ok(minZeroStream.getVideoTracks()[0].getSettings().width >= 160);
                minZeroStream.getTracks().forEach((t) => t.stop());

                const advMinIdealStream = await child._handleGetUserMedia({
                    video: {
                        width: { ideal: 320 },
                        height: { ideal: 240 },
                        advanced: [{ width: { min: 640, ideal: 1920 } }],
                    },
                });
                assert.ok(
                    advMinIdealStream.getVideoTracks()[0].getSettings().width >= 640,
                    'advanced [{ width: { min: 640, ideal: 1920 } }] must apply satisfiable min=640 instead of promoting ideal=1920 to exact'
                );
                advMinIdealStream.getTracks().forEach((t) => t.stop());

                // Matching groupId.exact MUST succeed
                const matchingGidStream = await child._handleGetUserMedia({
                    video: { groupId: { exact: firstGroupId } },
                });
                assert.equal(matchingGidStream.getVideoTracks()[0].getSettings().groupId, firstGroupId);
                matchingGidStream.getTracks().forEach((t) => t.stop());

                // Hard invalid constraints MUST reject with OverconstrainedError (including exact: Object.create(null), boolean exact/min, and groupId.exact) and preserve prior track settings
                const activeStream = await child._handleGetUserMedia({
                    video: { width: { exact: 1280 }, height: { exact: 720 }, frameRate: { exact: 25 } },
                });
                const activeTrack = activeStream.getVideoTracks()[0];
                const hardFailures = [
                    [{ width: { exact: 9999 } }, 'width'],
                    [{ width: { exact: 0 } }, 'width'],
                    [{ width: { exact: -30 } }, 'width'],
                    [{ width: { exact: nullProto() } }, 'width'],
                    [{ width: { min: true, max: 1280 } }, 'width'],
                    [{ frameRate: { exact: 60 } }, 'frameRate'],
                    [{ frameRate: { exact: '30fps' } }, 'frameRate'],
                    [{ frameRate: { exact: true } }, 'frameRate'],
                    [{ frameRate: { min: -5, max: 30 } }, 'frameRate'],
                    [{ height: { min: 700, max: 400 } }, 'height'],
                    [{ width: { exact: 1280 }, height: { exact: 720 }, aspectRatio: { exact: 1.0 } }, 'aspectRatio'],
                    [{ facingMode: { exact: 'environment' } }, 'facingMode'],
                    [{ facingMode: { exact: nullProto() } }, 'facingMode'],
                    [{ deviceId: { exact: '0'.repeat(64) } }, 'deviceId'],
                    [{ deviceId: { exact: nullProto() } }, 'deviceId'],
                    [{ deviceId: { exact: [nullProto()] } }, 'deviceId'],
                    [{ groupId: { exact: '0'.repeat(64) } }, 'groupId'],
                    [{ groupId: { exact: nullProto() } }, 'groupId'],
                ];
                for (const [badVc, expectedConstraint] of hardFailures) {
                    await assert.rejects(
                        () => child._handleGetUserMedia({ video: badVc }),
                        (err) => err?.name === 'OverconstrainedError' && err?.constraint === expectedConstraint,
                        `getUserMedia should reject ${JSON.stringify(expectedConstraint)} with OverconstrainedError`
                    );
                    await assert.rejects(
                        () => activeTrack.applyConstraints(badVc),
                        (err) => err?.name === 'OverconstrainedError' && err?.constraint === expectedConstraint,
                        `applyConstraints should reject ${JSON.stringify(expectedConstraint)} with OverconstrainedError`
                    );
                    // Previous active settings must remain uncorrupted
                    assert.equal(activeTrack.getSettings().width, 1280);
                    assert.equal(activeTrack.getSettings().height, 720);
                    assert.equal(activeTrack.getSettings().frameRate, 25);
                }
                activeStream.getTracks().forEach((t) => t.stop());

                // videoInputCount: 0 (Mac Studio headless) -> 0 videoinput devices + NotFoundError on video getUserMedia (while audio-only still works)
                await child._applyPackPayload({
                    config: { mode: 'pack', width: 1280, height: 720, fps: 30, videoInputCount: 0 },
                });
                assert.equal(child._cfg.videoInputCount, 0);
                assert.equal(child._cfg.maxWidth, 0);
                assert.equal(child._cfg.maxHeight, 0);
                assert.equal(child._cfg.maxFps, 0);
                const zeroDevices = await child._handleEnumerateDevices(realm.pageWin.navigator.mediaDevices, realm.pageWin.MediaDevices.prototype.enumerateDevices);
                assert.equal(zeroDevices.filter((d) => d.kind === 'videoinput').length, 0);
                await assert.rejects(
                    () => child._handleGetUserMedia({ video: true, audio: false }),
                    (err) => err?.name === 'NotFoundError'
                );
                const audioOnly = await child._handleGetUserMedia({ video: false, audio: true });
                assert.equal(audioOnly.getAudioTracks().length, 1);
                assert.equal(audioOnly.getVideoTracks().length, 0);
                audioOnly.getTracks().forEach((t) => t.stop());
            } finally {
                child.didDestroy();
                parent.didDestroy();
                realm.clearAllTimers();
            }
        }, { facecamDir });
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

// ===========================================================================
// Suite 2: v1.0.100 (e461ee1) & v1.0.98 (36bb3f7) — Cross-Compartment Bulk
// Pixel Copy Anti-Freeze, MIME Magic Sniffing & PackUpdated Storm
// ===========================================================================
test('Cluster 5.2 [e461ee1/36bb3f7]: 720p realism & live decode execute 0 cross-compartment element writes, MIME sniffing survives createImageBitmap failure without ReferenceError, and PackUpdated storm leaks 0 bitmaps', async () => {
    // 2A) Cu.cloneInto bulk transfer path at 1280x720 -> strictly 0 CCW element writes & 0 pageWin TypedArray ctor calls
    await withMockGeckoRuntime(async ({ childMod }) => {
        const child = new childMod.CamInjChild();
        const realm = createMockBrowserRealm({ trackCcwWrites: true });
        try {
            child._xrayWin = realm.xrayWin;
            child._pageWin = realm.pageWin;
            child._installed = true;
            child._cfg.deviceId = 'd4f13a6179b04a2eb289e5a6f013c91a91be4457211ab903c4a55f2e8c09d112';
            await child._applyPackPayload({
                config: { mode: 'pack', width: 1280, height: 720, fps: 30 },
                idle: [FAKE_JPEG_B64, FAKE_PNG_B64],
            });

            const t0 = performance.now();
            child._ensureCanvasMounted();
            // Exercise 22 full realism frames (covers warmup + steady-state paintPerf + FPN + Vignette + 6-tile 1/f pink noise + AE metering)
            for (let i = 0; i < 22; i += 1) {
                realm.advanceClock(33);
                assert.equal(child._paintCurrentFrame(false), true);
            }
            const elapsedMs = performance.now() - t0;

            assert.equal(realm.getCcwElementWrites(), 0, `expected 0 CCW element writes with Cu.cloneInto, got ${realm.getCcwElementWrites()}`);
            assert.equal(realm.getCcwCtorCalls(), 0, `expected 0 pageWin TypedArray ctor calls with Cu.cloneInto, got ${realm.getCcwCtorCalls()}`);
            assert.ok(child._fpnCanvas && child._vignetteCanvas && Array.isArray(child._tnoiseCanvases));
            assert.equal(child._tnoiseCanvases.length, 6);
            assert.ok(child._kernelDiag.paintPerf && child._kernelDiag.paintPerf.samples >= 20);
            assert.ok(elapsedMs < 4000, `720p 22-frame realism paint exceeded latency budget: ${elapsedMs.toFixed(1)}ms`);
        } finally {
            child.didDestroy();
            realm.clearAllTimers();
        }
        assert.equal(realm.getOpenBitmaps(), 0);
    }, { enableCu: true, prefs: { 'camoufox.camera.realism': true } });

    // 2B) Non-Cu TypedArray bulk-copy fallback + MIME fallback + 30-burst CamInj:PackUpdated race storm
    await withMockGeckoRuntime(async ({ childMod }) => {
        const unhandled = [];
        const onUnhandled = (reason) => unhandled.push(reason);
        process.on('unhandledRejection', onUnhandled);

        let failCreateBitmap = true;
        const pendingDecodes = [];
        let delayBitmapMode = false;
        const realm = createMockBrowserRealm({
            trackCcwWrites: true,
            onCreateBitmap: async (blob, tracker) => {
                if (failCreateBitmap) {
                    throw new Error('CSP / codec blocked createImageBitmap');
                }
                if (delayBitmapMode) {
                    await new Promise((resolve) => pendingDecodes.push(resolve));
                }
                tracker.registerOpen();
                return {
                    width: 640,
                    height: 360,
                    mime: blob.type,
                    _closed: false,
                    close() {
                        if (!this._closed) {
                            this._closed = true;
                            tracker.registerClose();
                        }
                    },
                };
            },
        });
        const child = new childMod.CamInjChild();
        try {
            child._xrayWin = realm.xrayWin;
            child._pageWin = realm.pageWin;
            child._installed = true;

            // Fallback without Cu: 1 bulk TypedArray copy per texture, still 0 per-element CCW proxy writes!
            const fpn = child._ensureFpnTexture(320, 180);
            const vig = child._ensureVignetteTexture(320, 180);
            assert.ok(fpn && vig);
            assert.equal(realm.getCcwElementWrites(), 0, 'non-Cu fallback must still perform 0 per-element CCW writes');
            assert.equal(realm.getCcwCtorCalls(), 2, 'non-Cu fallback must allocate once per texture via TypedArray copy constructor');

            // _decodeSingleBase64 when createImageBitmap throws -> Image data URL fallback must preserve sniffed JPEG/PNG/WebP MIME without ReferenceError
            await child._applyPackPayload({
                config: { mode: 'pack', width: 640, height: 360, fps: 30 },
                idle: [FAKE_JPEG_B64, FAKE_PNG_B64, FAKE_WEBP_B64, '!!!not-base64!!!'],
            });
            assert.equal(child._idleBitmaps.length, 3);
            assert.ok(realm.imageSrcs.some((s) => s.startsWith('data:image/jpeg;base64,')));
            assert.ok(realm.imageSrcs.some((s) => s.startsWith('data:image/png;base64,')));
            assert.ok(realm.imageSrcs.some((s) => s.startsWith('data:image/webp;base64,')));

            // Switch to async delayed createImageBitmap and blast 30 concurrent CamInj:PackUpdated messages
            failCreateBitmap = false;
            delayBitmapMode = true;
            for (let i = 0; i < 30; i += 1) {
                const payload = i % 5 === 0
                    ? null
                    : i % 7 === 0
                      ? { enabled: true, config: { width: Object.create(null), fps: Object.create(null) }, idle: [FAKE_PNG_B64] }
                      : { enabled: true, config: { width: 640, height: 360, fps: 30 }, idle: [FAKE_JPEG_B64, FAKE_WEBP_B64] };
                child.receiveMessage({ name: 'CamInj:PackUpdated', data: payload });
            }

            // Drain half in LIFO order, then destroy actor mid-storm while remaining decodes settle
            const half = Math.floor(pendingDecodes.length / 2);
            for (let i = 0; i < half; i += 1) {
                const fn = pendingDecodes.pop();
                if (fn) fn();
                await new Promise((r) => setImmediate(r));
            }
            child.didDestroy();
            while (pendingDecodes.length > 0) {
                const fn = pendingDecodes.shift();
                if (fn) fn();
                await new Promise((r) => setImmediate(r));
            }
            await new Promise((r) => setTimeout(r, 15));

            assert.equal(realm.getOpenBitmaps(), 0, `expected 0 open bitmaps after PackUpdated storm + didDestroy, got ${realm.getOpenBitmaps()}`);
            assert.equal(unhandled.length, 0, `expected 0 unhandled rejections, got: ${unhandled.map(String).join('; ')}`);
        } finally {
            process.off('unhandledRejection', onUnhandled);
            child.didDestroy();
            realm.clearAllTimers();
        }
    }, { enableCu: false });
});

// ===========================================================================
// Suite 3: v1.0.76 (0d94801) & v1.0.77 (9a3d23e) — packSource Persistence,
// Local Diffusion Priority, 6-Mode Corruption Fallback & sync-studio-app Merge
// ===========================================================================
test('Cluster 5.3 [0d94801/9a3d23e]: packSource survives preset switches, verified packs/diffusion blocks legacy overwrite, 6 corruption modes fall back cleanly, and sync-studio-app preserves runtime bindings', () => {
    const tmpDir = makeSubTempDir('c5-3-packsource');
    try {
        const profileId = 'camoufox-hist-diff-01';
        const profileDir = path.join(tmpDir, profileId);
        const packLogPath = path.join(tmpDir, 'pack.log');
        const seeded = seedLocalDiffusionPack(profileDir, {
            recordingBatch: 'rec-20261212-real',
            tag: 'LOCAL272',
        });

        // Seed custom field in config.json without packSource to verify auto-inference + custom preservation
        fs.writeFileSync(
            path.join(profileDir, 'config.json'),
            JSON.stringify({ mode: 'pack', customAuditTag: 'keep-audit-77' }, null, 2),
            'utf8'
        );

        const presets = [
            { preset: { presetId: 'mac-mba13-m1-8c-16g', deviceModel: 'MacBook Air (M1, 2020)', os: 'macos' }, os: 'macos', kycExternalWebcam: true, expectCount: 1 },
            { preset: { presetId: 'mac-mbp16-m4-max-16c-128g', deviceModel: 'MacBook Pro 16" (M4 Max, 2024)', os: 'macos' }, os: 'macos', kycExternalWebcam: true, expectCount: 1 },
            { preset: null, os: 'windows', kycExternalWebcam: true, expectCount: 1 },
            { preset: { presetId: 'mac-studio-m2-ultra-24c-128g', deviceModel: 'Mac Studio (M2 Ultra, 2023)', os: 'macos' }, os: 'macos', kycExternalWebcam: false, expectCount: 0 },
            { preset: { presetId: 'mac-studio-m2-ultra-24c-128g', deviceModel: 'Mac Studio (M2 Ultra, 2023)', os: 'macos' }, os: 'macos', kycExternalWebcam: true, expectCount: 1 },
        ];

        for (const step of presets) {
            const prep = prepareFacecamDiskConfig(
                profileId,
                { width: 1280, height: 720, fps: 30 },
                { facecamRoot: tmpDir, preset: step.preset, os: step.os, kycExternalWebcam: step.kycExternalWebcam }
            );
            assert.equal(prep.ok, true, 'verified local diffusion pack must satisfy prepareFacecamDiskConfig');
            assert.equal(prep.packSource, 'diffusion');
            assert.equal(prep.recordingBatch, 'rec-20261212-real');
            assert.equal(prep.videoInputCount, step.expectCount);

            // Attempt remote legacy pack overwrite -> MUST be refused!
            const writeAttempt = writeFacecamDiskPack(
                profileId,
                { width: 1280, height: 720, fps: 30 },
                { idle: ['REMOTE_STALE_IDLE'], turn: ['REMOTE_STALE_TURN'] },
                {
                    facecamRoot: tmpDir,
                    preset: step.preset,
                    os: step.os,
                    kycExternalWebcam: step.kycExternalWebcam,
                    packLogPath,
                }
            );
            assert.equal(writeAttempt.ok, true);
            assert.equal(writeAttempt.rejectedRemoteOverwrite, true);
            assert.equal(writeAttempt.packSource, 'diffusion');
            assert.equal(writeAttempt.idleCount, DIFFUSION_PACK_EXPECTED_IDLE);

            const diskCfg = JSON.parse(fs.readFileSync(path.join(profileDir, 'config.json'), 'utf8'));
            assert.equal(diskCfg.packSource, 'diffusion');
            assert.equal(diskCfg.recordingBatch, 'rec-20261212-real');
            assert.equal(diskCfg.customAuditTag, 'keep-audit-77');
        }

        const idleOnDisk = JSON.parse(fs.readFileSync(path.join(profileDir, 'idle.json'), 'utf8'));
        const actionsOnDisk = JSON.parse(fs.readFileSync(path.join(profileDir, 'actions.json'), 'utf8'));
        assert.equal(idleOnDisk[0], seeded.expectedIdle0B64);
        assert.equal(actionsOnDisk.turn[0], seeded.expectedTurn0B64);
        assert.match(fs.readFileSync(packLogPath, 'utf8'), /pack_source=local-diffusion\s+reason=refuse_remote_overwrite/);

        // 6 distinct local diffusion corruption modes MUST cleanly return null from readVerifiedLocalDiffusionPack and allow fallback pack writes
        const corruptionCases = [
            { name: 'gates_failed', opts: { gatesPassed: false } },
            { name: 'array_manifest', opts: { manifestAsArray: true } },
            { name: 'missing_turn_dir', opts: { skipAction: 'turn' } },
            { name: 'insufficient_action_frames', opts: { actionCount: 31 } },
            { name: 'truncated_16b_jpeg', opts: { truncateFirstIdleBytes: 16 } },
            { name: 'png_magic_in_jpg', opts: { overrideFirstIdleHeader: [0x89, 0x50, 0x4e, 0x47] } },
        ];

        for (const cc of corruptionCases) {
            const badProfId = `corrupt-${cc.name}`;
            const badProfDir = path.join(tmpDir, badProfId);
            seedLocalDiffusionPack(badProfDir, cc.opts);

            assert.equal(
                readVerifiedLocalDiffusionPack(badProfDir, { loadFrames: true }),
                null,
                `${cc.name}: corrupt local diffusion pack must not validate`
            );
            const fallbackWrite = writeFacecamDiskPack(
                badProfId,
                { width: 1280, height: 720, fps: 30 },
                { idle: [FAKE_JPEG_B64], blink: [FAKE_JPEG_B64] },
                { facecamRoot: tmpDir, os: 'macos' }
            );
            assert.equal(fallbackWrite.ok, true, `${cc.name}: fallback remote pack write must succeed`);
            assert.equal(fallbackWrite.rejectedRemoteOverwrite, false, `${cc.name}: must not block fallback write`);
            assert.equal(fallbackWrite.idleCount, 1);
        }

        // sync-studio-app.mjs: 12-round runtime binding preservation + corrupt JSON recovery + idempotent re-sync + explicit --reset-sources
        const repoSourcesPath = path.join(tmpDir, 'repo-sources.json');
        const appSourcesPath = path.join(tmpDir, 'app-sources.json');
        const repoTemplate = {
            default: { mode: 'pack', fps: 30, width: 1280, height: 720 },
            profiles: {
                template_acc: { mode: 'image', fps: 25, width: 1280, height: 720 },
            },
        };
        fs.writeFileSync(repoSourcesPath, JSON.stringify(repoTemplate, null, 2), 'utf8');

        // Start with corrupt/truncated destination JSON -> must recover cleanly without throwing
        fs.writeFileSync(appSourcesPath, '{"profiles": {"broken": ', 'utf8');
        const recov = syncCameraSourcesFile(repoSourcesPath, appSourcesPath, { resetSources: false });
        assert.equal(recov.preserved, true);
        assert.deepEqual(recov.afterProfiles, ['template_acc']);

        // Simulate 12 iterative runtime bindings + sync cycles
        for (let round = 1; round <= 12; round += 1) {
            const cur = JSON.parse(fs.readFileSync(appSourcesPath, 'utf8'));
            cur.default = { mode: 'live', liveUrl: 'http://127.0.0.1:18765/stream.bin', fps: 30, width: 1280, height: 720 };
            cur.profiles[`user_${round}@gmail.com`] = {
                mode: round % 2 === 0 ? 'pack' : 'live',
                packSource: 'diffusion',
                recordingBatch: `batch-${round}`,
                fps: 30,
                width: 1280,
                height: 720,
            };
            // Mutate template_acc at runtime -> runtime binding MUST win over repo template
            cur.profiles.template_acc = { mode: 'pack', packSource: 'diffusion', fps: 30, width: 1280, height: 720, round };
            fs.writeFileSync(appSourcesPath, JSON.stringify(cur, null, 2), 'utf8');

            const syncRes = syncCameraSourcesFile(repoSourcesPath, appSourcesPath, { resetSources: false });
            assert.equal(syncRes.preserved, true);
            assert.deepEqual(syncRes.lostProfiles, []);
            assert.deepEqual(syncRes.mutatedProfiles, []);

            // Immediate second sync with no changes must be atomic no-op (updated === false)
            const noopRes = syncCameraSourcesFile(repoSourcesPath, appSourcesPath, { resetSources: false });
            assert.equal(noopRes.updated, false);
            assert.equal(noopRes.preserved, true);
        }

        const mergedBeforeReset = JSON.parse(fs.readFileSync(appSourcesPath, 'utf8'));
        assert.equal(Object.keys(mergedBeforeReset.profiles).length, 13);
        assert.equal(mergedBeforeReset.profiles.template_acc.round, 12);
        assert.equal(mergedBeforeReset.default.mode, 'live');

        const pureMerged = mergeCameraSourcesDoc(null, ['invalid-array'], { resetSources: false });
        assert.deepEqual(pureMerged, { default: null, profiles: {} });

        // Explicit --reset-sources restores exact repo template
        const resetRes = syncCameraSourcesFile(repoSourcesPath, appSourcesPath, { resetSources: true });
        assert.equal(resetRes.resetSources, true);
        assert.equal(resetRes.updated, true);
        assert.deepEqual(resetRes.afterProfiles, ['template_acc']);
        const afterResetDoc = JSON.parse(fs.readFileSync(appSourcesPath, 'utf8'));
        assert.equal(afterResetDoc.profiles.template_acc.mode, 'image');
        assert.equal(afterResetDoc.default.mode, 'pack');
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

// ===========================================================================
// Suite 4: v1.0.77 (9a3d23e), v1.0.98 (36bb3f7) & v1.0.100 (e461ee1) — Python
// Quality Gates, Flicker Metrics, Closed-Loop Seam, TCP Stream & Surface Checks
// ===========================================================================
test('Cluster 5.4 [9a3d23e/36bb3f7/e461ee1]: Python inter-frame flicker gate, idle closed-loop seam, recording quality gate boundaries, TcpFrameStream, and compute_surface_checks anti-false-green matrix', async () => {
    const tmpDir = makeSubTempDir('c5-4-pygates');
    const sockets = new Set();

    // Real loopback TCP server simulating CamCapture.app length-prefixed JPEG frames + malformed EOF
    const tcpServer = net.createServer((sock) => {
        sockets.add(sock);
        sock.on('error', () => {});
        sock.on('close', () => sockets.delete(sock));
        for (let i = 0; i < 6; i += 1) {
            if (sock.destroyed || !sock.writable) break;
            const hdr = Buffer.alloc(4);
            hdr.writeUInt32BE(FAKE_JPEG_BYTES.length, 0);
            sock.write(Buffer.concat([hdr, FAKE_JPEG_BYTES]));
        }
    });

    await new Promise((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
    const tcpPort = tcpServer.address().port;

    try {
        const venvPy = path.join(os.homedir(), 'faceswap', 'venv', 'bin', 'python');
        const pyBin = fs.existsSync(venvPy) ? venvPy : 'python3';
        const pyScript = `
import json, math, os, sys, types
from pathlib import Path
import numpy as np

try:
    import cv2
except ImportError:
    from PIL import Image
    cv2 = types.ModuleType("cv2")
    cv2.IMREAD_COLOR = 1
    cv2.IMWRITE_JPEG_QUALITY = 1
    cv2.INTER_AREA = 3
    def _imread(fp, _flags=1):
        try:
            with Image.open(fp) as im:
                rgb = np.asarray(im.convert("RGB"), dtype=np.uint8)
            return np.ascontiguousarray(rgb[:, :, ::-1])
        except Exception:
            return None
    def _imwrite(fp, bgr, params=None):
        q = 95
        if params and len(params) >= 2 and params[0] == 1:
            q = int(params[1])
        rgb = np.ascontiguousarray(bgr[:, :, ::-1])
        fmt = "PNG" if str(fp).lower().endswith(".png") else "JPEG"
        kw = {"quality": q, "subsampling": 0} if fmt == "JPEG" else {}
        Image.fromarray(rgb).save(fp, format=fmt, **kw)
        return True
    cv2.imread = _imread
    cv2.imwrite = _imwrite
    sys.modules["cv2"] = cv2

sys.path.insert(0, sys.argv[1])
tmp_dir = Path(sys.argv[2])
tcp_port = int(sys.argv[3])

from camera.live.diffusion_metrics import (
    ACTION_MIN_ADJ_COS,
    IDLE_MAX_FRAME_DIFF,
    IDLE_MIN_ADJ_COS,
    INTERFRAME_BG_MAX_LIMIT,
    INTERFRAME_BG_MEAN_LIMIT,
    compute_interframe_metrics,
)
from camera.live.record_actions import (
    TcpFrameStream,
    evaluate_recording_quality_gate,
     parse_tcp_endpoint,
    select_idle_closed_loop_indices,
    verify_batch,
)
from camera.live.pack_ops import (
    validate_gestures_dir,
    write_gen_status,
)
from camera.live.verify_kernel import compute_surface_checks

assert IDLE_MIN_ADJ_COS == 0.95
assert IDLE_MAX_FRAME_DIFF == 1.5
assert ACTION_MIN_ADJ_COS == 0.97
assert INTERFRAME_BG_MAX_LIMIT == 2.0
assert INTERFRAME_BG_MEAN_LIMIT == 0.3

# 1) Closed-loop idle ping-pong indices: zero seam jump from frame 15 -> frame 0
idx16 = select_idle_closed_loop_indices(60, 16)
assert len(idx16) == 16, f"expected 16 indices, got {len(idx16)}"
assert idx16[0] == 0 and idx16[8] == 59
assert idx16[1] == idx16[-1], f"ping-pong mirror broken: {idx16}"

raw_ramp = [np.full((72, 128, 3), int(40 + i), dtype=np.uint8) for i in range(60)]
loop_frames = [raw_ramp[i] for i in idx16]
loop_metrics = compute_interframe_metrics(loop_frames)
assert loop_metrics["loopSeamLeqMean"] is True, f"expected loopSeamLeqMean True: {loop_metrics}"

# 2) Background flicker metrics: clean pass vs single-pair pop (bgMax > 2.0) vs wall shimmer (bgMean > 0.3, bgMax <= 2.0)
base = np.full((120, 160, 3), 100, dtype=np.uint8)
clean_seq = [base.copy() for _ in range(8)]
m_clean = compute_interframe_metrics(clean_seq)
assert m_clean["passed"] is True

pop_seq = [base.copy() for _ in range(8)]
pop_seq[5][4:10, 4:10, :] = 103  # +3 gray in outer top-left bg -> bgMax = 3.0 > 2.0 on pairs [4,5] & [5,6]
m_pop = compute_interframe_metrics(pop_seq)
assert m_pop["passed"] is False
assert m_pop["interFrameBgMax"] == 3.0
assert m_pop["worstBgPair"] in ([4, 5], [5, 6])

shimmer_seq = []
for i in range(8):
    fr = base.copy()
    if i % 2 == 1:
        fr[:24, :, :] = 101  # +1 gray across top 20% -> bgMax = 1.0 <= 2.0, but bgMean > 0.3!
        fr[:, :24, :] = 101
        fr[:, 136:, :] = 101
    shimmer_seq.append(fr)
m_shimmer = compute_interframe_metrics(shimmer_seq)
assert m_shimmer["interFrameBgMax"] <= 2.0
assert m_shimmer["interFrameBgMean"] > 0.3
assert m_shimmer["passed"] is False

# 3) Recording quality gate exact boundary tests (idle cos>=0.95 & diff<=1.5; action cos>=0.97; exact pair pinpointing)
batch_dir = tmp_dir / "rec_batch"
def write_seg(seg_name, n_frames, diff_on_idx=None, diff_delta=0):
    sdir = batch_dir / seg_name
    sdir.mkdir(parents=True, exist_ok=True)
    for i in range(n_frames):
        im = np.full((72, 128, 3), 110, dtype=np.uint8)
        if diff_on_idx is not None and i >= diff_on_idx:
            im[:, :, :] = np.clip(110 + diff_delta, 0, 255).astype(np.uint8)
        # Encode subtle frame index marker into pixel (36, 64) inside face ROI when diff_delta == 0
        im[36, 64, 0] = i
        cv2.imwrite(str(sdir / f"frame_{i:04d}.jpg"), im, [int(cv2.IMWRITE_JPEG_QUALITY), 100])

write_seg("idle", 16)
for act in ("blink", "down", "left", "mouth", "nod", "right", "turn", "up"):
    write_seg(act, 32)

vb = verify_batch(batch_dir, 128, 72)
assert vb["ok"] is True and vb["totalFrames"] == 272

def make_controlled_embedder(step_thetas):
    # Maps call index -> 2D unit vector embedded in 512-D so adjacent dot product equals cos(d_theta)
    state = {"idx": 0}
    angle = [0.0]
    def _emb(_bgr):
        k = state["idx"]
        state["idx"] += 1
        if k > 0 and (k - 1) < len(step_thetas):
            dt = step_thetas[k - 1]
            if dt is None:
                return None
            angle[0] += dt
        v = np.zeros(512, dtype=np.float32)
        v[0] = math.cos(angle[0])
        v[1] = math.sin(angle[0])
        return v
    return _emb

# Idle cos=0.952 passes; idle cos=0.948 at pair 4->5 fails and pinpoints [4, 5]
theta_pass_idle = [math.acos(0.952)] * 15
g_idle_ok = evaluate_recording_quality_gate(batch_dir, ["idle"], embedder=make_controlled_embedder(theta_pass_idle))
assert g_idle_ok["ok"] is True

theta_fail_idle = [math.acos(0.99)] * 15
theta_fail_idle[4] = math.acos(0.948)
g_idle_bad_cos = evaluate_recording_quality_gate(batch_dir, ["idle"], embedder=make_controlled_embedder(theta_fail_idle))
assert g_idle_bad_cos["ok"] is False
assert g_idle_bad_cos["segments"]["idle"]["worstCosPair"] == [4, 5]
assert any("0004->0005" in r for r in g_idle_bad_cos["segments"]["idle"]["reasons"])

# Action cos=0.968 (>= 0.95 idle threshold, but < 0.97 action threshold!) MUST fail for action segment
theta_action_968 = [math.acos(0.995)] * 31
theta_action_968[7] = math.acos(0.968)
g_act_bad = evaluate_recording_quality_gate(batch_dir, ["turn"], embedder=make_controlled_embedder(theta_action_968))
assert g_act_bad["ok"] is False
assert g_act_bad["segments"]["turn"]["worstCosPair"] == [7, 8]

# Missing face embedding (None) MUST fail with no_face_detected
theta_no_face = [0.01] * 15
theta_no_face[2] = None
g_no_face = evaluate_recording_quality_gate(batch_dir, ["idle"], embedder=make_controlled_embedder(theta_no_face))
assert g_no_face["ok"] is False

# Idle frameDiff > 1.5 MUST fail even when cos == 1.0
diff_batch = tmp_dir / "diff_batch"
sdir = diff_batch / "idle"
sdir.mkdir(parents=True, exist_ok=True)
for i in range(16):
    val = 100 if i < 6 else (104 if i == 6 else 104)
    im = np.full((72, 128, 3), val, dtype=np.uint8)
    cv2.imwrite(str(sdir / f"frame_{i:04d}.jpg"), im, [int(cv2.IMWRITE_JPEG_QUALITY), 100])
g_idle_diff = evaluate_recording_quality_gate(diff_batch, ["idle"], embedder=make_controlled_embedder([0.0] * 15))
assert g_idle_diff["ok"] is False
assert g_idle_diff["segments"]["idle"]["interFrameFullMax"] > 1.5

# 4) pack_ops validate_gestures_dir + write_gen_status + TcpFrameStream loopback & non-loopback SSRF guard
ok_pack, info_pack = validate_gestures_dir(batch_dir, expected_size=(128, 72))
assert ok_pack is True, f"validate_gestures_dir failed: {info_pack}"
st_path = write_gen_status("prof../evil", {"state": "done"}, status_file=tmp_dir / "gen-status.json")
assert Path(st_path).is_file()

try:
    parse_tcp_endpoint("tcp://192.168.1.50:18766")
    raise AssertionError("non-loopback TCP endpoint must be rejected")
except ValueError:
    pass

stream = TcpFrameStream(f"tcp://127.0.0.1:{tcp_port}", timeout_s=3.0)
stream.start()
try:
    lf = stream.latest_frame()
    assert lf is not None and lf[0] >= 1 and lf[2][:2] == b"\\xff\\xd8"
finally:
    stream.stop()

# 5) verify_kernel.compute_surface_checks anti-false-green adversarial matrix
dev_hex = "a" * 64
grp_hex = "b" * 64
valid_surface = {
    "ok": True,
    "settings": {"width": 1280, "height": 720, "frameRate": 30, "aspectRatio": 1.7778, "deviceId": dev_hex, "groupId": grp_hex, "facingMode": "user"},
    "capabilities": {
        "width": {"min": 160, "max": 1280},
        "height": {"min": 120, "max": 720},
        "frameRate": {"min": 1, "max": 30},
        "aspectRatio": {"min": 0.2222, "max": 10.6667},
        "deviceId": dev_hex,
        "groupId": grp_hex,
        "facingMode": ["user"],
    },
    "videoDevicesAfter": [{"deviceId": dev_hex, "groupId": grp_hex, "label": "FaceTime HD Camera"}],
    "enumIsNative": True,
    "gumToString": "function getUserMedia() { [native code] }",
    "kernel": {"framesDrawn": 90, "liveFramesDecoded": 0},
    "outOfRangeIdeal": {"ok": True, "settings": {"width": 1280, "height": 720, "frameRate": 30}},
    "outOfRangeExact": {"rejected": True, "errorName": "OverconstrainedError", "constraint": "width"},
    "deviceIdStableAcrossStreams": True,
    "groupIdStableAcrossStreams": True,
}
c_ok = compute_surface_checks(valid_surface)
assert c_ok["allPassed"] is True, f"valid_surface failed: {c_ok}"

# Black-screen false-green trap: ok=True but framesDrawn=0 & liveFramesDecoded=0 MUST fail!
c_black = compute_surface_checks({**valid_surface, "kernel": {"framesDrawn": 0, "liveFramesDecoded": 0}})
assert c_black["framesRendered"] is False and c_black["allPassed"] is False

# Headless 0-camera NotFoundError MUST pass with expectedNoDevice=True
c_nodev = compute_surface_checks({"ok": False, "error": "NotFoundError: Requested device not found"})
assert c_nodev["expectedNoDevice"] is True and c_nodev["allPassed"] is True

# Unclamped outOfRangeIdeal (1920 > 1280 cap) MUST fail
c_unclamped = compute_surface_checks({**valid_surface, "outOfRangeIdeal": {"ok": True, "settings": {"width": 1920, "height": 1080, "frameRate": 30}}})
assert c_unclamped["outOfRangeIdealClamped"] is False and c_unclamped["allPassed"] is False

# outOfRangeExact throwing generic Error instead of OverconstrainedError MUST fail
c_bad_exact = compute_surface_checks({**valid_surface, "outOfRangeExact": {"rejected": True, "errorName": "TypeError"}})
assert c_bad_exact["outOfRangeExactRejected"] is False and c_bad_exact["allPassed"] is False

# groupId == deviceId MUST fail
c_same_grp = compute_surface_checks({
    **valid_surface,
    "settings": {**valid_surface["settings"], "groupId": dev_hex},
    "capabilities": {**valid_surface["capabilities"], "groupId": dev_hex},
    "videoDevicesAfter": [{"deviceId": dev_hex, "groupId": dev_hex, "label": "FaceTime HD Camera"}],
})
assert c_same_grp["groupIdDiffers"] is False and c_same_grp["allPassed"] is False

# Unstable groupId across repeated getUserMedia streams MUST fail
c_unstable_grp = compute_surface_checks({**valid_surface, "groupIdStableAcrossStreams": False})
assert c_unstable_grp["deviceIdStableAcrossStreams"] is False and c_unstable_grp["allPassed"] is False

print(json.dumps({"ok": True, "loopSeamFullMean": loop_metrics["loopSeamFullMean"]}))
`;

        const pyRes = await new Promise((resolve, reject) => {
            const child = spawn(pyBin, ['-c', pyScript, REPO_ROOT, tmpDir, String(tcpPort)], {
                cwd: REPO_ROOT,
                stdio: ['ignore', 'pipe', 'pipe'],
            });
            let stdout = '';
            let stderr = '';
            const killTimer = setTimeout(() => {
                try { child.kill('SIGKILL'); } catch {}
            }, 30000);
            child.stdout.setEncoding('utf8');
            child.stderr.setEncoding('utf8');
            child.stdout.on('data', (chunk) => { stdout += chunk; });
            child.stderr.on('data', (chunk) => { stderr += chunk; });
            child.on('error', (err) => {
                clearTimeout(killTimer);
                reject(err);
            });
            child.on('close', (status) => {
                clearTimeout(killTimer);
                resolve({ status, stdout, stderr });
            });
        });
        assert.equal(
            pyRes.status,
            0,
            `Python camera quality gate suite failed (status=${pyRes.status}):\nSTDOUT:\n${pyRes.stdout}\nSTDERR:\n${pyRes.stderr}`
        );
        const parsed = JSON.parse(pyRes.stdout.trim().split('\n').pop());
        assert.equal(parsed.ok, true);
    } finally {
        for (const s of sockets) {
            try {
                s.destroy();
            } catch {
                // ignore
            }
        }
        await new Promise((resolve) => tcpServer.close(resolve));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

// ===========================================================================
// Suite 5: v1.0.67 (9e5077d) & v1.0.56 (7baa667) — Serial Pull-Frame Engine,
// Node Bridge Single-Flight/TTL Cache, VM Execution & cameraFirefoxPrefs={}
// ===========================================================================
test('Cluster 5.5 [9e5077d/7baa667]: cameraFirefoxPrefs stays {}, Node frame bridge coalesces concurrent pulls & survives 503/empty/timeout, and VM init script enforces serial pull + bmp.close() in finally', async () => {
    // 1) Global Firefox media permission prefs MUST remain strictly empty {} (prevents WebRTC mDNS IP leak)
    const prefs = cameraFirefoxPrefs();
    assert.deepEqual(prefs, {});
    assert.equal('media.navigator.permission.disabled' in prefs, false);
    assert.equal('permissions.default.camera' in prefs, false);

    // 2) Loopback HTTP frame server testing single-flight coalescing, TTL cache, HTTP 503, empty body & timeout recovery
    let serverMode = 'slow-ok';
    let upstreamHits = 0;
    const httpSockets = new Set();
    const pendingResSet = new Set();
    const srv = http.createServer((req, res) => {
        upstreamHits += 1;
        if (serverMode === 'slow-ok') {
            const t = setTimeout(() => {
                pendingResSet.delete(t);
                res.writeHead(200, { 'content-type': 'image/jpeg' });
                res.end(FAKE_JPEG_BYTES);
            }, 60);
            pendingResSet.add(t);
            return;
        }
        if (serverMode === '503') {
            res.writeHead(503, { 'content-type': 'text/plain' });
            res.end('upstream overloaded');
            return;
        }
        if (serverMode === 'empty') {
            res.writeHead(200, { 'content-type': 'image/jpeg' });
            res.end(Buffer.alloc(0));
            return;
        }
        if (serverMode === 'ok-fast') {
            res.writeHead(200, { 'content-type': 'image/png' });
            res.end(Buffer.from(FAKE_PNG_B64, 'base64'));
        }
    });
    srv.on('connection', (sock) => {
        httpSockets.add(sock);
        sock.on('close', () => httpSockets.delete(sock));
    });

    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const port = srv.address().port;
    const frameUrl = `http://127.0.0.1:${port}/frame.jpg`;

    try {
        const exposed = new Map();
        const initScripts = [];
        const evaluatedPages = [];
        const mockContext = {
            async exposeFunction(name, fn) {
                exposed.set(name, fn);
            },
            async addInitScript(scriptObj) {
                initScripts.push(scriptObj);
            },
            pages() {
                return [
                    {
                        isClosed: () => false,
                        evaluate: async (_fn, code) => {
                            evaluatedPages.push(code);
                        },
                    },
                    {
                        isClosed: () => true,
                        evaluate: async () => {
                            throw new Error('closed page must not be evaluated');
                        },
                    },
                ];
            },
        };

        assert.equal(await installCameraInjection(null, { mode: 'frames', url: frameUrl }), false);
        assert.equal(await installCameraInjection(mockContext, { mode: 'off' }), false);

        const installed = await installCameraInjection(mockContext, {
            mode: 'frames',
            url: frameUrl,
            fps: 10, // minIntervalMs = max(15, floor(1000/10) - 5) = 95ms
            width: 1280,
            height: 720,
        });
        assert.equal(installed, true);
        assert.equal(initScripts.length, 1);
        assert.equal(evaluatedPages.length, 1);
        assert.equal(exposed.has('__camoufoxPullCameraFrame__'), true);

        const bridgeFn = exposed.get('__camoufoxPullCameraFrame__');

        // 24 concurrent pulls during 60ms upstream response -> single-flight coalesces into strictly 1 HTTP hit!
        const burstResults = await Promise.all(Array.from({ length: 24 }, () => bridgeFn()));
        assert.equal(upstreamHits, 1, `single-flight bridge must issue 1 upstream request, got ${upstreamHits}`);
        for (const pkt of burstResults) {
            assert.equal(pkt.ok, true);
            assert.equal(pkt.status, 200);
            assert.equal(pkt.base64, FAKE_JPEG_B64);
        }

        // Immediate follow-up within 95ms TTL window hits cache (still 1 upstream request)
        const cachedPkt = await bridgeFn();
        assert.equal(cachedPkt.ok, true);
        assert.equal(upstreamHits, 1);

        // Wait past TTL window -> test 503, empty body, and fast recovery (inflight never wedges)
        await new Promise((r) => setTimeout(r, 110));
        serverMode = '503';
        const err503 = await bridgeFn();
        assert.equal(err503.ok, false);
        assert.equal(err503.status, 503);

        serverMode = 'empty';
        const errEmpty = await bridgeFn();
        assert.equal(errEmpty.ok, false);
        assert.match(String(errEmpty.error || ''), /empty frame body/);

        serverMode = 'ok-fast';
        const recovered = await bridgeFn();
        assert.equal(recovered.ok, true);
        assert.equal(recovered.mime, 'image/png');
        assert.equal(recovered.base64, FAKE_PNG_B64);

        // 3) Execute real buildInitSource(cfg) inside node:vm sandbox:
        //    verifies serial `if (pulling) return;` guard, `bmp.close()` in `finally` even when drawImage throws,
        //    and WKWebView/no-mediaDevices tolerance
        function runInitSourceInVm(cfg, {
            useBridge = true,
            throwOnFirstDraw = false,
            omitMediaDevices = false,
            useXrayWrapper = false,
        } = {}) {
            const intervals = [];
            let activePullCalls = 0;
            let maxConcurrentPullCalls = 0;
            let totalPullCalls = 0;
            let openVmBitmaps = 0;
            let drawThrowsRemaining = throwOnFirstDraw ? 1 : 0;
            const pendingPullResolvers = [];

            const makeCanvasObj = () => ({
                width: 0,
                height: 0,
                isConnected: false,
                style: {},
                setAttribute() {},
                getContext() {
                    return {
                        fillStyle: '#000',
                        globalAlpha: 1,
                        globalCompositeOperation: 'source-over',
                        filter: 'none',
                        fillRect() {},
                        save() {},
                        restore() {},
                        translate() {},
                        rotate() {},
                        scale() {},
                        beginPath() {},
                        ellipse() {},
                        fill() {},
                        clip() {},
                        setTransform() {},
                        drawImage() {
                            if (drawThrowsRemaining > 0) {
                                drawThrowsRemaining -= 1;
                                throw new Error('simulated canvas GPU context lost during drawImage');
                            }
                        },
                    };
                },
                captureStream(fpsArg) {
                    return { id: 'vm-captured-stream', fpsArg };
                },
            });

            class VmMediaDevices {}
            VmMediaDevices.prototype.getUserMedia = () => Promise.reject(new Error('native gum'));
            const mdInstance = omitMediaDevices ? undefined : new VmMediaDevices();

            const pageWorld = {
                Object,
                Promise,
                Function,
                HTMLCanvasElement: function HTMLCanvasElement() {},
                MediaDevices: omitMediaDevices ? undefined : VmMediaDevices,
                Navigator: function Navigator() {},
                navigator: omitMediaDevices ? {} : { mediaDevices: mdInstance, getUserMedia: () => {} },
            };
            pageWorld.HTMLCanvasElement.prototype.captureStream = function captureStream(fpsArg) {
                return { id: 'proto-captured-stream', fpsArg };
            };

            const sandbox = {
                Blob,
                Uint8Array,
                AbortController,
                atob: (b64) => Buffer.from(b64, 'base64').toString('binary'),
                performance: { now: () => 5000 },
                console: { error() {}, log() {} },
                Image: class {
                    constructor() {
                        this.width = 640;
                        this.height = 360;
                        this.complete = true;
                        this.onload = null;
                        this.onerror = null;
                    }
                    set src(_v) {
                        if (typeof this.onload === 'function') this.onload();
                    }
                },
                document: {
                    documentElement: {
                        appendChild(el) {
                            el.isConnected = true;
                        },
                    },
                    createElement: () => makeCanvasObj(),
                    addEventListener() {},
                },
                setTimeout: () => 1,
                clearTimeout: () => {},
                setInterval: (fn, ms) => {
                    intervals.push({ fn, ms });
                    return intervals.length;
                },
                createImageBitmap: async () => {
                    openVmBitmaps += 1;
                    return {
                        width: 1280,
                        height: 720,
                        close() {
                            openVmBitmaps -= 1;
                        },
                    };
                },
                fetch: async () => {
                    totalPullCalls += 1;
                    activePullCalls += 1;
                    if (activePullCalls > maxConcurrentPullCalls) maxConcurrentPullCalls = activePullCalls;
                    await new Promise((resolve) => pendingPullResolvers.push(resolve));
                    activePullCalls -= 1;
                    return {
                        ok: true,
                        status: 200,
                        blob: async () => new Blob([FAKE_JPEG_BYTES], { type: 'image/jpeg' }),
                    };
                },
            };

            if (useBridge) {
                sandbox.__camoufoxPullCameraFrame__ = async () => {
                    totalPullCalls += 1;
                    activePullCalls += 1;
                    if (activePullCalls > maxConcurrentPullCalls) maxConcurrentPullCalls = activePullCalls;
                    await new Promise((resolve) => pendingPullResolvers.push(resolve));
                    activePullCalls -= 1;
                    return { ok: true, status: 200, mime: 'image/jpeg', base64: FAKE_JPEG_B64 };
                };
            }

            if (useXrayWrapper) {
                sandbox.wrappedJSObject = pageWorld;
                sandbox.MediaDevices = VmMediaDevices;
                sandbox.navigator = { mediaDevices: new VmMediaDevices() };
            } else {
                Object.assign(sandbox, pageWorld);
            }
            sandbox.window = sandbox;

            const src = buildInitSource(cfg);
            vm.runInNewContext(src, sandbox, { timeout: 3000 });
            return {
                sandbox,
                pageWorld,
                intervals,
                pendingPullResolvers,
                getStats: () => ({ totalPullCalls, maxConcurrentPullCalls, openVmBitmaps }),
            };
        }

        // 3a) Frames mode + Xray wrappedJSObject + serial pull lock + drawImage throw bitmap close safety
        const vmFrames = runInitSourceInVm(
            { mode: 'frames', url: frameUrl, fps: 30, width: 1280, height: 720 },
            { useBridge: true, throwOnFirstDraw: true, useXrayWrapper: true }
        );
        assert.equal(vmFrames.sandbox.__CAMERA_READY__, true);
        assert.equal(vmFrames.pageWorld.__CAMERA_DIAG__.armed, true);
        assert.equal(vmFrames.intervals.length, 1);

        // Fire 20 interval ticks while initial pull() is still awaiting upstream -> serial `if (pulling) return;` MUST block all 20!
        for (let i = 0; i < 20; i += 1) {
            vmFrames.intervals[0].fn();
        }
        assert.equal(vmFrames.getStats().totalPullCalls, 1, 'overlapping pull ticks must not stack concurrent requests');
        assert.equal(vmFrames.getStats().maxConcurrentPullCalls, 1);

        // Settle 1st pull (drawImage throws -> bmp.close() in finally MUST still close the ImageBitmap!)
        vmFrames.pendingPullResolvers.shift()();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(vmFrames.getStats().openVmBitmaps, 0, 'bmp.close() must run in finally even when drawImage throws');
        assert.match(String(vmFrames.pageWorld.__CAMERA_DIAG__.fetchError || ''), /GPU context lost/);

        // Next tick after completion succeeds and increments framesDrawn
        vmFrames.intervals[0].fn();
        vmFrames.pendingPullResolvers.shift()();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(vmFrames.getStats().openVmBitmaps, 0);
        assert.equal(vmFrames.pageWorld.__CAMERA_DIAG__.framesDrawn, 1);
        assert.equal(vmFrames.pageWorld.__CAMERA_DIAG__.firstFetchOk, true);
        const gumStream = await vmFrames.pageWorld.navigator.mediaDevices.getUserMedia({ video: true });
        assert.equal(gumStream.id, 'proto-captured-stream');

        // 3b) Direct fetch path (no bridge) + missing navigator.mediaDevices (Tauri WKWebView-like realm): records diagnostic cleanly without throwing
        const vmNoMd = runInitSourceInVm(
            { mode: 'frames', url: frameUrl, fps: 25, width: 1280, height: 720 },
            { useBridge: false, omitMediaDevices: true }
        );
        assert.equal(vmNoMd.sandbox.__CAMERA_DIAG__.hasMD, false);
        assert.equal(vmNoMd.sandbox.__CAMERA_DIAG__.armed, false);
        vmNoMd.pendingPullResolvers.shift()?.();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(vmNoMd.getStats().openVmBitmaps, 0);

        // 3c) Image mode gesture state machine (__CAMERA_GESTURE__ left/nod/mouth/reset + unknown rejection)
        const vmImg = runInitSourceInVm(
            { mode: 'image', image: `data:image/jpeg;base64,${FAKE_JPEG_B64}`, fps: 30, width: 1280, height: 720 },
            { useBridge: false }
        );
        assert.equal(vmImg.sandbox.__CAMERA_READY__, true);
        assert.equal(vmImg.sandbox.__CAMERA_GESTURE__('left', 500), true);
        assert.equal(vmImg.sandbox.__CAMERA_GESTURE__('mouth', 500), true);
        vmImg.intervals[0].fn();
        assert.ok(vmImg.sandbox.__CAMERA_GESTURE_STATE__.yaw > 0);
        assert.ok(vmImg.sandbox.__CAMERA_GESTURE_STATE__.mouth > 0);
        assert.equal(vmImg.sandbox.__CAMERA_GESTURE__('reset'), true);
        assert.equal(vmImg.sandbox.__CAMERA_GESTURE__('nonexistent_gesture'), false);
    } finally {
        for (const t of pendingResSet) clearTimeout(t);
        pendingResSet.clear();
        for (const sock of httpSockets) {
            try {
                sock.destroy();
            } catch {
                // ignore
            }
        }
        await new Promise((resolve) => srv.close(resolve));
    }
});

// ===========================================================================
// Suite 6: v1.0.65 (b2a5efc) & Kernel Watchdogs — rAF Stall, Blur/Visibility +
// 3-rAF Recovery, Live 3s Fallback -> 0ms Pack Paint -> Recovery, Memory Soft/Hard
// ===========================================================================
test('Cluster 5.6 [b2a5efc/9e5077d]: rAF stall/blur/visibility watchdogs, live 3s timeout -> 0ms pack fallback -> live recovery, and memory soft/hard watchdogs transition cleanly', async () => {
    await withMockGeckoRuntime(async ({ childMod, nsTimers, setRssBytes }) => {
        const child = new childMod.CamInjChild();
        const realm = createMockBrowserRealm();
        const realDateNow = Date.now;
        let fakeWallNow = 100_000;
        Date.now = () => fakeWallNow;

        try {
            child._xrayWin = realm.xrayWin;
            child._pageWin = realm.pageWin;
            child._installed = true;
            child._cfg.realProbe = false;

            // Preload pack idle + 3 actions in live mode so pack fallback is 0ms ready
            await child._applyPackPayload({
                config: { mode: 'live', liveCapture: 'daemon', width: 1280, height: 720, fps: 30 },
                idle: [FAKE_JPEG_B64, FAKE_PNG_B64],
                actions: {
                    blink: [FAKE_JPEG_B64],
                    nod: [FAKE_PNG_B64],
                    turn: [FAKE_WEBP_B64],
                },
            });

            const stream = await child._handleGetUserMedia({ video: { width: 1280, height: 720, frameRate: 30 } });
            assert.equal(child._timing.pacing, 'raf');

            // 1) Push live frame seq=1 -> decodes into staging canvas, closes transient ImageBitmap immediately (inFlight === 0), mode === 'live'
            child.receiveMessage({
                name: 'CamInj:LiveFrame',
                data: { seq: 1, bytes: new Uint8Array(FAKE_JPEG_BYTES), activeActorsSize: 1, subscribedActorsSize: 1 },
            });
            await new Promise((r) => setTimeout(r, 15));
            assert.equal(child._liveFramesDecoded, 1);
            assert.equal(child._getLiveBmpInFlight(), 0, 'transient live ImageBitmap must be closed immediately after staging copy');
            assert.equal(child._effectiveMode, 'live');
            assert.equal(child._paintCurrentFrame(false), true);

            // 2) Stall live stream > 3000ms -> _evaluateLiveState switches to live-fallback and _paintCurrentFrame paints pack idle frame with 0 black skips
            const skipsBeforeFallback = child._paintSkips;
            fakeWallNow += 3200;
            realm.advanceClock(3200);
            assert.equal(child._paintCurrentFrame(false), true);
            assert.equal(child._effectiveMode, 'live-fallback');
            assert.match(String(child._liveFallbackReason || ''), /live_frame_timeout_3000ms/);
            assert.equal(child._paintSkips, skipsBeforeFallback, 'live->pack fallback must paint preloaded idle frame with 0 black fallback frames');

            // 3) Resume live frame seq=2 -> seamlessly recovers to effectiveMode === 'live'
            child.receiveMessage({
                name: 'CamInj:LiveFrame',
                data: { seq: 2, bytes: new Uint8Array(FAKE_JPEG_BYTES) },
            });
            await new Promise((r) => setTimeout(r, 15));
            assert.equal(child._effectiveMode, 'live');
            assert.equal(child._liveFallbackReason, null);

            // 4) rAF stall (>400ms with document.hidden === false) -> nsITimer watchdog switches pacing to 'timeout', then 3 rAFs recover to 'raf'
            fakeWallNow += 550;
            realm.advanceClock(550);
            for (const t of Array.from(nsTimers)) {
                if (t.delay === 250) t.fire();
            }
            assert.equal(child._timing.pacing, 'timeout');
            assert.equal(child._lastPacingSwitch?.reason, 'watchdog_stall');

            // Fire scheduled draw nsITimer while in timeout pacing -> keeps painting frames
            const framesBeforeTimeoutTick = child._framesDrawn;
            for (const t of Array.from(nsTimers)) {
                if (t.delay < 250) t.fire();
            }
            assert.ok(child._framesDrawn >= framesBeforeTimeoutTick + 1);

            // 3 consecutive healthy rAF probes recover pacing back to 'raf'
            for (let step = 0; step < 3; step += 1) {
                fakeWallNow += 16;
                realm.advanceClock(16);
                realm.flushRaf();
            }
            assert.equal(child._timing.pacing, 'raf');
            assert.equal(child._lastPacingSwitch?.reason, 'raf_recovered');

            // visibilitychange hidden=true -> timeout, hidden=false -> raf
            realm.doc.hidden = true;
            realm.doc.dispatchEvent('visibilitychange');
            assert.equal(child._timing.pacing, 'timeout');
            assert.equal(child._lastPacingSwitch?.reason, 'hidden');
            realm.doc.hidden = false;
            realm.doc.dispatchEvent('visibilitychange');
            assert.equal(child._timing.pacing, 'raf');

            // 5) Memory soft watchdog -> evicts inactive decoded actions while protecting active _curAction, throttles to 15fps, then recovers
            await child._ensureActionDecoded('blink');
            await child._ensureActionDecoded('nod');
            child._curAction = 'nod';
            child._actionUntil = fakeWallNow + 5000;
            assert.equal(child._actionBitmaps.has('blink'), true);
            assert.equal(child._actionBitmaps.has('nod'), true);

            setRssBytes(1700 * 1024 * 1024); // > 1536 MiB soft threshold
            fakeWallNow += 5000;
            const softState = child._checkMemoryWatchdog(fakeWallNow, { forceRss: true });
            assert.equal(softState.level, 'soft');
            assert.equal(softState.liveFpsCap, 15);
            assert.equal(child._actionBitmaps.has('blink'), false, 'inactive action cache must be evicted on soft memory pressure');
            assert.equal(child._actionBitmaps.has('nod'), true, 'currently playing action must be protected during soft eviction');

            // Drop RSS below 1280 MiB recovery threshold -> returns to 'normal'
            setRssBytes(900 * 1024 * 1024);
            fakeWallNow += 5000;
            const recoveredState = child._checkMemoryWatchdog(fakeWallNow, { forceRss: true });
            assert.equal(recoveredState.level, 'normal');
            assert.equal(recoveredState.liveFpsCap, null);

            // 6) Memory hard watchdog (> 3072 MiB) -> trips live-fallback, degrades output resolution to <= 640x360, releases all caches
            setRssBytes(3400 * 1024 * 1024);
            fakeWallNow += 5000;
            const hardState = child._checkMemoryWatchdog(fakeWallNow, { forceRss: true });
            assert.equal(hardState.level, 'hard');
            assert.equal(hardState.tripped, true);
            assert.equal(child._effectiveMode, 'live-fallback');
            assert.ok(child._outWidth <= 640 && child._outHeight <= 360, `expected <=640x360, got ${child._outWidth}x${child._outHeight}`);
            assert.equal(child._actionBitmaps.size, 0);
            assert.equal(child._idleBitmaps.length, 0);

            stream.getTracks().forEach((t) => t.stop());
        } finally {
            Date.now = realDateNow;
            child.didDestroy();
            realm.clearAllTimers();
        }
        assert.equal(realm.getOpenBitmaps(), 0);
        assert.equal(realm.countActiveListeners(), 0);
    });
});

// ===========================================================================
// Suite 7: v1.0.65 (b2a5efc), v1.0.62 (826b446) & v1.0.56 (7baa667) —
// 20-Actor Concurrent Teardown Zero-Leak Storm, :29291 Sticky lb.ini & Rapid Gestures
// ===========================================================================
test('Cluster 5.7 [b2a5efc/826b446/7baa667]: 20-actor concurrent teardown leaks 0 timers/bitmaps/shadow tracks, lb.ini enforces :29291 balance=source without duplicate plugins, and sub-second gestures never drop', async () => {
    const tmpDir = makeSubTempDir('c5-7-teardown-lb');
    try {
        const countNodeTimers = () =>
            (typeof process._getActiveHandles === 'function' ? process._getActiveHandles() : []).filter((h) => {
                const name = h?.constructor?.name || '';
                return name === 'Timeout' || name === 'Immediate';
            }).length;

        const baselineNodeTimers = countNodeTimers();
        const facecamDir = path.join(tmpDir, 'prof-storm');
        fs.mkdirSync(facecamDir, { recursive: true });
        fs.writeFileSync(
            path.join(facecamDir, 'config.json'),
            JSON.stringify({ mode: 'pack', width: 1280, height: 720, fps: 30 }),
            'utf8'
        );
        fs.writeFileSync(path.join(facecamDir, 'idle.json'), JSON.stringify([FAKE_JPEG_B64, FAKE_PNG_B64]), 'utf8');
        fs.writeFileSync(
            path.join(facecamDir, 'actions.json'),
            JSON.stringify({ blink: [FAKE_JPEG_B64], nod: [FAKE_PNG_B64], mouth: [FAKE_WEBP_B64], turn: [FAKE_JPEG_B64] }),
            'utf8'
        );
        fs.writeFileSync(path.join(facecamDir, 'action'), '', 'utf8');

        await withMockGeckoRuntime(async ({ bootMod, childMod, nsTimers, observers }) => {
            const actors = [];
            for (let i = 0; i < 20; i += 1) {
                const parent = new bootMod.CamInjParent();
                const child = new childMod.CamInjChild();
                const realm = createMockBrowserRealm({ enableShadowNativeCamera: true });
                parent._partner = child;
                child._parent = parent;
                parent.actorCreated();

                child._xrayWin = realm.xrayWin;
                child._pageWin = realm.pageWin;
                child._installed = true;
                const initData = parent.receiveMessage({ name: 'CamInj:GetInit' });
                await child._applyPackPayload(initData);

                const stream = await child._handleGetUserMedia({ video: { width: 1280, height: 720, frameRate: 30 }, audio: true });
                assert.equal(realm.getActiveShadowTracks(), 1, `actor ${i} must bind active shadow hardware stream`);
                assert.equal(child._liveSubscribed, true);
                actors.push({ parent, child, realm, stream });
            }

            // Sub-second rapid gesture burst (5 writes in the same mtime second) -> monotonic seq 1..5, zero dropped actions!
            const rapidGestures = ['blink', 'nod', 'mouth', 'turn', 'reset'];
            const fixedMtime = new Date(Math.floor(Date.now() / 1000) * 1000);
            for (let gIdx = 0; gIdx < rapidGestures.length; gIdx += 1) {
                const actName = rapidGestures[gIdx];
                const wRes = writeFacecamAction('prof-storm', actName, 900, { facecamRoot: tmpDir });
                assert.equal(wRes.ok, true);
                // Force identical mtime across consecutive writes to prove contentChanged detection works within a 1s mtime window
                fs.utimesSync(wRes.path, fixedMtime, fixedMtime);

                // Fire parent's repeating poll timer
                for (const t of Array.from(nsTimers)) {
                    if (t.type === 1) t.fire();
                }

                const ackDoc = JSON.parse(fs.readFileSync(path.join(facecamDir, 'action-ack.json'), 'utf8'));
                assert.equal(ackDoc.seq, gIdx + 1, `rapid gesture #${gIdx + 1} (${actName}) must increment seq without dropping`);
                assert.equal(ackDoc.action, actName);
                assert.equal(ackDoc.ok, true);
            }

            // Tear down first 10 actors via MediaStreamTrack.stop() (must release shadow hardware camera & unsubscribe live)
            for (let i = 0; i < 10; i += 1) {
                const { stream, child, realm } = actors[i];
                stream.getTracks().forEach((t) => t.stop());
                assert.equal(realm.getActiveShadowTracks(), 0, `track.stop() on actor ${i} must release shadow hardware track`);
                assert.equal(child._liveSubscribed, false, `track.stop() on actor ${i} must unsubscribe live stream`);
            }

            // Tear down all 20 actors concurrently while action decodes are triggered
            for (const item of actors) {
                void item.child._ensureActionDecoded('turn');
                item.child.didDestroy();
                item.parent.didDestroy();
                item.realm.clearAllTimers();
            }
            // Allow one macrotask turn so in-flight async _decodeFrames microtasks observe _destroyed and close newly resolved bitmaps
            await new Promise((r) => setImmediate(r));

            // Trigger xpcom-shutdown to release parent pollTimer & live stream timers
            observers.get('xpcom-shutdown')?.forEach((obs) => obs.observe(null, 'xpcom-shutdown', null));

            assert.equal(nsTimers.size, 0, `expected 0 active nsITimers after teardown, got ${nsTimers.size}`);
            for (let i = 0; i < actors.length; i += 1) {
                const { child, realm } = actors[i];
                assert.equal(child._drawTimer, null);
                assert.equal(child._watchdogTimer, null);
                assert.equal(child._drawRafId, null);
                assert.equal(child._rafProbeId, null);
                assert.equal(realm.getActiveShadowTracks(), 0, `actor ${i} leaked shadow hardware track`);
                assert.equal(realm.getOpenBitmaps(), 0, `actor ${i} leaked open ImageBitmap`);
                assert.equal(realm.countActiveListeners(), 0, `actor ${i} leaked window/document listeners`);
            }
        }, { facecamDir });

        const afterNodeTimers = countNodeTimers();
        assert.ok(
            afterNodeTimers <= baselineNodeTimers,
            `Node active Timeout/Immediate handles grew from ${baselineNodeTimers} to ${afterNodeTimers}`
        );

        // Verify camera/configs/netd/lb.ini dual-pool (:29290 leastconn vs :29291 source sticky) & engine.c INI parser safety
        const lbRaw = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'configs', 'netd', 'lb.ini'), 'utf8');
        const activeLines = lbRaw
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter((l) => l.length > 0 && !l.startsWith('#') && !l.startsWith(';'));

        for (const line of activeLines) {
            assert.equal(/\s+#/.test(line), false, `lb.ini line contains 'whitespace + #' truncation trap: ${line}`);
            assert.equal(line.includes('->pool.'), false, `lb.ini must use '->pool:<name>' colon syntax, never '->pool.': ${line}`);
        }

        const routerLines = activeLines.filter((l) => l.startsWith('plugin=router|'));
        const fwdLines = activeLines.filter((l) => l.startsWith('plugin=fwd_local|'));
        assert.equal(routerLines.length, 1, `lb.ini must declare exactly 1 plugin=router instance, got ${routerLines.length}`);
        assert.equal(fwdLines.length, 1, `lb.ini must declare exactly 1 plugin=fwd_local instance (no EADDRINUSE double-bind), got ${fwdLines.length}`);

        const routerSpec = routerLines[0];
        assert.match(routerSpec, /rules=lport:29290->pool:stream,lport:29291->pool:frame/);
        assert.match(routerSpec, /pool\.stream\.balance=leastconn/);
        assert.match(routerSpec, /pool\.frame\.balance=source/);
        for (const host of ['192.168.3.10:8089', '192.168.3.11:8089', '192.168.3.12:8089', '192.168.3.13:8089']) {
            assert.ok(routerSpec.includes(host), `lb.ini router spec missing GB10 node ${host}`);
        }
        assert.match(fwdLines[0], /listen=0\.0\.0\.0:29290,0\.0\.0\.0:29291/);

        // Unified 1280x720@30 resolution & CameraSource.tsx no-mediaDevices serial pullLoop + 3s watchdog + teardown contract
        assert.equal(INJECT_DEFAULTS.width, 1280);
        assert.equal(INJECT_DEFAULTS.height, 720);
        assert.equal(INJECT_DEFAULTS.fps, 30);

        const camUiSrc = fs.readFileSync(
            path.join(REPO_ROOT, 'fingerprint', 'desktop', 'src', 'components', 'CameraSource.tsx'),
            'utf8'
        );
        assert.ok(camUiSrc.includes(':29291/frame.jpg'), 'CameraSource.tsx must pull preview frames from sticky :29291 pool');
        assert.ok(camUiSrc.includes('const MAX_W = 1280;') && camUiSrc.includes('const MAX_H = 720;'));
        assert.ok(!camUiSrc.includes('navigator.mediaDevices.getUserMedia'), 'CameraSource.tsx preview must not depend on navigator.mediaDevices');
        assert.ok(camUiSrc.includes('staleMs >= 3000'), 'CameraSource.tsx must surface 3s frame stall watchdog');
        assert.ok(camUiSrc.includes('bmp.close()'), 'CameraSource.tsx must close ImageBitmap in finally');
        assert.ok(camUiSrc.includes('activeController.abort()'), 'CameraSource.tsx cleanup must abort in-flight fetch');
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
