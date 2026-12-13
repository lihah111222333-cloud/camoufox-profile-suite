import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------------------
// 0. Strict Environment & State Isolation BEFORE importing production modules
// ---------------------------------------------------------------------------
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const SAVED_ENV_KEYS = [
    'NODE_ENV',
    'PING0_GATE',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_STORAGE_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'CAMOUFOX_CANVAS_NOISE',
    'CAMOUFOX_EXECUTABLE_PATH',
    'CAMOUFOX_HEADLESS'
];
const ORIGINAL_ENV = new Map(
    SAVED_ENV_KEYS.map((k) => [k, Object.hasOwn(process.env, k) ? process.env[k] : undefined])
);

function restoreEnvKey(key, val) {
    if (val === undefined) {
        delete process.env[key];
    } else {
        process.env[key] = val;
    }
}

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-canvas-chaos-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
const stubBinDir = path.join(tmpRoot, 'stub-camoufox-bin');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(stubBinDir, { recursive: true, mode: 0o700 });

const stubCamoufoxExe = path.join(stubBinDir, process.platform === 'win32' ? 'camoufox.exe' : 'camoufox');
fs.writeFileSync(stubCamoufoxExe, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
fs.writeFileSync(
    path.join(stubBinDir, 'version.json'),
    JSON.stringify({ version: '135.0.1', build: 'chaos-stub' }) + '\n',
    { mode: 0o600 }
);

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
delete process.env.CAMOUFOX_CANVAS_NOISE;
delete process.env.CAMOUFOX_HEADLESS;

const { getStateDirectory, getDefaultProfilesDirectory } = await import('../src/utils/state-paths.js');
function assertInsideTmpRoot(label, targetPath) {
    const rel = path.relative(tmpRoot, fs.realpathSync(targetPath));
    assert.ok(
        rel && !rel.startsWith('..') && !path.isAbsolute(rel),
        `${label} (${targetPath}) must remain strictly inside isolated tmpRoot (${tmpRoot})`
    );
}
assertInsideTmpRoot('resolvedStateDir', getStateDirectory());
assertInsideTmpRoot('resolvedStorageDir', getDefaultProfilesDirectory());
assertInsideTmpRoot(
    'resolvedProfilesDir',
    getDefaultProfilesDirectory({ ...process.env, CAMOUFOX_STORAGE_DIR: '' })
);

const {
    DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS,
    applyDeterministicCanvasNoisePrefs,
    resolveDefaultCanvasNoise,
    buildCoherentLaunchSpec
} = await import('../src/camoufox/launch-profile-builder.js');

const {
    USABLE_DEVICE_PRESET_CATALOG,
    EXPERIMENTAL_UNSUPPORTED_PRESETS,
    resolveDeterministicDeviceProfile
} = await import('../src/camoufox/device-presets.js');

const {
    CAMOUFOX_COHERENCE_CONSTANTS,
    collectBrowserFingerprint,
    evaluatePlatformCoherence,
    auditProfileCoherence
} = await import('../src/camoufox/coherence-auditor.js');

const clientMod = await import('../src/camoufox/client.js');
const client = clientMod.default;

const serverMod = await import('../desktop/server.mjs');
const { __serverTestHooks: hooks } = serverMod;

test.after(async () => {
    try {
        await client.stopAllActiveProfiles('canvas-chaos-cleanup');
    } catch {}
    try {
        await client.closeSharedBrowser();
    } catch {}
    try {
        client.setCamoufoxModule(null);
    } catch {}
    try {
        hooks.flushPendingStateSync();
    } catch {}
    for (const [k, v] of ORIGINAL_ENV.entries()) {
        restoreEnvKey(k, v);
    }
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {}
});

// ---------------------------------------------------------------------------
// Seeded Deterministic PRNG & Synthetic Telemetry / Browser Realm Helpers
// ---------------------------------------------------------------------------
const RAW_CHAOS_SEED = Number.parseInt(String(process.env.CHAOS_SEED || '20261213'), 10);
const CHAOS_SEED = Number.isFinite(RAW_CHAOS_SEED) ? (RAW_CHAOS_SEED >>> 0) || 1 : 20261213;

function createRng(seed) {
    let a = (Number(seed) >>> 0) || 0x9e3779b9;
    const next = () => {
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    return {
        next,
        int(min, max) {
            return min + Math.floor(next() * (max - min + 1));
        },
        bool(prob = 0.5) {
            return next() < prob;
        },
        pick(arr) {
            return arr[Math.floor(next() * arr.length)];
        },
        shuffle(arr) {
            const copy = [...arr];
            for (let i = copy.length - 1; i > 0; i--) {
                const j = Math.floor(next() * (i + 1));
                [copy[i], copy[j]] = [copy[j], copy[i]];
            }
            return copy;
        }
    };
}

function hexToFloat64(hexStr) {
    const clean = String(hexStr).replace(/^0x/i, '').padStart(16, '0');
    const buf = new ArrayBuffer(8);
    const view = new DataView(buf);
    view.setUint32(0, Number.parseInt(clean.slice(0, 8), 16) >>> 0, false);
    view.setUint32(4, Number.parseInt(clean.slice(8, 16), 16) >>> 0, false);
    return view.getFloat64(0, false);
}

function buildOsMathPrecision(targetOs) {
    const sigs = CAMOUFOX_COHERENCE_CONSTANTS.mathPrecisionSignatures;
    const mathObj = { hex: {} };
    const workerMath = {};
    for (const [key, perOs] of Object.entries(sigs)) {
        const hex = perOs[targetOs][0];
        const numVal = hexToFloat64(hex);
        mathObj[key] = numVal;
        mathObj.hex[key] = hex;
        workerMath[key] = numVal;
    }
    return { mathObj, workerMath };
}

function makeCleanTelemetryFixture(targetOs, presetId, seedLabel) {
    const osName = targetOs === 'mac' ? 'macos' : targetOs === 'win' ? 'windows' : 'linux';
    const resolved = resolveDeterministicDeviceProfile(seedLabel, {
        os: osName,
        presetId,
        language: 'en-US',
        timeZone: 'America/New_York'
    });
    const telemetry = structuredClone(resolved.telemetry);
    telemetry.navigator.appVersion =
        targetOs === 'mac'
            ? '5.0 (Macintosh)'
            : targetOs === 'win'
              ? '5.0 (Windows)'
              : '5.0 (X11)';
    telemetry.iframeParity.appVersion = telemetry.navigator.appVersion;

    const { mathObj, workerMath } = buildOsMathPrecision(targetOs);
    telemetry.mathPrecision = mathObj;
    telemetry.worker.math = workerMath;

    telemetry.canvas2d.deterministicReadback = true;
    telemetry.webgl.readPixelsDeterministic = true;
    telemetry.webgl.readPixelsMatchesClearColor = true;
    telemetry.screen.scrollbarWidth = targetOs === 'win' ? 17 : 0;
    telemetry.stackAndMediaHygiene = {
        isSecureContext: true,
        hasAtSignFormat: true,
        leakedStackMarkers: [],
        enumerateDevicesNative: true,
        unpermittedLabelsLeaked: false,
        mediaDevices: {
            isSecureContext: true,
            available: true,
            enumerateDevicesNative: true,
            unpermittedLabelsLeaked: false
        }
    };
    telemetry.geckoApiSurface = {
        hasDeviceMemory: false,
        hasGetBattery: false,
        hasBluetooth: false,
        hasUsb: false,
        hasSerial: false,
        hasHid: false,
        hasOpenDatabase: false,
        hasMozInnerScreenX: true,
        performanceNowMonotonic: true
    };
    return telemetry;
}

function createMockCamoufoxHarness() {
    const launches = [];
    const contexts = [];
    const makePage = () => {
        let closed = false;
        return {
            isClosed: () => closed,
            close: async () => {
                closed = true;
            },
            goto: async () => null
        };
    };
    const makeContext = (browser, contextOpts = {}) => {
        contexts.push(structuredClone(contextOpts));
        const pages = [makePage()];
        const closeListeners = [];
        return {
            pages: () => pages,
            newPage: async () => {
                const p = makePage();
                pages.push(p);
                return p;
            },
            route: async () => {},
            addInitScript: async () => {},
            storageState: async () => ({ cookies: [], origins: [] }),
            on: (ev, fn) => {
                if (ev === 'close') closeListeners.push(fn);
            },
            close: async () => {
                for (const fn of closeListeners) fn();
            }
        };
    };
    const AsyncCamoufox = async (launchOpts = {}) => {
        launches.push(structuredClone(launchOpts));
        let connected = true;
        const disconnectListeners = [];
        const browser = {
            isConnected: () => connected,
            newContext: async (opts = {}) => makeContext(browser, opts),
            contexts: () => [],
            on: (ev, fn) => {
                if (ev === 'disconnected') disconnectListeners.push(fn);
            },
            close: async () => {
                connected = false;
                for (const fn of disconnectListeners) fn();
            }
        };
        return browser;
    };
    const AsyncNewContext = async (browser, contextOpts = {}) => makeContext(browser, contextOpts);
    client.setCamoufoxModule({ AsyncCamoufox, AsyncNewContext });
    return { launches, contexts };
}

/**
 * Build a sandboxed synthetic browser Page whose `.evaluate(fn)` executes the real
 * `collectBrowserFingerprint` callback inside an isolated `node:vm` browser realm.
 */
function createSyntheticBrowserRealmPage({
    isSecureContext = true,
    omitIsSecureContext = false,
    canvasDataUrls = ['data:image/png;base64,QUJDRA==', 'data:image/png;base64,QUJDRA=='],
    canvasPixelByte = 128,
    webglReads = [
        new Uint8Array([51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255]),
        new Uint8Array([51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255])
    ],
    webglReadThrows = false,
    mediaDevicesEnabled = undefined,
    permissionState = 'prompt',
    enumeratedDevices = [
        { kind: 'audioinput', label: '', deviceId: 'd1', groupId: 'g1' },
        { kind: 'videoinput', label: '', deviceId: 'd2', groupId: 'g2' }
    ],
    enumerateThrows = false,
    stackString = 'probe@https://coherence-audit.invalid/probe:1:1\n'
} = {}) {
    const effectiveMediaDevices =
        mediaDevicesEnabled !== undefined ? mediaDevicesEnabled : isSecureContext === true;

    const nativeFunctionSources = new WeakMap();
    const markNative = (fn, name, length = 0) => {
        Object.defineProperty(fn, 'name', { value: name, configurable: true });
        Object.defineProperty(fn, 'length', { value: length, configurable: true });
        nativeFunctionSources.set(fn, `function ${name}() {\n    [native code]\n}`);
        return fn;
    };

    return {
        async evaluate(pageFn, ...args) {
            let toDataUrlCallIdx = 0;
            let readPixelsCallIdx = 0;

            const sandbox = {
                console,
                setTimeout,
                clearTimeout,
                Promise,
                ArrayBuffer,
                DataView,
                Uint8Array,
                Int32Array,
                Float32Array,
                Math,
                Date,
                Intl,
                JSON,
                atob: (b64) => Buffer.from(b64, 'base64').toString('binary')
            };

            const ctx = vm.createContext(sandbox);
            // Bootstrap clean native-like WebIDL prototypes inside the VM realm
            const bootstrap = vm.runInContext(
                `(function bootstrapRealm(cfg) {
                    const nativeSources = new WeakMap();
                    const origToString = Function.prototype.toString;
                    const patchedToString = function toString() {
                        if (nativeSources.has(this)) return nativeSources.get(this);
                        return origToString.call(this);
                    };
                    nativeSources.set(patchedToString, 'function toString() {\\n    [native code]\\n}');
                    Object.defineProperty(patchedToString, 'name', { value: 'toString', configurable: true });
                    Object.defineProperty(patchedToString, 'length', { value: 0, configurable: true });
                    Object.defineProperty(Function.prototype, 'toString', {
                        value: patchedToString,
                        writable: true,
                        configurable: true
                    });

                    function defNativeMethod(proto, name, len, impl) {
                        const fn = function (...a) { return impl.apply(this, a); };
                        delete fn.prototype;
                        Object.defineProperty(fn, 'name', { value: name, configurable: true });
                        Object.defineProperty(fn, 'length', { value: len, configurable: true });
                        nativeSources.set(fn, 'function ' + name + '() {\\n    [native code]\\n}');
                        Object.defineProperty(proto, name, {
                            value: fn,
                            writable: true,
                            enumerable: true,
                            configurable: true
                        });
                        return fn;
                    }

                    function Navigator() {}
                    const navInstance = Object.create(Navigator.prototype);
                    const navValues = {
                        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0',
                        appVersion: '5.0 (Windows)',
                        platform: 'Win32',
                        vendor: '',
                        oscpu: 'Windows NT 10.0; Win64; x64',
                        hardwareConcurrency: 16,
                        maxTouchPoints: 0,
                        languages: ['en-US', 'en'],
                        language: 'en-US',
                        webdriver: false,
                        buildID: '20181001000000',
                        pdfViewerEnabled: true,
                        cookieEnabled: true
                    };
                    for (const [prop, val] of Object.entries(navValues)) {
                        const getter = {
                            ['get ' + prop]() {
                                if (!(this instanceof Navigator)) {
                                    throw new TypeError("'get " + prop + "' called on an object that does not implement interface Navigator.");
                                }
                                return val;
                            }
                        }['get ' + prop];
                        nativeSources.set(getter, 'function get ' + prop + '() {\\n    [native code]\\n}');
                        Object.defineProperty(Navigator.prototype, prop, {
                            get: getter,
                            set: undefined,
                            enumerable: true,
                            configurable: true
                        });
                    }

                    if (cfg.effectiveMediaDevices) {
                        function MediaDevices() {}
                        defNativeMethod(MediaDevices.prototype, 'enumerateDevices', 0, async function () {
                            if (cfg.enumerateThrows) throw new Error('NotAllowedError');
                            return cfg.enumeratedDevices;
                        });
                        const md = Object.create(MediaDevices.prototype);
                        Object.defineProperty(Navigator.prototype, 'mediaDevices', {
                            get: Object.getOwnPropertyDescriptor({ get mediaDevices() { return md; } }, 'mediaDevices').get,
                            enumerable: true,
                            configurable: true
                        });
                        globalThis.MediaDevices = MediaDevices;
                    }

                    const permissionsObj = {
                        query: async () => ({ state: cfg.permissionState })
                    };
                    Object.defineProperty(Navigator.prototype, 'permissions', {
                        value: permissionsObj,
                        enumerable: true,
                        configurable: true
                    });

                    function Performance() {}
                    let nowTick = 100.25;
                    defNativeMethod(Performance.prototype, 'now', 0, function () {
                        nowTick += 0.125;
                        return nowTick;
                    });
                    const perfInstance = Object.create(Performance.prototype);

                    function WebGLRenderingContext() {}
                    const GL_CONSTS = {
                        VENDOR: 0x1F00,
                        RENDERER: 0x1F01,
                        VERSION: 0x1F02,
                        SHADING_LANGUAGE_VERSION: 0x8B8C,
                        MAX_VIEWPORT_DIMS: 0x0D3A,
                        ALIASED_LINE_WIDTH_RANGE: 0x846E,
                        MAX_TEXTURE_SIZE: 0x0D33,
                        MAX_CUBE_MAP_TEXTURE_SIZE: 0x851C,
                        MAX_RENDERBUFFER_SIZE: 0x84E8,
                        MAX_VERTEX_ATTRIBS: 0x8869,
                        COLOR_BUFFER_BIT: 0x4000,
                        RGBA: 0x1908,
                        UNSIGNED_BYTE: 0x1401,
                        UNMASKED_VENDOR_WEBGL: 0x9245,
                        UNMASKED_RENDERER_WEBGL: 0x9246
                    };
                    Object.assign(WebGLRenderingContext.prototype, GL_CONSTS);
                    defNativeMethod(WebGLRenderingContext.prototype, 'getParameter', 1, function (pname) {
                        switch (pname) {
                            case GL_CONSTS.VENDOR: return 'Mozilla';
                            case GL_CONSTS.RENDERER: return 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0), or similar';
                            case GL_CONSTS.VERSION: return 'WebGL 1.0';
                            case GL_CONSTS.SHADING_LANGUAGE_VERSION: return 'WebGL GLSL ES 1.0';
                            case GL_CONSTS.UNMASKED_VENDOR_WEBGL: return 'Google Inc. (NVIDIA)';
                            case GL_CONSTS.UNMASKED_RENDERER_WEBGL: return 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)';
                            case GL_CONSTS.MAX_TEXTURE_SIZE: return 16384;
                            case GL_CONSTS.MAX_CUBE_MAP_TEXTURE_SIZE: return 16384;
                            case GL_CONSTS.MAX_RENDERBUFFER_SIZE: return 16384;
                            case GL_CONSTS.MAX_VIEWPORT_DIMS: return new Int32Array([32767, 32767]);
                            case GL_CONSTS.MAX_VERTEX_ATTRIBS: return 16;
                            case GL_CONSTS.ALIASED_LINE_WIDTH_RANGE: return new Float32Array([1, 1]);
                            default: return 0;
                        }
                    });
                    defNativeMethod(WebGLRenderingContext.prototype, 'getExtension', 1, function (name) {
                        if (name === 'WEBGL_debug_renderer_info') {
                            return {
                                UNMASKED_VENDOR_WEBGL: GL_CONSTS.UNMASKED_VENDOR_WEBGL,
                                UNMASKED_RENDERER_WEBGL: GL_CONSTS.UNMASKED_RENDERER_WEBGL
                            };
                        }
                        return null;
                    });
                    defNativeMethod(WebGLRenderingContext.prototype, 'getSupportedExtensions', 0, function () {
                        return ['WEBGL_debug_renderer_info', 'OES_texture_float', 'WEBGL_lose_context'];
                    });
                    defNativeMethod(WebGLRenderingContext.prototype, 'clearColor', 4, function () {});
                    defNativeMethod(WebGLRenderingContext.prototype, 'clear', 1, function () {});
                    defNativeMethod(WebGLRenderingContext.prototype, 'drawArrays', 3, function () {});
                    defNativeMethod(WebGLRenderingContext.prototype, 'readPixels', 7, function (x, y, w, h, fmt, type, outBuf) {
                        return cfg.onReadPixels(outBuf);
                    });

                    function WebGL2RenderingContext() {}
                    defNativeMethod(WebGL2RenderingContext.prototype, 'getParameter', 1, WebGLRenderingContext.prototype.getParameter);

                    class CustomError extends Error {
                        constructor(msg) {
                            super(msg);
                            this.stack = cfg.stackString;
                        }
                    }

                    const screenObj = {
                        width: 1920,
                        height: 1080,
                        availWidth: 1920,
                        availHeight: 1032,
                        colorDepth: 24,
                        pixelDepth: 24
                    };

                    const win = globalThis;
                    win.window = win;
                    win.self = win;
                    if (!cfg.omitIsSecureContext) {
                        win.isSecureContext = cfg.isSecureContext;
                    }
                    win.Navigator = Navigator;
                    win.navigator = navInstance;
                    win.Performance = Performance;
                    win.performance = perfInstance;
                    win.WebGLRenderingContext = WebGLRenderingContext;
                    win.WebGL2RenderingContext = WebGL2RenderingContext;
                    win.Error = CustomError;
                    win.screen = screenObj;
                    win.innerWidth = 1440;
                    win.innerHeight = 814;
                    win.outerWidth = 1440;
                    win.outerHeight = 900;
                    win.devicePixelRatio = 1;
                    win.mozInnerScreenX = 0;
                    win.AudioContext = function AudioContext() {
                        this.sampleRate = 48000;
                        this.state = 'suspended';
                        this.baseLatency = 0.01;
                        this.outputLatency = 0;
                        this.destination = { maxChannelCount: 2, channelCount: 2 };
                        this.close = async () => {};
                    };
                    win.matchMedia = function (q) {
                        const s = String(q);
                        let matches = false;
                        if (s === '(device-width: 1920px)' || s === '(device-height: 1080px)') matches = true;
                        else if (s === '(width: 1440px)' || s === '(height: 814px)') matches = true;
                        else if (s === '(resolution: 1dppx)') matches = true;
                        else if (s === '(orientation: landscape)') matches = true;
                        else if (s === '(min-color: 8)' || s === '(color-gamut: srgb)') matches = true;
                        else if (s === '(pointer: fine)' || s === '(hover: hover)') matches = true;
                        return { matches, media: s };
                    };

                    const bodyChildren = [];
                    const bodyEl = {
                        appendChild(el) {
                            bodyChildren.push(el);
                            el.parentNode = bodyEl;
                            if (el._tag === 'iframe') {
                                el.contentWindow = win;
                            }
                            return el;
                        },
                        removeChild(el) {
                            el.parentNode = null;
                            return el;
                        }
                    };

                    win.document = {
                        body: bodyEl,
                        documentElement: bodyEl,
                        createElement(tag) {
                            const t = String(tag).toLowerCase();
                            if (t === 'div') {
                                return {
                                    _tag: 'div',
                                    style: {},
                                    offsetWidth: 100,
                                    clientWidth: 83,
                                    remove() { this.parentNode = null; }
                                };
                            }
                            if (t === 'iframe' || t === 'object') {
                                return {
                                    _tag: t,
                                    style: {},
                                    setAttribute() {},
                                    remove() { this.parentNode = null; }
                                };
                            }
                            if (t === 'canvas') {
                                return {
                                    _tag: 'canvas',
                                    width: 300,
                                    height: 150,
                                    getContext(kind) {
                                        if (kind === '2d') {
                                            return {
                                                font: '10px sans-serif',
                                                fillRect() {},
                                                createLinearGradient() { return { addColorStop() {} }; },
                                                fillText() {},
                                                beginPath() {},
                                                arc() {},
                                                stroke() {},
                                                measureText(txt) {
                                                    const f = String(this.font || '');
                                                    const hasWin = /Segoe UI|Consolas|Calibri|Cambria|Microsoft YaHei|SimSun/.test(f);
                                                    return { width: hasWin ? 250 : 200 };
                                                },
                                                getImageData(x, y, w, h) {
                                                    const arr = new Uint8Array(w * h * 4);
                                                    arr.fill(cfg.canvasPixelByte);
                                                    return { data: arr };
                                                }
                                            };
                                        }
                                        if (kind === 'webgl' || kind === 'experimental-webgl' || kind === 'webgl2') {
                                            return Object.create(WebGLRenderingContext.prototype);
                                        }
                                        return null;
                                    },
                                    toDataURL() {
                                        return cfg.onToDataURL();
                                    }
                                };
                            }
                            return { _tag: t, style: {}, remove() {} };
                        }
                    };
                })`,
                ctx
            );

            bootstrap({
                isSecureContext,
                omitIsSecureContext,
                effectiveMediaDevices,
                permissionState,
                enumeratedDevices,
                enumerateThrows,
                stackString,
                canvasPixelByte,
                onToDataURL: () => {
                    const val = canvasDataUrls[Math.min(toDataUrlCallIdx, canvasDataUrls.length - 1)];
                    toDataUrlCallIdx += 1;
                    return val;
                },
                onReadPixels: (outBuf) => {
                    if (webglReadThrows) {
                        throw new Error('WebGL readPixels blocked');
                    }
                    const src = webglReads[Math.min(readPixelsCallIdx, webglReads.length - 1)];
                    readPixelsCallIdx += 1;
                    for (let i = 0; i < Math.min(outBuf.length, src.length); i++) {
                        outBuf[i] = src[i];
                    }
                }
            });

            const fnExpr = `(${pageFn.toString()})`;
            const compiled = vm.runInContext(fnExpr, ctx);
            return await compiled(...args);
        }
    };
}

// ===========================================================================
// Suite 1: launch-profile-builder.js Deterministic CanvasRandomization Chaos
// ===========================================================================

test('Suite 1A: DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS freeze contract & mutation resistance', () => {
    assert.equal(Object.isFrozen(DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS), true);
    assert.deepEqual(
        { ...DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS },
        {
            'privacy.fingerprintingProtection': true,
            'privacy.fingerprintingProtection.overrides': '-AllTargets,+CanvasRandomization'
        }
    );

    assert.throws(() => {
        DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS['privacy.fingerprintingProtection'] = false;
    }, TypeError);
    assert.throws(() => {
        DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS['privacy.fingerprintingProtection.overrides'] = '+AllTargets';
    }, TypeError);
    assert.throws(() => {
        DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS.injectedKey = 123;
    }, TypeError);
    assert.throws(() => {
        delete DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS['privacy.fingerprintingProtection'];
    }, TypeError);

    assert.equal(DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS['privacy.fingerprintingProtection'], true);
    assert.equal(
        DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS['privacy.fingerprintingProtection.overrides'],
        '-AllTargets,+CanvasRandomization'
    );
});

test('Suite 1B: applyDeterministicCanvasNoisePrefs chaos over invalid canvas_noise types, frozen/null-proto/polluted prefs & idempotency', () => {
    // 1. Strict enable vs disable/invalid type matrix:
    // Only true (or explicit canonical noise mode) may enable FPP/+CanvasRandomization;
    // false, undefined, null, and invalid types (0, 1, "false", {}, NaN, [], "real", "off", "0") must NOT falsely enable FPP!
    const mustDisableValues = [
        false,
        undefined,
        null,
        0,
        -0,
        1,
        NaN,
        Infinity,
        -Infinity,
        'false',
        'FALSE',
        ' false ',
        'real',
        'off',
        '0',
        '',
        '   ',
        {},
        { canvas_noise: false },
        [],
        [false]
    ];

    for (const val of mustDisableValues) {
        const res = applyDeterministicCanvasNoisePrefs({ 'custom.pref': 42 }, val);
        assert.equal(
            Object.hasOwn(res, 'privacy.fingerprintingProtection'),
            false,
            `applyDeterministicCanvasNoisePrefs must NOT inject FPP for invalid/disabled value: ${
                typeof val === 'object' ? JSON.stringify(val) : String(val)
            } (${typeof val})`
        );
        assert.equal(
            Object.hasOwn(res, 'privacy.fingerprintingProtection.overrides'),
            false,
            `applyDeterministicCanvasNoisePrefs must NOT inject FPP overrides for: ${
                typeof val === 'object' ? JSON.stringify(val) : String(val)
            } (${typeof val})`
        );
        assert.equal(res['custom.pref'], 42);
    }

    // 2. Non-plain prefs inputs (null, undefined, primitives, Array) must normalize cleanly to plain object without array index pollution
    for (const badPrefs of [null, undefined, 0, 1, NaN, 'str', true, false, ['bad0', 'bad1']]) {
        const offOut = applyDeterministicCanvasNoisePrefs(badPrefs, false);
        assert.deepEqual(offOut, {}, `Expected empty object for non-plain prefs=${JSON.stringify(badPrefs)}`);
        const onOut = applyDeterministicCanvasNoisePrefs(badPrefs, true);
        assert.deepEqual(onOut, {
            'privacy.fingerprintingProtection': true,
            'privacy.fingerprintingProtection.overrides': '-AllTargets,+CanvasRandomization'
        });
    }

    // 3. Frozen, sealed, null-prototype, and prototype-polluted input objects
    const frozenPrefs = Object.freeze({ 'webgl.force-enabled': true });
    const fromFrozen = applyDeterministicCanvasNoisePrefs(frozenPrefs, true);
    assert.notEqual(fromFrozen, frozenPrefs);
    assert.equal(Object.isFrozen(fromFrozen), false);
    assert.equal(fromFrozen['webgl.force-enabled'], true);
    assert.equal(fromFrozen['privacy.fingerprintingProtection'], true);
    assert.equal(fromFrozen['privacy.fingerprintingProtection.overrides'], '-AllTargets,+CanvasRandomization');
    assert.equal(Object.hasOwn(frozenPrefs, 'privacy.fingerprintingProtection'), false);

    const nullProtoPrefs = Object.create(null);
    nullProtoPrefs['dom.webgpu.enabled'] = false;
    const fromNullProto = applyDeterministicCanvasNoisePrefs(nullProtoPrefs, true);
    assert.equal(fromNullProto['dom.webgpu.enabled'], false);
    assert.equal(fromNullProto['privacy.fingerprintingProtection'], true);
    assert.equal(fromNullProto['privacy.fingerprintingProtection.overrides'], '-AllTargets,+CanvasRandomization');

    // Prototype chain carrying poisoned false/empty overrides must NOT suppress own-property injection
    const poisonedProto = {
        'privacy.fingerprintingProtection': false,
        'privacy.fingerprintingProtection.overrides': '-AllTargets'
    };
    const inheritedPrefs = Object.create(poisonedProto);
    inheritedPrefs['layout.css.devPixelsPerPx'] = 2;
    const fromInherited = applyDeterministicCanvasNoisePrefs(inheritedPrefs, true);
    assert.equal(fromInherited['layout.css.devPixelsPerPx'], 2);
    assert.equal(fromInherited['privacy.fingerprintingProtection'], true);
    assert.equal(fromInherited['privacy.fingerprintingProtection.overrides'], '-AllTargets,+CanvasRandomization');

    // JSON-parsed __proto__ payload must not pollute Object.prototype
    const jsonProtoPayload = JSON.parse('{"__proto__":{"pollutedCanvasFlag":true},"safe.key":"ok"}');
    const fromJsonProto = applyDeterministicCanvasNoisePrefs(jsonProtoPayload, true);
    assert.equal(({}).pollutedCanvasFlag, undefined, 'Object.prototype must never be polluted');
    assert.equal(fromJsonProto['safe.key'], 'ok');
    assert.equal(fromJsonProto['privacy.fingerprintingProtection'], true);

    // 4. 50-step idempotency & immutability
    let accOn = { 'network.cookie.cookieBehavior': 5 };
    const snapBefore = structuredClone(accOn);
    for (let i = 0; i < 50; i++) {
        const next = applyDeterministicCanvasNoisePrefs(accOn, true);
        assert.notEqual(next, accOn);
        accOn = next;
    }
    assert.deepEqual(snapBefore, { 'network.cookie.cookieBehavior': 5 });
    assert.deepEqual(accOn, {
        'network.cookie.cookieBehavior': 5,
        'privacy.fingerprintingProtection': true,
        'privacy.fingerprintingProtection.overrides': '-AllTargets,+CanvasRandomization'
    });
});

test('Suite 1C: Explicit caller override precedence protection for FPP & FPP.overrides', () => {
    // 1. Explicit privacy.fingerprintingProtection = false preserved even when canvasNoiseEnabled = true
    const customDisabledFpp = applyDeterministicCanvasNoisePrefs(
        { 'privacy.fingerprintingProtection': false },
        true
    );
    assert.equal(customDisabledFpp['privacy.fingerprintingProtection'], false);
    assert.equal(
        customDisabledFpp['privacy.fingerprintingProtection.overrides'],
        '-AllTargets,+CanvasRandomization'
    );

    // 2. Explicit custom overrides string preserved verbatim while FPP boolean defaults to true
    const customTargetOverrides = '-AllTargets,+CanvasRandomization,+FontVisibilityRestrictGenerics';
    const customOverridesRes = applyDeterministicCanvasNoisePrefs(
        { 'privacy.fingerprintingProtection.overrides': customTargetOverrides },
        true
    );
    assert.equal(customOverridesRes['privacy.fingerprintingProtection'], true);
    assert.equal(customOverridesRes['privacy.fingerprintingProtection.overrides'], customTargetOverrides);

    // 3. Explicit empty string or null on overrides is respected as an explicit own key
    const explicitEmptyOverrides = applyDeterministicCanvasNoisePrefs(
        {
            'privacy.fingerprintingProtection': false,
            'privacy.fingerprintingProtection.overrides': ''
        },
        true
    );
    assert.equal(explicitEmptyOverrides['privacy.fingerprintingProtection'], false);
    assert.equal(explicitEmptyOverrides['privacy.fingerprintingProtection.overrides'], '');

    // 4. Through full buildCoherentLaunchSpec pipeline
    const winPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows');
    assert.ok(winPreset);
    const specWithCustomOverrides = buildCoherentLaunchSpec({
        preset: winPreset,
        hostPlatform: 'linux',
        headless: true,
        canvas_noise: true,
        firefox_user_prefs: Object.freeze({
            'privacy.fingerprintingProtection.overrides': customTargetOverrides,
            'user.custom.sentinel': 'intact'
        })
    });
    assert.equal(specWithCustomOverrides.canvas_noise, true);
    assert.equal(specWithCustomOverrides.firefox_user_prefs['privacy.fingerprintingProtection'], true);
    assert.equal(
        specWithCustomOverrides.firefox_user_prefs['privacy.fingerprintingProtection.overrides'],
        customTargetOverrides
    );
    assert.equal(specWithCustomOverrides.firefox_user_prefs['user.custom.sentinel'], 'intact');
});

test(`Suite 1D (seed=${CHAOS_SEED}): 420-profile concurrent multi-OS/GPU/host batch generation without cross-instance crosstalk`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1d0ca975);
    const presets = [...USABLE_DEVICE_PRESET_CATALOG];
    for (const unsupported of EXPERIMENTAL_UNSUPPORTED_PRESETS) {
        assert.throws(
            () => buildCoherentLaunchSpec({ preset: unsupported, hostPlatform: 'linux', headless: true }),
            /unsupported by Camoufox/
        );
    }
    const hosts = [
        { hostPlatform: 'darwin', hostCpuModel: 'Apple M3 Max', hostGpu: ['Apple', 'Apple M3 Max'] },
        { hostPlatform: 'darwin', hostCpuModel: 'Intel(R) Core(TM) i9-9880H', hostGpu: ['AMD', 'AMD Radeon Pro 5500M'] },
        { hostPlatform: 'linux', hostCpuModel: 'AMD EPYC 9654', hostGpu: null },
        { hostPlatform: 'win32', hostCpuModel: 'Intel(R) Core(TM) i9-14900K', hostGpu: ['NVIDIA', 'NVIDIA GeForce RTX 4090'] }
    ];
    const explicitModes = [true, false, undefined, null, 'noise', 'real', 'on', 'off', 0, 1, 'false', {}, NaN];

    const BATCH_COUNT = 420;
    const jobs = Array.from({ length: BATCH_COUNT }, (_, idx) =>
        Promise.resolve().then(() => {
            const preset = presets[idx % presets.length];
            const host = hosts[idx % hosts.length];
            const headless = rng.bool(0.45);
            const cloudMode = rng.bool(0.3);
            const rawCanvasOpt = explicitModes[idx % explicitModes.length];
            const useCustomOverride = idx % 17 === 0;
            const customOverrideVal = `-AllTargets,+CanvasRandomization,#slot-${idx}`;

            const spec = buildCoherentLaunchSpec({
                preset,
                hostPlatform: host.hostPlatform,
                hostCpuModel: host.hostCpuModel,
                hostGpu: host.hostGpu,
                headless,
                cloudMode,
                canvas_noise: rawCanvasOpt,
                firefox_user_prefs: useCustomOverride
                    ? { 'privacy.fingerprintingProtection.overrides': customOverrideVal }
                    : { [`chaos.slot.${idx}`]: idx }
            });
            return { idx, preset, host, headless, cloudMode, rawCanvasOpt, useCustomOverride, customOverrideVal, spec };
        })
    );

    const results = await Promise.all(jobs);
    assert.equal(results.length, BATCH_COUNT);

    const seenPrefObjects = new Set();
    const seenConfigObjects = new Set();

    for (const item of results) {
        const { idx, spec, rawCanvasOpt, useCustomOverride, customOverrideVal } = item;
        assert.equal(typeof spec.canvas_noise, 'boolean', `slot ${idx}: spec.canvas_noise must be boolean`);
        assert.equal(seenPrefObjects.has(spec.firefox_user_prefs), false, `slot ${idx}: shared firefox_user_prefs ref`);
        assert.equal(seenConfigObjects.has(spec.config), false, `slot ${idx}: shared config ref`);
        seenPrefObjects.add(spec.firefox_user_prefs);
        seenConfigObjects.add(spec.config);

        if (rawCanvasOpt === true || rawCanvasOpt === 'noise' || rawCanvasOpt === 'on') {
            assert.equal(spec.canvas_noise, true, `slot ${idx}: explicit noise mode must yield true`);
        } else if (rawCanvasOpt === false || rawCanvasOpt === 'real' || rawCanvasOpt === 'off' || rawCanvasOpt === 'false') {
            assert.equal(spec.canvas_noise, false, `slot ${idx}: explicit real/false mode must yield false`);
        }

        if (spec.canvas_noise) {
            assert.equal(spec.firefox_user_prefs['privacy.fingerprintingProtection'], true);
            assert.equal(
                spec.firefox_user_prefs['privacy.fingerprintingProtection.overrides'],
                useCustomOverride ? customOverrideVal : '-AllTargets,+CanvasRandomization'
            );
        } else {
            assert.equal(
                Object.hasOwn(spec.firefox_user_prefs, 'privacy.fingerprintingProtection'),
                false,
                `slot ${idx}: disabled canvas_noise must not inject privacy.fingerprintingProtection`
            );
            if (!useCustomOverride) {
                assert.equal(
                    Object.hasOwn(spec.firefox_user_prefs, 'privacy.fingerprintingProtection.overrides'),
                    false,
                    `slot ${idx}: disabled canvas_noise must not inject FPP overrides`
                );
            }
        }
    }

    // Mutate first result's prefs and verify zero bleed to other specs or frozen constant
    results[0].spec.firefox_user_prefs['privacy.fingerprintingProtection'] = 'corrupted';
    results[0].spec.firefox_user_prefs.__bleed = true;
    assert.equal(results[1].spec.firefox_user_prefs.__bleed, undefined);
    assert.equal(DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS['privacy.fingerprintingProtection'], true);
});

// ===========================================================================
// Suite 2: client.js launchOptions.canvas_noise vs Profile canvas_noise Matrix
// ===========================================================================

test('Suite 2A: client.js dedicated-browser canvas_noise priority matrix (savedMetadata × options × launchOptions)', async (t) => {
    const suiteProfilesDir = path.join(tmpRoot, 'client-priority-matrix');
    fs.mkdirSync(suiteProfilesDir, { recursive: true, mode: 0o700 });
    const { launches } = createMockCamoufoxHarness();

    t.after(async () => {
        await client.stopAllActiveProfiles('suite-2a-cleanup');
        client.setCamoufoxModule(null);
    });

    const matrixCases = [
        // 1. Headless cross-OS default (true) -> disabled SOLELY via launchOptions: { canvas_noise: false }
        {
            label: 'default-true-disabled-solely-via-launchOptions-false',
            os: 'windows',
            presetId: 'win-desktop-i9-14900k-rtx4090-64g',
            headless: true,
            savedCanvasNoise: undefined,
            optionCanvasNoise: undefined,
            launchOptionCanvasNoise: false,
            expectedCanvasNoise: false
        },
        // 2. Persisted profile metadata has canvas_noise: true -> disabled at launch via launchOptions: { canvas_noise: false }
        {
            label: 'persisted-metadata-true-overridden-by-launchOptions-false',
            os: 'windows',
            presetId: 'win-desktop-i9-14900k-rtx4090-64g',
            headless: true,
            savedCanvasNoise: true,
            optionCanvasNoise: undefined,
            launchOptionCanvasNoise: false,
            expectedCanvasNoise: false
        },
        // 3. Top-level options.canvas_noise: true + launchOptions: { canvas_noise: false } -> NO split-brain residual FPP!
        {
            label: 'options-true-and-launchOptions-false-no-split-brain',
            os: 'windows',
            presetId: 'win-dell-xps16-9640-rtx4070-32g',
            headless: true,
            savedCanvasNoise: undefined,
            optionCanvasNoise: true,
            launchOptionCanvasNoise: false,
            expectedCanvasNoise: false
        },
        // 4. Top-level options.canvas_noise: false + launchOptions: { canvas_noise: true } -> enabled with FPP!
        {
            label: 'options-false-overridden-by-launchOptions-true',
            os: 'macos',
            presetId: 'mac-mbp14-m3-pro-12c-18g',
            headless: false,
            savedCanvasNoise: false,
            optionCanvasNoise: false,
            launchOptionCanvasNoise: true,
            expectedCanvasNoise: true
        },
        // 5. Top-level options.canvas_noise: false alone on headless Linux
        {
            label: 'options-false-alone-on-headless-linux',
            os: 'linux',
            presetId: 'lin-thinkpad-t14-gen4-amd-32g',
            headless: true,
            savedCanvasNoise: undefined,
            optionCanvasNoise: false,
            launchOptionCanvasNoise: undefined,
            expectedCanvasNoise: false
        },
        // 6. String 'false' in launchOptions.canvas_noise must NOT trigger truthy FPP injection
        {
            label: 'launchOptions-string-false-must-not-inject-fpp',
            os: 'windows',
            presetId: 'win-desktop-i9-14900k-rtx4090-64g',
            headless: true,
            savedCanvasNoise: undefined,
            optionCanvasNoise: undefined,
            launchOptionCanvasNoise: 'false',
            expectedCanvasNoise: false
        },
        // 7. No presetId (ad-hoc startProfile) with launchOptions: { canvas_noise: false }
        {
            label: 'adhoc-no-preset-launchOptions-false',
            os: 'windows',
            presetId: null,
            headless: true,
            savedCanvasNoise: undefined,
            optionCanvasNoise: undefined,
            launchOptionCanvasNoise: false,
            expectedCanvasNoise: false
        },
        // 8. Explicit custom overrides in launchOptions.firefox_user_prefs must preserve both custom override & hardware WebGPU prefs
        {
            label: 'custom-fpp-overrides-in-launchOptions-preserves-launchSpec-prefs',
            os: 'windows',
            presetId: 'win-desktop-i9-14900k-rtx4090-64g',
            headless: true,
            savedCanvasNoise: undefined,
            optionCanvasNoise: undefined,
            launchOptionCanvasNoise: true,
            launchOptionPrefs: {
                'privacy.fingerprintingProtection.overrides': '-AllTargets,+CanvasRandomization,+CustomTarget'
            },
            expectedCanvasNoise: true,
            expectedCustomOverrides: '-AllTargets,+CanvasRandomization,+CustomTarget'
        }
    ];

    for (let i = 0; i < matrixCases.length; i++) {
        const tc = matrixCases[i];
        const profileId = `matrix-p-${i}`;
        if (tc.presetId) {
            await client.createProfile(profileId, null, {
                profileId,
                os: tc.os,
                presetId: tc.presetId,
                profilesDir: suiteProfilesDir,
                useSharedBrowser: false,
                geoip: false
            });
            if (tc.savedCanvasNoise !== undefined) {
                const metaPath = client.getProfileMetadataPath(profileId, suiteProfilesDir);
                const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
                meta.canvas_noise = tc.savedCanvasNoise;
                fs.writeFileSync(metaPath, JSON.stringify(meta, null, 2) + '\n', { mode: 0o600 });
            }
        }

        const beforeCount = launches.length;
        await client.startProfile(profileId, {
            ...(tc.presetId ? {} : { os: tc.os }),
            profilesDir: suiteProfilesDir,
            useSharedBrowser: false,
            headless: tc.headless,
            geoip: false,
            recordTraffic: false,
            ...(tc.optionCanvasNoise !== undefined ? { canvas_noise: tc.optionCanvasNoise } : {}),
            launchOptions: {
                ...(tc.launchOptionCanvasNoise !== undefined ? { canvas_noise: tc.launchOptionCanvasNoise } : {}),
                ...(tc.launchOptionPrefs ? { firefox_user_prefs: tc.launchOptionPrefs } : {})
            }
        });

        assert.equal(launches.length, beforeCount + 1, `${tc.label}: expected 1 dedicated launch`);
        const launched = launches[launches.length - 1];
        const prefs = launched.firefox_user_prefs || {};

        // Fundamental non-split-brain invariant:
        // launched.canvas_noise MUST be a strict boolean matching expectedCanvasNoise,
        // and FPP/+CanvasRandomization prefs MUST match launched.canvas_noise 100%!
        assert.equal(
            launched.canvas_noise,
            tc.expectedCanvasNoise,
            `${tc.label}: expected launched.canvas_noise=${tc.expectedCanvasNoise}, got ${JSON.stringify(launched.canvas_noise)}`
        );

        if (tc.expectedCanvasNoise) {
            assert.equal(
                prefs['privacy.fingerprintingProtection'],
                true,
                `${tc.label}: expected privacy.fingerprintingProtection=true when canvas_noise=true`
            );
            assert.equal(
                prefs['privacy.fingerprintingProtection.overrides'],
                tc.expectedCustomOverrides || '-AllTargets,+CanvasRandomization',
                `${tc.label}: unexpected FPP overrides when canvas_noise=true`
            );
            if (tc.presetId && tc.headless) {
                assert.equal(
                    prefs['gfx.blacklist.webgpu'],
                    4,
                    `${tc.label}: launchSpec gfx.blacklist.webgpu=4 must not be clobbered by launchOptions`
                );
            }
        } else {
            assert.equal(
                Object.hasOwn(prefs, 'privacy.fingerprintingProtection'),
                false,
                `${tc.label}: residual privacy.fingerprintingProtection leaked when canvas_noise=false! prefs=${JSON.stringify(prefs)}`
            );
            assert.equal(
                Object.hasOwn(prefs, 'privacy.fingerprintingProtection.overrides'),
                false,
                `${tc.label}: residual privacy.fingerprintingProtection.overrides (+CanvasRandomization) leaked when canvas_noise=false! prefs=${JSON.stringify(prefs)}`
            );
        }

        await client.stopProfile(profileId, { profilesDir: suiteProfilesDir });
    }

    // [P1-1 Regression] CamelCase `firefoxUserPrefs` (both in launchOptions and top-level) MUST NOT bypass assertFirefoxCoherence or shared-browser launch guards!
    const forbiddenChromeUa =
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
    assert.throws(
        () =>
            clientMod.assertFirefoxCoherence({
                launchOptions: {
                    firefoxUserPrefs: { 'general.useragent.override': forbiddenChromeUa }
                }
            }),
        /Forbidden User-Agent override/
    );
    assert.throws(
        () =>
            clientMod.assertFirefoxCoherence({
                firefoxUserPrefs: { 'general.useragent.override': forbiddenChromeUa }
            }),
        /Forbidden User-Agent override/
    );
    await assert.rejects(
        () =>
            client.startProfile('matrix-camel-ua-bypass', {
                os: 'windows',
                profilesDir: suiteProfilesDir,
                useSharedBrowser: false,
                headless: true,
                geoip: false,
                recordTraffic: false,
                launchOptions: {
                    firefoxUserPrefs: { 'general.useragent.override': forbiddenChromeUa }
                }
            }),
        /Forbidden User-Agent override/
    );
    await assert.rejects(
        () =>
            client.startProfile('matrix-shared-camel-prefs-reject', {
                os: 'windows',
                profilesDir: suiteProfilesDir,
                useSharedBrowser: true,
                headless: true,
                geoip: false,
                recordTraffic: false,
                firefoxUserPrefs: { 'custom.pref': 1 }
            }),
        /Shared Camoufox profiles require default process launch settings/
    );
});

test('Suite 2B: client.js shared-browser concurrent launches strictly isolate canvas_noise=true vs false', async (t) => {
    const sharedDir = path.join(tmpRoot, 'client-shared-concurrency');
    fs.mkdirSync(sharedDir, { recursive: true, mode: 0o700 });
    const { launches } = createMockCamoufoxHarness();

    t.after(async () => {
        await client.stopAllActiveProfiles('suite-2b-cleanup');
        await client.closeSharedBrowser();
        client.setCamoufoxModule(null);
    });

    const tasks = Array.from({ length: 16 }, (_, idx) => {
        const noiseOn = idx % 2 === 0;
        const osName = idx % 4 < 2 ? 'windows' : 'linux';
        return client.startProfile(`shared-c-${idx}`, {
            os: osName,
            profilesDir: sharedDir,
            useSharedBrowser: true,
            headless: true,
            geoip: false,
            recordTraffic: false,
            canvas_noise: noiseOn
        });
    });

    await Promise.all(tasks);
    // 2 OSes × 2 canvas_noise boolean states = exactly 4 shared browser instances
    assert.equal(launches.length, 4, `Expected 4 isolated shared browsers (2 OS × 2 canvas_noise), got ${launches.length}`);

    for (const launched of launches) {
        const prefs = launched.firefox_user_prefs || {};
        if (launched.canvas_noise === true) {
            assert.equal(prefs['privacy.fingerprintingProtection'], true);
            assert.equal(prefs['privacy.fingerprintingProtection.overrides'], '-AllTargets,+CanvasRandomization');
        } else {
            assert.equal(launched.canvas_noise, false);
            assert.equal(Object.hasOwn(prefs, 'privacy.fingerprintingProtection'), false);
            assert.equal(Object.hasOwn(prefs, 'privacy.fingerprintingProtection.overrides'), false);
        }
    }
});

// ===========================================================================
// Suite 3: desktop/server.mjs prefs.js Adversarial Cleanup & Launch Bundle Chaos
// ===========================================================================

test(`Suite 3A (seed=${CHAOS_SEED}): server.mjs launchLocalBrowserWindowImpl prefs.js adversarial cleanup recovery`, async () => {
    const prevExe = process.env.CAMOUFOX_EXECUTABLE_PATH;
    if (!prevExe || !fs.existsSync(prevExe)) {
        process.env.CAMOUFOX_EXECUTABLE_PATH = stubCamoufoxExe;
    }

    try {
        const serverProfilesDir = path.join(tmpRoot, 'server-prefs-chaos');
        fs.mkdirSync(serverProfilesDir, { recursive: true, mode: 0o700 });

        const preset = hooks.getStudioUsablePresets().find((p) => p.os === 'windows') || hooks.getStudioUsablePresets()[0];
        assert.ok(preset, 'Expected at least one studio usable preset');

        const profileId = 'chaos-prefs-profile-01';
        const profileObj = {
            id: profileId,
            serial_number: 901,
            name: 'PrefsChaosProfile',
            persona_id: preset.presetId,
            allow_no_proxy: true,
            start_urls: []
        };

        // Locate exact browser-data/prefs.js path by running one dry probe first (halted safely at wireguard guard)
        await assert.rejects(
            () =>
                hooks.launchLocalBrowserWindowImpl(
                    profileObj,
                    preset,
                    { kind: 'wireguard', host: '198.51.100.10', port: 51820 },
                    serverProfilesDir,
                    {},
                    '',
                    { strictNoDirectEgress: false }
                ),
            (err) => err?.code === 'wireguard_unsupported'
        );

        // Find the created browser-data directory inside isolated tmpRoot
        const findBrowserDataDir = (dir) => {
            for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
                const full = path.join(dir, entry.name);
                if (entry.isDirectory()) {
                    if (entry.name === 'browser-data' && full.includes(profileId)) return full;
                    const sub = findBrowserDataDir(full);
                    if (sub) return sub;
                }
            }
            return null;
        };
        const browserDataDir = findBrowserDataDir(tmpRoot);
        assert.ok(browserDataDir, 'Expected browser-data directory to be created inside isolated tmpRoot');
        assertInsideTmpRoot('browserDataDir', browserDataDir);
        const prefsJsPath = path.join(browserDataDir, 'prefs.js');

        // Build adversarial/chaotic prefs.js payload:
        // - Stale FPP & BFP entries (single-line, duplicate, CRLF, leading spaces/tabs, multi-line user_pref, sub-prefs)
        // - Legitimate unrelated user_pref entries (escaped quotes, huge 256KB string value, values mentioning stale pref names, comments)
        // - Truncated/corrupted trailing fragment
        const hugeSafePayload = 'X'.repeat(262_144);
        const legitimatePrefs = [
            'user_pref("accessibility.typeaheadfind.flashBar", 0);',
            'user_pref("Services.sync.engine.passwords", false);',
            'user_pref("extensions.webextensions.uuids", "{\\"uBlock0@raymondhill.net\\":\\"9a31e7c4-1111-4222-8333-abcdef012345\\"}");',
            'user_pref("custom.escaped.quotes", "alpha\\\\\\"beta\\\\\\"gamma");',
            // Adversarial trap: legitimate unrelated pref whose VALUE or trailing comment mentions a stale pref substring!
            'user_pref("extensions.notes.audit_memo", "verified privacy.fingerprintingProtection and network.proxy.type migration");',
            'user_pref("security.tls.version.min", 3); // unrelated to privacy.resistFingerprinting',
            `user_pref("extensions.large.blob_cache", "${hugeSafePayload}");`
        ];

        const stalePrefs = [
            'user_pref("privacy.fingerprintingProtection", false);',
            'user_pref("privacy.fingerprintingProtection", true);',
            '  \tuser_pref("privacy.fingerprintingProtection.overrides", "-AllTargets,+CanvasImageExtractionPrompt");',
            'user_pref("privacy.fingerprintingProtection.overrides", "-AllTargets,+CanvasRandomization");',
            'user_pref("privacy.fingerprintingProtection.pbmode", false);',
            'user_pref("privacy.baselineFingerprintingProtection.overrides", "+CanvasImageExtractionPrompt,+CanvasExtractionBeforeUserInputIsBlocked");',
            'user_pref("privacy.resistFingerprinting", true);',
            'user_pref("general.useragent.override", "Mozilla/5.0 (OldFakeUA)");',
            'user_pref("webgl.disabled", true);',
            // Multi-line formatted stale user_pref statements
            'user_pref(\n  "privacy.fingerprintingProtection.overrides",\n  "-AllTargets,+CanvasImageExtractionPrompt"\n);',
            'user_pref("privacy.baselineFingerprintingProtection.overrides",\r\n  "+CanvasImageExtractionPrompt");'
        ];

        const headerAndComments = [
            '// Mozilla User Preferences',
            '',
            '/* Do not edit this file.',
            ' * If you make changes to this file while the application is running,',
            ' * the changes will be overwritten when the application exits.',
            ' */'
        ];
        const truncatedTail = 'user_pref("corrupt.half.written.eof", "unterminated_value_without_semicolon';

        const mixedSameLine =
            'user_pref("privacy.fingerprintingProtection", false); user_pref("safe.inline.neighbor", 77);';
        const rng = createRng(CHAOS_SEED ^ 0x3a91e077);
        const interleavedBody = rng.shuffle([...legitimatePrefs, ...stalePrefs, mixedSameLine]);
        const validSyntaxAdversarialPrefs = [
            ...headerAndComments,
            ...interleavedBody
        ].join('\r\n');

        fs.writeFileSync(prefsJsPath, validSyntaxAdversarialPrefs, { mode: 0o600 });

        // Trigger real server.mjs cleanup path (Round 1: syntactically complete adversarial file -> VM parse verification)
        await assert.rejects(
            () =>
                hooks.launchLocalBrowserWindowImpl(
                    profileObj,
                    preset,
                    { kind: 'wireguard', host: '198.51.100.10', port: 51820 },
                    serverProfilesDir,
                    {},
                    '',
                    { strictNoDirectEgress: false }
                ),
            (err) => err?.code === 'wireguard_unsupported'
        );

        const cleanedRound1 = fs.readFileSync(prefsJsPath, 'utf8');
        const parsedVmPrefs = new Map();
        vm.runInNewContext(cleanedRound1, {
            user_pref(k, v) { parsedVmPrefs.set(k, v); },
            pref(k, v) { parsedVmPrefs.set(k, v); },
            sticky_pref(k, v) { parsedVmPrefs.set(k, v); },
            lockPref(k, v) { parsedVmPrefs.set(k, v); }
        });
        assert.equal(parsedVmPrefs.get('safe.inline.neighbor'), 77, 'Same-line safe neighbor user_pref must survive');
        assert.equal(parsedVmPrefs.get('accessibility.typeaheadfind.flashBar'), 0);
        assert.equal(
            parsedVmPrefs.get('extensions.notes.audit_memo'),
            'verified privacy.fingerprintingProtection and network.proxy.type migration'
        );
        assert.equal(parsedVmPrefs.has('privacy.fingerprintingProtection'), false);
        assert.equal(parsedVmPrefs.has('privacy.fingerprintingProtection.overrides'), false);
        assert.equal(parsedVmPrefs.has('privacy.fingerprintingProtection.pbmode'), false);
        assert.equal(parsedVmPrefs.has('privacy.baselineFingerprintingProtection.overrides'), false);
        assert.equal(parsedVmPrefs.has('privacy.resistFingerprinting'), false);
        assert.equal(parsedVmPrefs.has('general.useragent.override'), false);
        assert.equal(parsedVmPrefs.has('webgl.disabled'), false);

        // Round 2: Append truncated/corrupted trailing fragments (both unrelated truncated & stale truncated)
        const rawAdversarialPrefs = [
            validSyntaxAdversarialPrefs,
            truncatedTail
        ].join('\r\n');

        fs.writeFileSync(prefsJsPath, rawAdversarialPrefs, { mode: 0o600 });

        // Trigger real server.mjs cleanup path
        await assert.rejects(
            () =>
                hooks.launchLocalBrowserWindowImpl(
                    profileObj,
                    preset,
                    { kind: 'wireguard', host: '198.51.100.10', port: 51820 },
                    serverProfilesDir,
                    {},
                    '',
                    { strictNoDirectEgress: false }
                ),
            (err) => err?.code === 'wireguard_unsupported'
        );

        const cleaned = fs.readFileSync(prefsJsPath, 'utf8');

        // 1. Every stale FPP / BFP / UA / webgl.disabled user_pref MUST be completely stripped
        //    (including zero leftover orphan lines like `"-AllTargets,+CanvasImageExtractionPrompt"`!)
        assert.equal(
            /user_pref\s*\(\s*["']privacy\.fingerprintingProtection(?:\.[^"']*)?["']/s.test(cleaned),
            false,
            `Stale privacy.fingerprintingProtection* user_pref survived cleanup:\n${cleaned.slice(0, 1500)}`
        );
        assert.equal(
            /user_pref\s*\(\s*["']privacy\.baselineFingerprintingProtection\.overrides["']/s.test(cleaned),
            false,
            'Stale privacy.baselineFingerprintingProtection.overrides survived cleanup'
        );
        assert.equal(
            cleaned.includes('CanvasImageExtractionPrompt'),
            false,
            'Orphan multi-line "+CanvasImageExtractionPrompt" value fragment survived cleanup and corrupted prefs.js!'
        );
        assert.equal(
            cleaned.includes('OldFakeUA'),
            false,
            'Stale general.useragent.override survived cleanup'
        );
        assert.equal(
            /user_pref\s*\(\s*["']webgl\.disabled["']/.test(cleaned),
            false,
            'Stale webgl.disabled survived cleanup'
        );

        // 2. Zero false deletions: EVERY legitimate unrelated user_pref MUST remain intact!
        for (const safeLine of legitimatePrefs) {
            assert.equal(
                cleaned.includes(safeLine),
                true,
                `Legitimate unrelated user_pref was falsely deleted or corrupted: ${safeLine.slice(0, 120)}`
            );
        }

        // 3. Second cleanup pass must be strictly byte-for-byte idempotent
        await assert.rejects(
            () =>
                hooks.launchLocalBrowserWindowImpl(
                    profileObj,
                    preset,
                    { kind: 'wireguard', host: '198.51.100.10', port: 51820 },
                    serverProfilesDir,
                    {},
                    '',
                    { strictNoDirectEgress: false }
                ),
            (err) => err?.code === 'wireguard_unsupported'
        );
        const cleanedSecondPass = fs.readFileSync(prefsJsPath, 'utf8');
        assert.equal(cleanedSecondPass, cleaned, 'prefs.js cleanup must be byte-for-byte idempotent on second run');
        assert.equal(cleaned.includes(truncatedTail), true, 'Unrelated truncated EOF line must not cause crash or drop');

        // 4. Truncated stale EOF fragment (`user_pref("privacy.fingerprintingProtection", false` without `);`) must ALSO be stripped
        fs.writeFileSync(
            prefsJsPath,
            `${legitimatePrefs[0]}\nuser_pref("privacy.fingerprintingProtection", false`,
            { mode: 0o600 }
        );
        await assert.rejects(
            () =>
                hooks.launchLocalBrowserWindowImpl(
                    profileObj,
                    preset,
                    { kind: 'wireguard', host: '198.51.100.10', port: 51820 },
                    serverProfilesDir,
                    {},
                    '',
                    { strictNoDirectEgress: false }
                ),
            (err) => err?.code === 'wireguard_unsupported'
        );
        const cleanedTruncatedStale = fs.readFileSync(prefsJsPath, 'utf8');
        assert.equal(cleanedTruncatedStale.includes('privacy.fingerprintingProtection'), false);
        assert.equal(cleanedTruncatedStale.includes(legitimatePrefs[0]), true);
    } finally {
        restoreEnvKey('CAMOUFOX_EXECUTABLE_PATH', prevExe);
    }
});

test('Suite 3B: server.mjs buildCamoufoxLaunchBundle & writeFirefoxUserJs deterministic FPP emission (camoufox + stock fallback)', async () => {
    const preset = hooks.getStudioUsablePresets().find((p) => p.os === 'windows') || hooks.getStudioUsablePresets()[0];
    const macPreset = hooks.getStudioUsablePresets().find((p) => p.os === 'macos' && /m[1234]/i.test(p.presetId)) || preset;
    const bundleTmpDir = path.join(tmpRoot, 'bundle-tmp');
    fs.mkdirSync(bundleTmpDir, { recursive: true, mode: 0o700 });

    // 1. Stock fallback branch (browserKind='firefox') with canvas='noise' vs canvas='real'
    const profileNoise = {
        id: 'bundle-fallback-noise',
        persona_id: preset.presetId,
        overrides: { canvas: 'noise' }
    };
    const geoNoise = hooks.resolveProfileGeoAndLocale(profileNoise, preset, null);
    const fallbackNoiseBundle = await hooks.buildCamoufoxLaunchBundle({
        profile: profileNoise,
        preset,
        geoLocale: geoNoise,
        browserKind: 'firefox',
        executablePath: stubCamoufoxExe,
        profileTmpDir: bundleTmpDir,
        headless: true,
        cloudMode: false
    });
    assert.equal(fallbackNoiseBundle.canvasNoiseActive, true);
    assert.equal(fallbackNoiseBundle.firefoxUserPrefs['privacy.fingerprintingProtection'], true);
    assert.equal(
        fallbackNoiseBundle.firefoxUserPrefs['privacy.fingerprintingProtection.overrides'],
        '-AllTargets,+CanvasRandomization'
    );

    const profileReal = {
        id: 'bundle-fallback-real',
        persona_id: macPreset.presetId,
        overrides: { canvas: 'real' }
    };
    const geoReal = hooks.resolveProfileGeoAndLocale(profileReal, macPreset, null);
    const fallbackRealBundle = await hooks.buildCamoufoxLaunchBundle({
        profile: profileReal,
        preset: macPreset,
        geoLocale: geoReal,
        browserKind: 'firefox',
        executablePath: stubCamoufoxExe,
        profileTmpDir: bundleTmpDir,
        headless: false,
        cloudMode: false
    });
    assert.equal(fallbackRealBundle.canvasNoiseActive, false);
    assert.equal(Object.hasOwn(fallbackRealBundle.firefoxUserPrefs, 'privacy.fingerprintingProtection'), false);
    assert.equal(Object.hasOwn(fallbackRealBundle.firefoxUserPrefs, 'privacy.fingerprintingProtection.overrides'), false);

    // 2. Main Camoufox SDK launchBundle path (browserKind='camoufox') when installed binary exists (e.g. on tp5)
    let installedCamoufoxExe = null;
    try {
        const cands = hooks.discoverInstalledCamoufoxCandidates?.() || [];
        const hit = cands.find((c) => c?.executable && fs.existsSync(c.executable));
        if (hit) installedCamoufoxExe = hit.executable;
    } catch {}
    if (!installedCamoufoxExe) {
        try {
            const { launchPath } = await import('camoufox/dist/pkgman.js');
            const p = launchPath();
            if (p && fs.existsSync(p)) installedCamoufoxExe = p;
        } catch {}
    }
    if (installedCamoufoxExe) {
        const camouNoiseBundle = await hooks.buildCamoufoxLaunchBundle({
            profile: { id: 'probe-camou-main-noise', persona_id: preset.presetId, overrides: { canvas: 'noise' } },
            preset,
            geoLocale: geoNoise,
            browserKind: 'camoufox',
            executablePath: installedCamoufoxExe,
            profileTmpDir: bundleTmpDir,
            headless: true,
            cloudMode: false
        });
        assert.equal(camouNoiseBundle.canvasNoiseActive, true);
        assert.equal(camouNoiseBundle.firefoxUserPrefs['privacy.fingerprintingProtection'], true);
        assert.equal(
            camouNoiseBundle.firefoxUserPrefs['privacy.fingerprintingProtection.overrides'],
            '-AllTargets,+CanvasRandomization'
        );
        const camouPrefsBlob = Object.keys(camouNoiseBundle.env)
            .filter((k) => /^CAMOU_PREFS_\d+$/.test(k))
            .sort((a, b) => Number(a.split('_')[2]) - Number(b.split('_')[2]))
            .map((k) => camouNoiseBundle.env[k])
            .join('');
        assert.ok(camouPrefsBlob.length > 0, 'Expected CAMOU_PREFS_* env vars in camoufox bundle');
        const parsedEnvPrefs = JSON.parse(camouPrefsBlob);
        assert.equal(parsedEnvPrefs['privacy.fingerprintingProtection'], true);
        assert.equal(
            parsedEnvPrefs['privacy.fingerprintingProtection.overrides'],
            '-AllTargets,+CanvasRandomization'
        );

        const camouRealBundle = await hooks.buildCamoufoxLaunchBundle({
            profile: { id: 'probe-camou-main-real', persona_id: macPreset.presetId, overrides: { canvas: 'real' } },
            preset: macPreset,
            geoLocale: geoReal,
            browserKind: 'camoufox',
            executablePath: installedCamoufoxExe,
            profileTmpDir: bundleTmpDir,
            headless: false,
            cloudMode: false
        });
        assert.equal(camouRealBundle.canvasNoiseActive, false);
        assert.equal(Object.hasOwn(camouRealBundle.firefoxUserPrefs, 'privacy.fingerprintingProtection'), false);
        assert.equal(
            Object.hasOwn(camouRealBundle.firefoxUserPrefs, 'privacy.fingerprintingProtection.overrides'),
            false
        );
    }

    // 3. writeFirefoxUserJs round-trip serialization check
    const userJsDir = path.join(tmpRoot, 'userjs-verify');
    fs.mkdirSync(userJsDir, { recursive: true, mode: 0o700 });
    hooks.writeFirefoxUserJs(userJsDir, fallbackNoiseBundle.firefoxUserPrefs);
    const writtenUserJs = fs.readFileSync(path.join(userJsDir, 'user.js'), 'utf8');
    assert.match(writtenUserJs, /user_pref\("privacy\.fingerprintingProtection",\s*true\);/);
    assert.match(
        writtenUserJs,
        /user_pref\("privacy\.fingerprintingProtection\.overrides",\s*"-AllTargets,\+CanvasRandomization"\);/
    );
});

// ===========================================================================
// Suite 4: coherence-auditor.js & verify-camoufox-coherence.js Chaos Contracts
// ===========================================================================

test('Suite 4A: Real collectBrowserFingerprint VM-realm chaos over HTTPS vs HTTP/file/about:blank, WebGL alpha drift & RGB ±2 threshold', async () => {
    // 1. HTTPS secure-context + deterministic CanvasRandomization (RGB within ±2 of [51,102,153], alpha === 255)
    const cleanHttpsPage = createSyntheticBrowserRealmPage({
        isSecureContext: true,
        canvasDataUrls: ['data:image/png;base64,QUJDREVGRw==', 'data:image/png;base64,QUJDREVGRw=='],
        webglReads: [
            // Perturbed within exact ±2 RGB tolerance ([53, 100, 155, 255]), identical across consecutive reads
            new Uint8Array([53, 100, 155, 255, 49, 104, 151, 255, 51, 102, 153, 255, 52, 101, 154, 255]),
            new Uint8Array([53, 100, 155, 255, 49, 104, 151, 255, 51, 102, 153, 255, 52, 101, 154, 255])
        ]
    });
    const httpsTel = await collectBrowserFingerprint(cleanHttpsPage);
    assert.equal(httpsTel.canvas2d.deterministicReadback, true);
    assert.equal(httpsTel.webgl.readPixelsDeterministic, true);
    assert.equal(httpsTel.webgl.readPixelsMatchesClearColor, true);
    assert.equal(httpsTel.stackAndMediaHygiene.isSecureContext, true);
    assert.equal(httpsTel.stackAndMediaHygiene.unpermittedLabelsLeaked, false);

    // 2. WebGL alpha drift by just 1 LSB (254 instead of 255) MUST set readPixelsMatchesClearColor=false (zero threshold relaxation!)
    const alphaDriftPage = createSyntheticBrowserRealmPage({
        isSecureContext: true,
        webglReads: [
            new Uint8Array([51, 102, 153, 254, 51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255]),
            new Uint8Array([51, 102, 153, 254, 51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255])
        ]
    });
    const alphaDriftTel = await collectBrowserFingerprint(alphaDriftPage);
    assert.equal(alphaDriftTel.webgl.readPixelsDeterministic, true);
    assert.equal(alphaDriftTel.webgl.readPixelsMatchesClearColor, false, 'Alpha=254 drift must NEVER pass clearColor check');

    // 3. WebGL RGB drift by 3 LSBs (54 vs 51) MUST set readPixelsMatchesClearColor=false
    const rgbDriftPage = createSyntheticBrowserRealmPage({
        isSecureContext: true,
        webglReads: [
            new Uint8Array([54, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255]),
            new Uint8Array([54, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255])
        ]
    });
    const rgbDriftTel = await collectBrowserFingerprint(rgbDriftPage);
    assert.equal(rgbDriftTel.webgl.readPixelsDeterministic, true);
    assert.equal(rgbDriftTel.webgl.readPixelsMatchesClearColor, false, 'RGB ±3 drift must fail ±2 tolerance');

    // 4. Legacy per-read BFP random Canvas2D / WebGL readback
    const nonDetPage = createSyntheticBrowserRealmPage({
        isSecureContext: true,
        canvasDataUrls: ['data:image/png;base64,UkFORE9NMQ==', 'data:image/png;base64,UkFORE9NMg=='],
        webglReads: [
            new Uint8Array([51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255]),
            new Uint8Array([52, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255, 51, 102, 153, 255])
        ]
    });
    const nonDetTel = await collectBrowserFingerprint(nonDetPage);
    assert.equal(nonDetTel.canvas2d.deterministicReadback, false);
    assert.equal(nonDetTel.webgl.readPixelsDeterministic, false);

    // 5. Insecure context (http:// / file:// / non-secure about:blank -> isSecureContext=false, navigator.mediaDevices unavailable)
    const insecureHttpPage = createSyntheticBrowserRealmPage({
        isSecureContext: false,
        mediaDevicesEnabled: false
    });
    const insecureTel = await collectBrowserFingerprint(insecureHttpPage);
    assert.equal(insecureTel.stackAndMediaHygiene.isSecureContext, false);
    assert.equal(insecureTel.stackAndMediaHygiene.unpermittedLabelsLeaked, null, 'null must NOT be coerced to false');

    // 6. Missing window.isSecureContext + enumerateDevices throws -> isSecureContext=null, unpermittedLabelsLeaked=null
    const missingSecFlagPage = createSyntheticBrowserRealmPage({
        omitIsSecureContext: true,
        mediaDevicesEnabled: true,
        enumerateThrows: true
    });
    const missingSecTel = await collectBrowserFingerprint(missingSecFlagPage);
    assert.equal(missingSecTel.stackAndMediaHygiene.isSecureContext, null);
    assert.equal(missingSecTel.stackAndMediaHygiene.unpermittedLabelsLeaked, null);
});

test('Suite 4B: evaluatePlatformCoherence & auditProfileCoherence secure vs insecure not-tested distinction & deterministicReadback matrix', async () => {
    const baseWin = makeCleanTelemetryFixture('win', 'win-dell-xps16-9640-rtx4070-32g', 'chaos-4b-win');

    // 0. Clean HTTPS deterministic baseline: 17/17 checks, score=100, status='passed'
    const cleanEval = evaluatePlatformCoherence(baseWin, 'windows');
    assert.equal(cleanEval.passed, true);
    assert.equal(cleanEval.status, 'passed');
    assert.equal(cleanEval.score, 100);
    assert.equal(cleanEval.checks.length, 17);

    // 1. Secure vs Insecure vs Genuine-Missing matrix for stack-trace-and-mediadevices-hygiene
    const INSECURE_MSG =
        'Unpermitted media label evidence is unavailable in a non-secure context (isSecureContext=false; navigator.mediaDevices requires HTTPS/localhost)';
    const GENERIC_MISSING_MSG = 'Stack or unpermitted media label evidence is unavailable';

    const hygieneMatrix = [
        // http / file / non-secure about:blank: stack observed, labels=null, isSecureContext=false
        {
            label: 'http-insecure-top-level-flag',
            mutate: (t) => {
                t.stackAndMediaHygiene.isSecureContext = false;
                t.stackAndMediaHygiene.unpermittedLabelsLeaked = null;
                t.stackAndMediaHygiene.mediaDevices = {
                    isSecureContext: false,
                    available: false,
                    enumerateDevicesNative: true,
                    unpermittedLabelsLeaked: null
                };
            },
            expectedStatus: 'not-tested',
            expectedOverallStatus: 'incomplete',
            expectedDetails: INSECURE_MSG
        },
        // nested mediaDevices.isSecureContext=false with top-level null
        {
            label: 'nested-mediadevices-insecure-flag',
            mutate: (t) => {
                t.stackAndMediaHygiene.isSecureContext = null;
                t.stackAndMediaHygiene.unpermittedLabelsLeaked = undefined;
                t.stackAndMediaHygiene.mediaDevices.isSecureContext = false;
                t.stackAndMediaHygiene.mediaDevices.unpermittedLabelsLeaked = null;
            },
            expectedStatus: 'not-tested',
            expectedOverallStatus: 'incomplete',
            expectedDetails: INSECURE_MSG
        },
        // secure context (https) where label evidence is genuinely missing (null / undefined) -> generic unavailable message!
        {
            label: 'https-secure-but-label-evidence-null',
            mutate: (t) => {
                t.stackAndMediaHygiene.isSecureContext = true;
                t.stackAndMediaHygiene.unpermittedLabelsLeaked = null;
                t.stackAndMediaHygiene.mediaDevices.isSecureContext = true;
                t.stackAndMediaHygiene.mediaDevices.unpermittedLabelsLeaked = null;
            },
            expectedStatus: 'not-tested',
            expectedOverallStatus: 'incomplete',
            expectedDetails: GENERIC_MISSING_MSG
        },
        // missing isSecureContext marker (undefined/null) -> generic unavailable message!
        {
            label: 'missing-isSecureContext-marker',
            mutate: (t) => {
                delete t.stackAndMediaHygiene.isSecureContext;
                t.stackAndMediaHygiene.unpermittedLabelsLeaked = null;
                delete t.stackAndMediaHygiene.mediaDevices.isSecureContext;
                t.stackAndMediaHygiene.mediaDevices.unpermittedLabelsLeaked = undefined;
            },
            expectedStatus: 'not-tested',
            expectedOverallStatus: 'incomplete',
            expectedDetails: GENERIC_MISSING_MSG
        },
        // isSecureContext=false BUT stack evidence is ALSO missing -> generic unavailable message!
        {
            label: 'insecure-context-and-missing-stack-evidence',
            mutate: (t) => {
                t.stackAndMediaHygiene.isSecureContext = false;
                delete t.stackAndMediaHygiene.hasAtSignFormat;
                delete t.stackAndMediaHygiene.stack;
                t.stackAndMediaHygiene.unpermittedLabelsLeaked = null;
                t.stackAndMediaHygiene.mediaDevices.isSecureContext = false;
                t.stackAndMediaHygiene.mediaDevices.unpermittedLabelsLeaked = null;
            },
            expectedStatus: 'not-tested',
            expectedOverallStatus: 'incomplete',
            expectedDetails: GENERIC_MISSING_MSG
        },
        // CRITICAL anti-bypass: isSecureContext=false WITH leaked label (true) or V8 stack MUST hard-fail ('failed'), NEVER 'not-tested'!
        {
            label: 'insecure-context-with-actual-label-leak-must-hard-fail',
            mutate: (t) => {
                t.stackAndMediaHygiene.isSecureContext = false;
                t.stackAndMediaHygiene.unpermittedLabelsLeaked = true;
                t.stackAndMediaHygiene.mediaDevices.isSecureContext = false;
                t.stackAndMediaHygiene.mediaDevices.unpermittedLabelsLeaked = null;
            },
            expectedStatus: 'failed',
            expectedOverallStatus: 'failed'
        }
    ];

    for (const hm of hygieneMatrix) {
        const fx = structuredClone(baseWin);
        hm.mutate(fx);
        const ev = evaluatePlatformCoherence(fx, 'windows');
        assert.equal(ev.passed, false, `${hm.label}: must NEVER pass as fake-green`);
        assert.equal(ev.status, hm.expectedOverallStatus, `${hm.label}: unexpected overall status`);
        const chk15 = ev.checks.find((c) => c.name === 'stack-trace-and-mediadevices-hygiene');
        assert.equal(chk15.passed, false);
        assert.equal(chk15.status, hm.expectedStatus, `${hm.label}: unexpected check 15 status`);
        if (hm.expectedDetails) {
            assert.equal(chk15.details, hm.expectedDetails, `${hm.label}: wrong not-tested details`);
        }

        // Also verify auditProfileCoherence preserves exact not-tested details vs failed status
        const auditRes = await auditProfileCoherence({ evaluate: async () => fx }, 'windows');
        assert.equal(auditRes.passed, false);
        assert.equal(auditRes.status, hm.expectedOverallStatus);
        const auditChk15 = auditRes.checks.find((c) => c.name === 'stack-trace-and-mediadevices-hygiene');
        assert.equal(auditChk15.status, hm.expectedStatus);
        if (hm.expectedDetails) {
            assert.equal(auditChk15.details, hm.expectedDetails);
        }
    }

    // 2. graphics-audio-math-integrity matrix over deterministicReadback / readPixelsDeterministic / readPixelsMatchesClearColor
    // 2a. deterministicReadback = false -> MUST fail by default
    {
        const fx = structuredClone(baseWin);
        fx.canvas2d.deterministicReadback = false;
        const res = evaluatePlatformCoherence(fx, 'windows');
        assert.equal(res.passed, false);
        assert.equal(res.status, 'failed');
        const chk6 = res.checks.find((c) => c.name === 'graphics-audio-math-integrity');
        assert.equal(chk6.passed, false);
        assert.match(chk6.details, /Canvas 2D toDataURL\(\) returned randomized/);
    }
    // 2b. WebGL readPixelsDeterministic = false -> MUST fail by default
    {
        const fx = structuredClone(baseWin);
        fx.webgl.readPixelsDeterministic = false;
        const res = evaluatePlatformCoherence(fx, 'windows');
        assert.equal(res.passed, false);
        const chk6 = res.checks.find((c) => c.name === 'graphics-audio-math-integrity');
        assert.equal(chk6.passed, false);
        assert.match(chk6.details, /WebGL readPixels\(\) returned randomized/);
    }
    // 2c. WebGL alpha / clearColor corruption (readPixelsDeterministic=true, readPixelsMatchesClearColor=false) -> MUST fail
    {
        const fx = structuredClone(baseWin);
        fx.webgl.readPixelsDeterministic = true;
        fx.webgl.readPixelsMatchesClearColor = false;
        const res = evaluatePlatformCoherence(fx, 'windows');
        assert.equal(res.passed, false);
        const chk6 = res.checks.find((c) => c.name === 'graphics-audio-math-integrity');
        assert.equal(chk6.passed, false);
        assert.match(chk6.details, /clearColor\(0\.2, 0\.4, 0\.6, 1\.0\)/);
    }
    // 2d. Null readback evidence (e.g. WebGL readPixels threw / Canvas readback returned null) under deterministic enforcement:
    //     null MUST NEVER be silently treated as true/passed (nor as false without distinguishing missing/failed readback);
    //     when enforceDeterministicGraphics is active and deterministicReadback / readPixelsDeterministic / readPixelsMatchesClearColor is explicitly null,
    //     Check 6 must NOT return a fake-green passed=true!
    for (const [nullLabel, nullMutator] of [
        ['canvas2d-deterministicReadback-null', (t) => { t.canvas2d.deterministicReadback = null; }],
        ['webgl-readPixelsDeterministic-null', (t) => { t.webgl.readPixelsDeterministic = null; }],
        ['webgl-readPixelsMatchesClearColor-null', (t) => { t.webgl.readPixelsMatchesClearColor = null; }]
    ]) {
        const fx = structuredClone(baseWin);
        nullMutator(fx);
        const res = evaluatePlatformCoherence(fx, 'windows', { enforceDeterministicGraphics: true });
        const chk6 = res.checks.find((c) => c.name === 'graphics-audio-math-integrity');
        assert.equal(
            chk6.passed,
            false,
            `${nullLabel}: explicit null readback evidence must NEVER pass as fake-green!`
        );
        assert.equal(chk6.status, 'not-tested', `${nullLabel}: pure null readback evidence must report not-tested`);
        assert.equal(res.status, 'incomplete', `${nullLabel}: pure null readback evidence must report incomplete`);
        assert.equal(res.passed, false, `${nullLabel}: overall coherence must NEVER pass as fake-green!`);
    }

    // 2d-ii. [P1-5 Regression] Non-boolean corruption on one WebGL readback field MUST NOT be masked by `null` on its sibling field!
    for (const [corruptLabel, corruptMutator, expectedRe] of [
        [
            'webgl-det-corrupt-with-clear-null',
            (t) => {
                t.webgl.readPixelsDeterministic = 'CORRUPT';
                t.webgl.readPixelsMatchesClearColor = null;
            },
            /WebGL deterministic readPixels evidence is invalid/
        ],
        [
            'webgl-clear-corrupt-with-det-null',
            (t) => {
                t.webgl.readPixelsDeterministic = null;
                t.webgl.readPixelsMatchesClearColor = 12345;
            },
            /WebGL deterministic readPixels evidence is invalid/
        ],
        [
            'canvas2d-det-corrupt-non-bool',
            (t) => {
                t.canvas2d.deterministicReadback = 'CORRUPT';
            },
            /Canvas 2D deterministicReadback evidence is invalid/
        ]
    ]) {
        const fx = structuredClone(baseWin);
        corruptMutator(fx);
        const res = evaluatePlatformCoherence(fx, 'windows', { enforceDeterministicGraphics: true });
        const chk6 = res.checks.find((c) => c.name === 'graphics-audio-math-integrity');
        assert.equal(chk6.passed, false, `${corruptLabel}: must fail`);
        assert.notEqual(chk6.status, 'not-tested', `${corruptLabel}: invalid evidence must NEVER downgrade to not-tested`);
        assert.equal(res.status, 'failed', `${corruptLabel}: overall status must be failed`);
        assert.match(chk6.details, expectedRe);
    }

    // 2d-iii. [P1-5 Regression] Explicit { enforceDeterministicGraphics: true } with undefined/omitted readback fields MUST NOT pass as fake-green!
    {
        const fx = structuredClone(baseWin);
        delete fx.canvas2d.deterministicReadback;
        delete fx.webgl.readPixelsDeterministic;
        delete fx.webgl.readPixelsMatchesClearColor;
        const res = evaluatePlatformCoherence(fx, 'windows', { enforceDeterministicGraphics: true });
        const chk6 = res.checks.find((c) => c.name === 'graphics-audio-math-integrity');
        assert.equal(chk6.passed, false, 'Explicit enforceDeterministicGraphics=true with omitted readback evidence must not pass');
        assert.equal(chk6.status, 'not-tested');
        assert.equal(res.status, 'incomplete');
    }

    // 2d-iv. [P1-5 Regression] Check 10 default voice with missing/null/invalid BCP-47 lang or malformed voice entries MUST fail!
    {
        const fx = structuredClone(baseWin);
        fx.navigator.language = 'ja-JP';
        fx.navigator.languages = ['ja-JP', 'ja'];
        fx.intl.locale = 'ja-JP';
        fx.worker.language = 'ja-JP';
        fx.worker.languages = ['ja-JP', 'ja'];
        fx.iframeParity.language = 'ja-JP';
        fx.iframeParity.languages = ['ja-JP', 'ja'];
        fx.speechVoices = [
            { name: 'CustomVoice', voiceURI: 'urn:custom', lang: null, default: true },
            { name: 123, default: true }
        ];
        const res = evaluatePlatformCoherence(fx, 'windows');
        const chk10 = res.checks.find((c) => c.name === 'speech-voices-coherence');
        assert.equal(chk10.passed, false, 'Default voice with null lang and malformed entry must fail Check 10');
        assert.equal(res.status, 'failed');
        assert.match(chk10.details, /missing or invalid BCP-47 lang|Malformed SpeechSynthesis/);
    }

    // 2e. Missing Canvas2D hash / zero pixelSampleSum / missing WebGL renderer / invalid audio / mismatched OS math hex -> MUST fail
    for (const [label, mutator] of [
        ['blank-canvas2d-zero-sum', (t) => { t.canvas2d.pixelSampleSum = 0; }],
        ['missing-canvas2d-hash', (t) => { t.canvas2d.fnv1aHash = ''; }],
        ['missing-webgl-extensions', (t) => { t.webgl.extensionsCount = 0; }],
        ['audio-zero-samplerate', (t) => { t.audio.sampleRate = 0; }],
        ['math-nan-probe', (t) => { t.mathPrecision.sin1e6 = NaN; }],
        [
            'windows-leaking-posix-math-hex',
            (t) => {
                const macHex = CAMOUFOX_COHERENCE_CONSTANTS.mathPrecisionSignatures.tan1e6.mac[0];
                const winHex = CAMOUFOX_COHERENCE_CONSTANTS.mathPrecisionSignatures.tan1e6.win[0];
                if (macHex !== winHex) {
                    t.mathPrecision.tan1e6 = hexToFloat64(macHex);
                    t.mathPrecision.hex.tan1e6 = macHex;
                    t.worker.math.tan1e6 = t.mathPrecision.tan1e6;
                } else {
                    t.mathPrecision.hex.sin1e6 = '0xdeadbeefcafebabe';
                }
            }
        ]
    ]) {
        const fx = structuredClone(baseWin);
        mutator(fx);
        const res = evaluatePlatformCoherence(fx, 'windows');
        const chk6 = res.checks.find((c) => c.name === 'graphics-audio-math-integrity');
        assert.equal(chk6.passed, false, `${label}: Check 6 must fail`);
        assert.equal(res.passed, false, `${label}: overall coherence must fail`);
    }
});

test(`Suite 4C (seed=${CHAOS_SEED}): 200-trial extreme malformed telemetry payload fuzzing & verify-camoufox-coherence --dry-run contract`, async () => {
    // 1. Non-object root telemetry must fail-closed with TypeError
    for (const invalidRoot of [null, undefined, false, 42, 'bad']) {
        assert.throws(() => evaluatePlatformCoherence(invalidRoot, 'windows'), TypeError);
    }

    // 2. auditProfileCoherence with missing/blank UA returns status='not-tested' without crashing
    for (const emptyPayload of [null, {}, { navigator: null }, { navigator: { userAgent: '   ' } }]) {
        const rep = await auditProfileCoherence({ evaluate: async () => emptyPayload }, 'windows');
        assert.equal(rep.passed, false);
        assert.equal(rep.status, 'not-tested');
        assert.equal(rep.reason, 'Browser navigator observations are unavailable');
    }

    // 3. 200 randomized adversarial mutations against a clean telemetry fixture:
    // Every adversarial corruption MUST return a structured report (never crash, never return passed=true!)
    const rng = createRng(CHAOS_SEED ^ 0x4c8812ef);
    const baseMac = makeCleanTelemetryFixture('mac', 'mac-mbp14-m3-pro-12c-18g', 'chaos-4c-mac');
    const corruptors = [
        (t) => { t.canvas2d = null; },
        (t) => { t.canvas2d = { available: true, fnv1aHash: 'abc', pixelSampleSum: 100, deterministicReadback: false }; },
        (t) => { t.webgl = 12345; },
        (t) => { if (t.webgl && typeof t.webgl === 'object') t.webgl.readPixelsDeterministic = false; else t.webgl = { available: true, unmaskedRenderer: 'Apple M3 Pro', extensionsCount: 5, readPixelsDeterministic: false }; },
        (t) => { if (t.webgl && typeof t.webgl === 'object') t.webgl.readPixelsMatchesClearColor = false; else t.webgl = { available: true, unmaskedRenderer: 'Apple M3 Pro', extensionsCount: 5, readPixelsDeterministic: true, readPixelsMatchesClearColor: false }; },
        (t) => { t.audio = 'broken'; },
        (t) => { t.mathPrecision = { sin1e6: Infinity, cos1e6: -Infinity, tan1e6: NaN, powPi: null, hex: 'not-obj' }; },
        (t) => { t.stackAndMediaHygiene = { isSecureContext: false, hasAtSignFormat: true, unpermittedLabelsLeaked: null }; },
        (t) => { t.stackAndMediaHygiene = { hasAtSignFormat: false, stack: 'Error\n    at eval (<anonymous>:1:1)' }; },
        (t) => { t.stackAndMediaHygiene = { hasAtSignFormat: true, unpermittedLabelsLeaked: true }; },
        (t) => { t.screen = { width: -100, height: NaN, mediaQueries: null }; },
        (t) => { t.worker = null; },
        (t) => { t.navigator.webdriver = true; },
        (t) => { t.navigator.userAgent = Object.create(null); },
        (t) => { t.webgl = { available: true, unmaskedRenderer: Object.create(null), extensionsCount: 5 }; },
        (t) => { t.speechVoices = [{ name: Object.create(null), voiceURI: Object.create(null) }]; },
        (t) => { t.canvas2d = { available: true, fnv1aHash: 'abc', pixelSampleSum: 100, deterministicReadback: null }; }
    ];

    // Non-crash exotic-object / Symbol / cyclic fuzzing on optional array/string slots
    {
        const exotic = structuredClone(baseMac);
        exotic.fonts = [Object.create(null), Symbol('font')];
        exotic.automationGlobals = [Object.create(null), Symbol('global')];
        exotic.speechVoices = [{ name: Object.create(null), voiceURI: Symbol('uri'), lang: Object.create(null), default: true }];
        exotic.navigator.oscpu = Object.create(null);
        exotic.extraCyclic = Object.create(null);
        exotic.extraCyclic.self = exotic.extraCyclic;
        const exoticReport = evaluatePlatformCoherence(exotic, 'macos');
        assert.equal(typeof exoticReport, 'object');
        assert.equal(exoticReport.checks.length, 17);
        assert.equal(exoticReport.passed, false);
    }

    // [P0-6a Regression] Shadowed `{ toString: null, valueOf: null }`, malicious throwing `toString()`,
    // null-prototype TypedArray (`Object.setPrototypeOf(new Uint8Array([65]), null)`), stateful single-shot getters,
    // throwing getters, and Map/Set preservation MUST NEVER throw `TypeError: Cannot convert object to primitive value`!
    {
        let getterReads = 0;
        const p06aPayloads = [
            {
                label: 'shadowed-toString-valueOf-null',
                mutate: (t) => {
                    t.extra = Symbol('trigger');
                    t.navigator.platform = { toString: null, valueOf: null };
                }
            },
            {
                label: 'throwing-toString-and-object-valueOf',
                mutate: (t) => {
                    t.navigator.platform = {
                        toString() {
                            throw new Error('hostile toString');
                        },
                        valueOf() {
                            return {};
                        }
                    };
                }
            },
            {
                label: 'null-prototype-Uint8Array',
                mutate: (t) => {
                    const u = new Uint8Array([65, 66]);
                    Object.setPrototypeOf(u, null);
                    t.navigator.platform = u;
                }
            },
            {
                label: 'stateful-single-shot-getter-and-throwing-getter',
                mutate: (t) => {
                    Object.defineProperty(t.navigator, 'platform', {
                        enumerable: true,
                        configurable: true,
                        get() {
                            getterReads += 1;
                            return getterReads === 1 ? 'MacIntel' : Object.create(null);
                        }
                    });
                    Object.defineProperty(t, 'hostileGetter', {
                        enumerable: true,
                        configurable: true,
                        get() {
                            throw new Error('boom');
                        }
                    });
                    t.extraMap = new Map([['k', Object.create(null)]]);
                    t.extraSet = new Set([Symbol('s')]);
                    t.fastStandardTypedArray = new Uint8Array(4096);
                }
            }
        ];

        for (const item of p06aPayloads) {
            const fx = structuredClone(baseMac);
            item.mutate(fx);
            const rep = evaluatePlatformCoherence(fx, 'macos');
            assert.equal(typeof rep, 'object', `${item.label}: must return structured coherence report without crashing`);
            assert.equal(rep.checks.length, 17);
        }
        assert.equal(getterReads, 1, 'Single-pass snapshot normalizer must read stateful getter at most once');
    }

    for (let trial = 0; trial < 200; trial++) {
        const mutated = structuredClone(baseMac);
        const count = rng.int(1, 4);
        for (let k = 0; k < count; k++) {
            rng.pick(corruptors)(mutated);
        }
        const report = evaluatePlatformCoherence(mutated, 'macos');
        assert.equal(typeof report, 'object');
        assert.equal(report.checks.length, 17);
        assert.equal(
            report.passed,
            false,
            `trial=${trial}: corrupted telemetry must NEVER pass as fake-green`
        );
        assert.ok(
            report.status === 'failed' || report.status === 'incomplete',
            `trial=${trial}: expected failed or incomplete, got ${report.status}`
        );
    }

    // 4. verify-camoufox-coherence.js CLI --dry-run execution contract
    const cliScriptPath = path.join(REPO_ROOT, 'fingerprint', 'scripts', 'verify-camoufox-coherence.js');
    const cliOut = execFileSync(process.execPath, [cliScriptPath, '--dry-run'], {
        cwd: REPO_ROOT,
        env: {
            ...process.env,
            GMAIL_CREATOR_STATE_DIR: isolatedStateDir,
            CAMOUFOX_STORAGE_DIR: isolatedStorageDir,
            CAMOUFOX_PROFILES_DIR: isolatedProfilesDir
        },
        encoding: 'utf8',
        timeout: 30000
    });
    assert.match(cliOut, /Synthetic negative control: PASS/);
    assert.match(cliOut, /Synthetic rule verification: PASS/);
});
