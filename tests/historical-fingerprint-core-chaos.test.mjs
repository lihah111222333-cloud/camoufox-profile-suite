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
    'CAMOUFOX_HEADLESS',
    'CAMERA_INJECT_URL',
    'CAMERA_INJECT_FPS'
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

const tmpRoot = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-hist-fp-chaos-'))
);
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
const stubBinDir = path.join(tmpRoot, 'stub-camoufox-bin');
for (const dir of [isolatedStateDir, isolatedStorageDir, isolatedProfilesDir, stubBinDir]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

const stubCamoufoxExe = path.join(
    stubBinDir,
    process.platform === 'win32' ? 'camoufox.exe' : 'camoufox'
);
fs.writeFileSync(stubCamoufoxExe, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
fs.writeFileSync(
    path.join(stubBinDir, 'version.json'),
    JSON.stringify({ version: '159.0', build: 'hist-fp-chaos-stub' }) + '\n',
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
delete process.env.CAMERA_INJECT_URL;
delete process.env.CAMERA_INJECT_FPS;

const { getStateDirectory, getDefaultProfilesDirectory } = await import(
    '../src/utils/state-paths.js'
);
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
    buildHardwareCoherenceAuditMeta,
    writeProfileStartPage,
    purgeStaleHudPayloads
} = await import('../desktop/browser-branding.mjs');
const { purgeLegacyBundledAppExtensions } = await import(
    '../desktop/scripts/stage-resources.mjs'
);
const {
    DEFAULTS: CAMERA_DEFAULTS,
    buildInitSource,
    resolveCameraOptions,
    installCameraInjection,
    cameraFirefoxPrefs
} = await import('../camera/inject/camoufox-camera.mjs');
const {
    buildCoherentLaunchSpec,
    resolveDefaultCanvasNoise,
    resolveEffectiveHardwareSpec,
    resolveCanonicalWebglDonor,
    assertCoherentCamouConfig
} = await import('../src/camoufox/launch-profile-builder.js');
const {
    USABLE_DEVICE_PRESET_CATALOG,
    resolveDeterministicDeviceProfile,
    sanitizeAdsPowerProfileToCoherentPreset,
    sanitizeZiniaoProfileToCoherentPreset
} = await import('../src/camoufox/device-presets.js');
const {
    CAMOUFOX_COHERENCE_CONSTANTS,
    evaluatePlatformCoherence
} = await import('../src/camoufox/coherence-auditor.js');
const {
    buildPatchedPreset,
    readWebgl,
    startWithCleanFingerprint,
    OR_SIMILAR_SUFFIX
} = await import('../farm/core/webgl-fp.js');
const {
    CHANNELS: HUMANIZE_CHANNELS,
    CHANNEL_PARTS: HUMANIZE_CHANNEL_PARTS,
    raw: humanizeRaw,
    myuri: humanizeMyuri,
    normalize: normalizeHumanize,
    drivenChannels
} = await import('camoufox/dist/humanize.js');
const {
    FILL_NEEDS_CLICK,
    pageFunction
} = await import('camoufox/dist/driver_defaults.js');
const { validate: validateCamoufoxCoherence } = await import('camoufox/dist/coherence.js');

const clientMod = await import('../src/camoufox/client.js');
const client = clientMod.default;

const serverMod = await import('../desktop/server.mjs');
const { __serverTestHooks: hooks } = serverMod;

test.after(async () => {
    try {
        await client.stopAllActiveProfiles('hist-fp-chaos-cleanup');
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
// Seeded Deterministic PRNG & Realistic 18-Dimension Browser VM Sandbox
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
        }
    };
}

function float64FromHex(hi, lo) {
    const b = new ArrayBuffer(8);
    const dv = new DataView(b);
    dv.setUint32(0, hi >>> 0, false);
    dv.setUint32(4, lo >>> 0, false);
    return dv.getFloat64(0, false);
}

const SM_POW_PI_NEG100 = float64FromHex(0x359cd906, 0x5a12ae75);
const SM_TAN_NEG_1E300 = float64FromHex(0xbff6be41, 0x1f37ac77);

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
            goto: async () => {},
            evaluate: async () => ({}),
            on: () => {},
            off: () => {}
        };
    };
    const makeContext = (opts = {}, browserRef = null) => {
        let closed = false;
        const pages = [];
        const initScripts = [];
        const exposedFns = new Map();
        const ctx = {
            _opts: opts,
            _initScripts: initScripts,
            _exposedFns: exposedFns,
            browser: () => browserRef,
            pages: () => pages.filter((p) => !p.isClosed()),
            newPage: async () => {
                const p = makePage();
                pages.push(p);
                return p;
            },
            addInitScript: async (script) => {
                initScripts.push(script);
            },
            exposeFunction: async (name, fn) => {
                exposedFns.set(name, fn);
            },
            route: async () => {},
            unroute: async () => {},
            setExtraHTTPHeaders: async () => {},
            storageState: async () => ({ cookies: [], origins: [] }),
            on: () => {},
            off: () => {},
            close: async () => {
                closed = true;
                for (const p of pages) await p.close();
            },
            isClosed: () => closed
        };
        return ctx;
    };

    const mod = {
        AsyncCamoufox: async (launchOpts = {}) => {
            launches.push(structuredClone({
                os: launchOpts.os,
                headless: launchOpts.headless,
                humanize: launchOpts.humanize,
                geoip: launchOpts.geoip,
                canvas_noise: launchOpts.canvas_noise,
                webgl_config: launchOpts.webgl_config || null,
                cpu: launchOpts.cpu || null,
                fingerprint_preset: launchOpts.fingerprint_preset || null,
                firefox_user_prefs: launchOpts.firefox_user_prefs || null,
                config: launchOpts.config || null
            }));
            let connected = true;
            const hostOsKey = launchOpts.os === 'macos' ? 'mac' : (launchOpts.os === 'linux' ? 'lin' : 'win');
            const browser = {
                _launchOpts: launchOpts,
                _camoufoxHostIdentity: launchOpts.canvas_noise
                    ? null
                    : [hostOsKey, launchOpts.webgl_config || ['HostVendor', 'HostRenderer']],
                isConnected: () => connected,
                contexts: () => [],
                on: () => {},
                off: () => {},
                newContext: async (ctxOpts = {}) => {
                    contexts.push({ browserLaunch: launchOpts, contextOpts: ctxOpts });
                    return makeContext(ctxOpts, browser);
                },
                newPage: async () => {
                    const ctx = makeContext({}, browser);
                    return ctx.newPage();
                },
                close: async () => {
                    connected = false;
                }
            };
            return browser;
        },
        AsyncNewContext: async (browser, ctxOpts = {}) => {
            // Replicate Camoufox utils.js contextIdentity strict guard when canvas_noise is false!
            const hostIdentity = browser._camoufoxHostIdentity;
            if (hostIdentity && ctxOpts.preset) {
                const [, gpu] = hostIdentity;
                const presetGpu = ctxOpts.preset.webgl || {};
                if (
                    gpu &&
                    (presetGpu.unmaskedVendor !== gpu[0] || presetGpu.unmaskedRenderer !== gpu[1])
                ) {
                    throw new Error(
                        `ValueError: This browser renders its canvas with GPU ${JSON.stringify(gpu)}; preset requested ${JSON.stringify([presetGpu.unmaskedVendor, presetGpu.unmaskedRenderer])}`
                    );
                }
            }
            contexts.push({ browserLaunch: browser._launchOpts, contextOpts: ctxOpts });
            return makeContext(ctxOpts, browser);
        }
    };
    client.setCamoufoxModule(mod);
    return { launches, contexts, makeContext };
}

function extractStartPageScript(html) {
    const match = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(match, 'start.html must contain an inline <script> block');
    return match[1];
}

function defaultEnvForPreset(preset, overrides = {}) {
    const targetOs = overrides.os ?? preset.os ?? 'windows';
    const uaMajor = overrides.uaMajor ?? 159;
    const defaultUa =
        targetOs === 'macos'
            ? `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:${uaMajor}.0) Gecko/20100101 Firefox/${uaMajor}.0`
            : targetOs === 'linux'
              ? `Mozilla/5.0 (X11; Linux x86_64; rv:${uaMajor}.0) Gecko/20100101 Firefox/${uaMajor}.0`
              : `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:${uaMajor}.0) Gecko/20100101 Firefox/${uaMajor}.0`;
    const defaultPlatform =
        targetOs === 'macos' ? 'MacIntel' : targetOs === 'linux' ? 'Linux x86_64' : 'Win32';
    const defaultAppVersion =
        targetOs === 'macos' ? '5.0 (Macintosh)' : targetOs === 'linux' ? '5.0 (X11)' : '5.0 (Windows)';
    const defaultOscpu =
        targetOs === 'macos'
            ? 'Intel Mac OS X 10.15'
            : targetOs === 'linux'
              ? 'Linux x86_64'
              : 'Windows NT 10.0; Win64; x64';
    const defaultVoices =
        targetOs === 'macos'
            ? [{ name: 'Samantha', voiceURI: 'urn:moz-tts:osx:com.apple.voice.compact.en-US.Samantha', lang: 'en-US', default: true }]
            : targetOs === 'linux'
              ? [{ name: 'English (America)', voiceURI: 'urn:moz-tts:speechd:English%20(America)?en-US', lang: 'en-US', default: true }]
              : [{ name: 'Microsoft David', voiceURI: 'urn:moz-tts:sapi:Microsoft David', lang: 'en-US', default: true }];
    const screenW = overrides.screenW ?? preset.screen?.width ?? 1920;
    const screenH = overrides.screenH ?? preset.screen?.height ?? 1080;
    const availW = overrides.availW ?? preset.screen?.availWidth ?? screenW;
    const availH = overrides.availH ?? preset.screen?.availHeight ?? (screenH - 40);
    const colorDepth = overrides.colorDepth ?? (targetOs === 'macos' ? 30 : 24);
    const dpr = overrides.devicePixelRatio ?? preset.screen?.devicePixelRatio ?? (targetOs === 'macos' ? 2 : 1);
    const outerW = overrides.outerWidth ?? Math.min(1280, availW);
    const outerH = overrides.outerHeight ?? Math.min(800, availH);
    const innerW = overrides.innerWidth ?? outerW;
    const innerH = overrides.innerHeight ?? Math.max(300, outerH - 85);
    return {
        targetOs,
        userAgent: overrides.userAgent ?? defaultUa,
        platform: overrides.platform ?? defaultPlatform,
        appVersion: overrides.appVersion ?? defaultAppVersion,
        oscpu: overrides.oscpu ?? defaultOscpu,
        vendor: overrides.vendor ?? '',
        hardwareConcurrency: overrides.hardwareConcurrency ?? preset.hardwareConcurrency ?? 8,
        maxTouchPoints: overrides.maxTouchPoints ?? (typeof preset.maxTouchPoints === 'number' ? preset.maxTouchPoints : 0),
        language: overrides.language ?? 'en-US',
        languages: overrides.languages ?? ['en-US', 'en'],
        webdriver: overrides.webdriver ?? false,
        pdfViewerEnabled: overrides.pdfViewerEnabled ?? true,
        cookieEnabled: overrides.cookieEnabled ?? true,
        screen: overrides.screen ?? {
            width: screenW,
            height: screenH,
            availWidth: availW,
            availHeight: availH,
            colorDepth,
            pixelDepth: overrides.pixelDepth ?? colorDepth
        },
        devicePixelRatio: dpr,
        outerWidth: outerW,
        outerHeight: outerH,
        innerWidth: innerW,
        innerHeight: innerH,
        voices: overrides.voices ?? defaultVoices,
        audioSampleRate: overrides.audioSampleRate ?? (targetOs === 'macos' ? 48000 : 44100),
        webgl: {
            vendor: preset.webgl?.unmaskedVendor ?? 'Google Inc. (Intel)',
            renderer: preset.webgl?.unmaskedRenderer ?? 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)',
            ...(overrides.webgl || {})
        }
    };
}

async function runStartPageAuditInVm(html, preset, overrides = {}) {
    const cfg = defaultEnvForPreset(preset, overrides);
    const scriptBody = extractStartPageScript(html);

    let canvasCallSeq = 0;
    const elements = new Map();
    const makeCanvas2d = () => {
        let currentFont = '';
        return {
            fillStyle: '',
            get font() {
                return currentFont;
            },
            set font(v) {
                currentFont = String(v || '');
            },
            fillRect() {},
            fillText() {},
            getImageData() {
                const buf = new Uint8ClampedArray(240 * 60 * 4);
                if (!overrides.blankCanvas) {
                    buf[0] = 255;
                    buf[1] = 102;
                    buf[2] = 0;
                    buf[3] = 255;
                }
                return { data: buf };
            },
            measureText(txt) {
                if (typeof overrides.measureText === 'function') {
                    return { width: overrides.measureText(currentFont, txt) };
                }
                return { width: 500 };
            }
        };
    };

    const makeWebglCtx = (glSpec) => {
        let readCall = 0;
        return {
            VENDOR: 0x1f00,
            RENDERER: 0x1f01,
            MAX_TEXTURE_SIZE: 0x0d33,
            MAX_CUBE_MAP_TEXTURE_SIZE: 0x851c,
            MAX_RENDERBUFFER_SIZE: 0x84e8,
            MAX_VIEWPORT_DIMS: 0x0d3a,
            ALIASED_LINE_WIDTH_RANGE: 0x846e,
            MAX_VERTEX_ATTRIBS: 0x8869,
            MAX_COMBINED_TEXTURE_IMAGE_UNITS: 0x8b4d,
            MAX_VARYING_VECTORS: 0x8dfc,
            FRAGMENT_SHADER: 0x8b30,
            HIGH_FLOAT: 0x8df2,
            COLOR_BUFFER_BIT: 0x4000,
            RGBA: 0x1908,
            UNSIGNED_BYTE: 0x1401,
            getSupportedExtensions() {
                return glSpec.extensions ?? ['WEBGL_debug_renderer_info', 'OES_texture_float'];
            },
            getShaderPrecisionFormat() {
                return { rangeMin: 127, rangeMax: 127, precision: glSpec.highFloatPrecision ?? 23 };
            },
            getExtension(ext) {
                if (ext === 'WEBGL_debug_renderer_info') {
                    return { UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246 };
                }
                return null;
            },
            getParameter(param) {
                if (param === 0x9245 || param === 0x1f00) return glSpec.vendor;
                if (param === 0x9246 || param === 0x1f01) return glSpec.renderer;
                if (param === 0x0d33) return glSpec.maxTextureSize ?? 16384;
                if (param === 0x851c) return glSpec.maxCubeMapTextureSize ?? 16384;
                if (param === 0x84e8) return glSpec.maxRenderbufferSize ?? 16384;
                if (param === 0x0d3a) return glSpec.maxViewportDims ?? [16384, 16384];
                if (param === 0x846e) return glSpec.aliasedLineWidthRange ?? [1, 1];
                if (param === 0x8869) return glSpec.maxVertexAttribs ?? 16;
                if (param === 0x8b4d) return glSpec.maxCombinedTextureImageUnits ?? 32;
                if (param === 0x8dfc) return glSpec.maxVaryingVectors ?? 30;
                return null;
            },
            clearColor() {},
            clear() {},
            readPixels(_x, _y, _w, _h, _f, _t, out) {
                readCall += 1;
                const alphaVal = glSpec.alphaByte ?? 255;
                const drift = glSpec.nonDeterministicReadPixels ? readCall : 0;
                for (let i = 0; i < out.length; i += 4) {
                    out[i] = 51 + drift;
                    out[i + 1] = 102;
                    out[i + 2] = 153;
                    out[i + 3] = alphaVal;
                }
            }
        };
    };

    let iframeWindowRef = null;
    const makeEl = (id = '', tag = 'div') => {
        const lower = String(tag || 'div').toLowerCase();
        const sbWidth = overrides.scrollbarWidth ?? 15;
        return {
            id,
            tagName: lower.toUpperCase(),
            textContent: '',
            innerHTML: '',
            dataset: {},
            style: {},
            ...(lower === 'div'
                ? { offsetWidth: 100, clientWidth: 100 - sbWidth }
                : {}),
            ...(lower === 'iframe' || lower === 'object'
                ? {
                      get contentWindow() {
                          return overrides.iframeWindow !== undefined ? overrides.iframeWindow : iframeWindowRef;
                      }
                  }
                : {}),
            setAttribute() {},
            getContext(kind) {
                if (kind === '2d') return makeCanvas2d();
                if (kind === 'webgl2' || kind === 'webgl' || kind === 'experimental-webgl') {
                    return makeWebglCtx(cfg.webgl);
                }
                return null;
            },
            toDataURL() {
                canvasCallSeq += 1;
                if (overrides.nonDeterministicCanvas) {
                    return `data:image/png;base64,NOISE_${canvasCallSeq}`;
                }
                return 'data:image/png;base64,DETERMINISTIC_AAAA';
            }
        };
    };
    for (const id of ['live-audit-pill', 'audit-summary-bar', 'audit-checks-grid']) {
        elements.set(id, makeEl(id));
    }

    let getCurrentPositionCalls = 0;
    let getUserMediaCalls = 0;

    const perms = overrides.permissions ?? {
        geolocation: 'prompt',
        camera: 'prompt',
        microphone: 'prompt'
    };

    const enumerateDevicesFn = async function enumerateDevices() {
        return (
            overrides.mediaDevicesList ?? [
                { kind: 'videoinput', label: '', deviceId: '', groupId: '' },
                { kind: 'audioinput', label: '', deviceId: '', groupId: '' }
            ]
        );
    };
    const getUserMediaFn = async function getUserMedia() {
        getUserMediaCalls += 1;
        throw new Error('NotAllowedError');
    };
    const mediaDevicesObj = {
        enumerateDevices: enumerateDevicesFn,
        getUserMedia: getUserMediaFn
    };
    const permissionsObj = {
        async query({ name }) {
            if (overrides.permissionsThrow) throw new Error('Permissions query rejected');
            return { state: perms[name] ?? 'prompt' };
        }
    };
    const geolocationObj = {
        getCurrentPosition() {
            getCurrentPositionCalls += 1;
        }
    };

    const tzId = overrides.timezone ?? 'America/New_York';
    const localeId = overrides.intlLocale ?? 'en-US';
    const sandboxDate = class MockDate extends Date {
        getTimezoneOffset() {
            return overrides.timezoneOffsetMin ?? 300;
        }
        toString() {
            return overrides.dateString ?? 'Fri Dec 11 2026 12:00:00 GMT-0500 (Eastern Standard Time)';
        }
    };
    const makeIntlMock = (loc = localeId, tz = tzId, numLoc = localeId) => ({
        DateTimeFormat: function DateTimeFormat(_l, opts) {
            return {
                resolvedOptions: () => ({ locale: loc, timeZone: tz }),
                formatToParts: () => [{ type: 'timeZoneName', value: overrides.tzShortOffset ?? 'GMT-5' }],
                ...(opts ? {} : {})
            };
        },
        NumberFormat: function NumberFormat() {
            return { resolvedOptions: () => ({ locale: numLoc }) };
        },
        Collator: function Collator() {
            return { resolvedOptions: () => ({ locale: loc }) };
        },
        PluralRules: function PluralRules() {
            return { resolvedOptions: () => ({ locale: loc }) };
        }
    });
    const sandboxIntl = overrides.intlMock ?? makeIntlMock();

    const sandboxMath = overrides.useCorruptedMath
        ? Object.create(Math, {
              sin: { value: () => 0.123456789, configurable: true }
          })
        : Object.create(Math, {
              pow: {
                  value: (x, y) => (x === Math.PI && y === -100 ? SM_POW_PI_NEG100 : Math.pow(x, y)),
                  configurable: true
              },
              tan: {
                  value: (x) => (x === -1e300 ? SM_TAN_NEG_1E300 : Math.tan(x)),
                  configurable: true
              }
          });

    const audioState = overrides.audioState ?? 'running';
    const audioOutputLatency = overrides.audioOutputLatency ?? 0.012;
    const audioResumeState = overrides.audioResumeState ?? null;
    const audioResumeDelayMs = overrides.audioResumeDelayMs ?? 0;

    class MockAudioContext {
        constructor() {
            this.state = audioState;
            this.sampleRate = cfg.audioSampleRate;
            this.outputLatency = audioOutputLatency;
            this.destination = overrides.audioDestination ?? { maxChannelCount: 2, channelCount: 2 };
            this._listeners = new Map();
        }
        addEventListener(type, fn) {
            if (!this._listeners.has(type)) this._listeners.set(type, new Set());
            this._listeners.get(type).add(fn);
        }
        removeEventListener(type, fn) {
            this._listeners.get(type)?.delete(fn);
        }
        async resume() {
            if (audioResumeDelayMs > 0) {
                await new Promise((r) => setTimeout(r, audioResumeDelayMs));
            }
            if (audioResumeState) {
                this.state = audioResumeState;
            }
            for (const fn of this._listeners.get('statechange') || []) {
                try {
                    fn();
                } catch {}
            }
        }
        async close() {}
    }

    const blobStore = new Map();
    class MockBlob {
        constructor(parts) {
            this._code = Array.isArray(parts) ? parts.join('') : String(parts || '');
        }
    }
    const MockURL = {
        createObjectURL(blob) {
            const u = 'blob:hist-chaos-' + Math.random().toString(36).slice(2);
            blobStore.set(u, blob?._code || '');
            return u;
        },
        revokeObjectURL(u) {
            blobStore.delete(u);
        }
    };
    class MockWorker {
        constructor(url) {
            this._code = blobStore.get(url) || '';
            this.onmessage = null;
            this.onerror = null;
        }
        postMessage(msg) {
            setTimeout(() => {
                if (overrides.workerTimeout) return;
                try {
                    const workerNav = {
                        userAgent: cfg.userAgent,
                        platform: cfg.platform,
                        hardwareConcurrency: cfg.hardwareConcurrency,
                        language: cfg.language,
                        languages: cfg.languages,
                        webdriver: cfg.webdriver,
                        ...(overrides.hasWebSerial ? { serial: {} } : {}),
                        ...(overrides.workerNavigator || {})
                    };
                    const workerSelf = {
                        navigator: workerNav,
                        Intl: overrides.workerIntl ?? sandboxIntl,
                        Math: overrides.workerMath ?? sandboxMath,
                        Array,
                        Boolean,
                        onmessage: null,
                        postMessage: (payload) => {
                            this.onmessage?.({ data: payload });
                        },
                        ...(overrides.workerSelf || {})
                    };
                    workerSelf.self = workerSelf;
                    const wCtx = vm.createContext(workerSelf);
                    vm.runInContext(this._code, wCtx);
                    workerSelf.onmessage?.({ data: msg });
                } catch (err) {
                    this.onerror?.(err);
                }
            }, 1);
        }
        terminate() {}
    }

    const matchMediaFn =
        overrides.matchMedia ??
        ((query) => {
            const q = String(query || '').trim();
            if (q === '(color-gamut: rec2020)') return { matches: false };
            if (q === '(color-gamut: p3)') return { matches: cfg.targetOs !== 'macos' ? false : Boolean(overrides.macP3Leak) };
            if (q === '(dynamic-range: high)') return { matches: false };
            if (q === '(orientation: portrait)') return { matches: false };
            if (q === '(pointer: coarse)') return { matches: false };
            return { matches: true };
        });

    let perfCounter = 100;
    const perfNowFn = {
        now() {
            if (overrides.nonMonotonicPerf) {
                perfCounter -= 5;
                return perfCounter;
            }
            perfCounter += 0.25;
            return perfCounter;
        }
    }.now;
    class MockPerformance {}
    Object.defineProperty(MockPerformance.prototype, 'now', {
        value: perfNowFn,
        writable: true,
        configurable: true
    });
    const perfInstance = Object.assign(new MockPerformance(), {
        timeOrigin: 1700000000000
    });

    const rtcCandidates =
        overrides.rtcCandidates ?? [
            'candidate:0 1 UDP 2122252543 a1b2c3d4-e5f6-4789-9abc-def012345678.local 54321 typ host'
        ];
    class MockRTCPeerConnection {
        createDataChannel() {}
        async createOffer() {
            return { sdp: '' };
        }
        async setLocalDescription() {
            setTimeout(() => {
                for (const cand of rtcCandidates) {
                    this.onicecandidate?.({ candidate: { candidate: cand } });
                }
                this.onicecandidate?.({ candidate: null });
            }, 1);
        }
        close() {}
    }

    const webgpuAdapter =
        overrides.webgpu !== undefined
            ? overrides.webgpu
            : cfg.targetOs === 'linux'
              ? undefined
              : null;
    const gpuRequestAdapterFn = async function requestAdapter() {
        return webgpuAdapter;
    };

    const sandbox = {
        console,
        setTimeout,
        clearTimeout,
        setInterval,
        clearInterval,
        Promise,
        Math: sandboxMath,
        Date: sandboxDate,
        Number,
        String,
        Boolean,
        Array,
        Object,
        Set,
        Symbol,
        Uint8Array,
        ArrayBuffer,
        DataView,
        RegExp,
        TypeError,
        Error: overrides.customErrorClass ?? Error,
        Intl: sandboxIntl,
        Blob: MockBlob,
        URL: MockURL,
        Worker: MockWorker,
        Performance: MockPerformance,
        performance: perfInstance,
        RTCPeerConnection: MockRTCPeerConnection,
        ReportingObserver: function ReportingObserver() {},
        AudioContext: MockAudioContext,
        speechSynthesis: {
            getVoices: () => cfg.voices
        },
        screen: cfg.screen,
        devicePixelRatio: cfg.devicePixelRatio,
        outerWidth: cfg.outerWidth,
        outerHeight: cfg.outerHeight,
        innerWidth: cfg.innerWidth,
        innerHeight: cfg.innerHeight,
        screenX: 20,
        mozInnerScreenX: 20,
        length: 0,
        matchMedia: matchMediaFn,
        document: {
            readyState: 'complete',
            body: {
                appendChild(el) {
                    if (el && el.tagName === 'IFRAME') {
                        sandbox[sandbox.length] = el.contentWindow;
                        sandbox.length += 1;
                    }
                },
                removeChild(el) {
                    if (el && el.tagName === 'IFRAME' && sandbox.length > 0) {
                        sandbox.length -= 1;
                        delete sandbox[sandbox.length];
                    }
                }
            },
            createElement: (tag) => makeEl('', tag),
            getElementById: (id) => elements.get(id) || null,
            addEventListener() {},
            ...(overrides.extraDocument || {})
        },
        __navBacking: {
            userAgent: cfg.userAgent,
            appVersion: cfg.appVersion,
            platform: cfg.platform,
            vendor: cfg.vendor,
            oscpu: cfg.oscpu,
            hardwareConcurrency: cfg.hardwareConcurrency,
            maxTouchPoints: cfg.maxTouchPoints,
            language: cfg.language,
            languages: cfg.languages,
            webdriver: cfg.webdriver,
            pdfViewerEnabled: cfg.pdfViewerEnabled,
            cookieEnabled: cfg.cookieEnabled,
            mediaDevices: mediaDevicesObj,
            permissions: permissionsObj,
            geolocation: geolocationObj,
            ...(webgpuAdapter !== undefined ? { gpu: { requestAdapter: gpuRequestAdapterFn } } : {}),
            ...(overrides.hasWebSerial ? { serial: {} } : {}),
            ...(overrides.storageEstimate !== undefined
                ? {
                      storage: {
                          async estimate() {
                              return overrides.storageEstimate;
                          }
                      }
                  }
                : {}),
            ...(overrides.extraNavBacking || {})
        },
        ...(overrides.extraWindow || {})
    };
    sandbox.window = sandbox;

    const ctx = vm.createContext(sandbox);
    // Construct authentic WebIDL Navigator prototype inside VM realm so brand checks,
    // prototype descriptors, and cross-realm iframe checks behave identically to Firefox Gecko!
    vm.runInContext(
        `
        const __origToString = Function.prototype.toString;
        const __nativeMark = new WeakSet();
        const __navStore = __navBacking;
        delete globalThis.__navBacking;
        globalThis.__markNative = (fn) => { if (typeof fn === 'function') __nativeMark.add(fn); return fn; };
        Function.prototype.toString = function toString() {
            if (__nativeMark.has(this)) return 'function ' + (this.name || '') + '() { [native code] }';
            return __origToString.call(this);
        };
        __markNative(Function.prototype.toString);
        __markNative(RTCPeerConnection);
        __markNative(ReportingObserver);
        __markNative(Performance.prototype.now);

        function Navigator() {}
        const __getterProps = [
            'userAgent', 'appVersion', 'platform', 'vendor', 'oscpu',
            'hardwareConcurrency', 'maxTouchPoints', 'language', 'languages',
            'webdriver', 'pdfViewerEnabled', 'cookieEnabled',
            'mediaDevices', 'permissions', 'geolocation'
        ];
        if ('gpu' in __navStore) __getterProps.push('gpu');
        if ('serial' in __navStore) __getterProps.push('serial');
        if ('storage' in __navStore) __getterProps.push('storage');
        for (const k of Object.keys(__navStore)) {
            if (!__getterProps.includes(k)) __getterProps.push(k);
        }
        for (const prop of __getterProps) {
            const holder = {
                get [prop]() {
                    if (!(this instanceof Navigator)) throw new TypeError('Illegal invocation');
                    return __navStore[prop];
                }
            };
            const desc = Object.getOwnPropertyDescriptor(holder, prop);
            __markNative(desc.get);
            Object.defineProperty(Navigator.prototype, prop, {
                get: desc.get,
                enumerable: true,
                configurable: true
            });
        }
        globalThis.Navigator = Navigator;
        globalThis.navigator = new Navigator();
        if (navigator.gpu && navigator.gpu.requestAdapter) __markNative(navigator.gpu.requestAdapter);
        `,
        ctx
    );

    if (!overrides.nonNativeEnumerateDevices) {
        vm.runInContext('__markNative(navigator.mediaDevices.enumerateDevices);', ctx);
    }
    if (!overrides.nonNativeGetUserMedia) {
        vm.runInContext('__markNative(navigator.mediaDevices.getUserMedia);', ctx);
    }

    // Default coherent iframe contentWindow sharing same Navigator prototype shape unless overridden
    iframeWindowRef = {
        Function: vm.runInContext('Function', ctx),
        Navigator: vm.runInContext('Navigator', ctx),
        navigator: vm.runInContext('new Navigator()', ctx),
        Performance: MockPerformance,
        performance: perfInstance,
        screen: cfg.screen,
        devicePixelRatio: cfg.devicePixelRatio,
        document: {
            createElement: (t) => makeEl('', t)
        },
        ...(overrides.iframeOverrides || {})
    };

    if (typeof overrides.beforeRun === 'function') {
        overrides.beforeRun(ctx, sandbox);
    }

    const instrumentedScript = scriptBody
        .replace('const checks = [];', 'const checks = []; globalThis.__capturedChecks = checks;')
        .replace('__scheduleSelfAudit();', '');

    vm.runInContext(instrumentedScript, ctx);
    await vm.runInContext('runLiveSelfAudit()', ctx);

    return {
        checks: Array.from(ctx.__capturedChecks || []),
        getCurrentPositionCalls,
        getUserMediaCalls,
        pillText: elements.get('live-audit-pill')?.textContent || '',
        summaryText: elements.get('audit-summary-bar')?.textContent || ''
    };
}

// ===========================================================================
// Suite 1 (6e1292f + 5c2afa1 + 705bfe5): Hardware Units, XSS/Secret Hygiene,
// Stale HUD Secret File Purge & Legacy App-Global Extension Purge
// ===========================================================================

test(`Suite 1A (seed=${CHAOS_SEED}): [6e1292f + 5c2afa1 + 705bfe5] hardware core/RAM/Storage units, inline script XSS/Unicode separator escaping & secret stripping`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x6e1292f);
    const suiteDir = path.join(tmpRoot, 'suite-1a-branding');
    fs.mkdirSync(suiteDir, { recursive: true, mode: 0o700 });

    // 1. Verify SuiteLabView.tsx bilingual unit contract from 6e1292f
    const suiteLabSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'fingerprint/desktop/src/components/donut/SuiteLabView.tsx'),
        'utf8'
    );
    assert.match(
        suiteLabSrc,
        /isZh\s*\?\s*`\$\{p\.hardwareConcurrency\}\s*核`\s*:\s*`\$\{p\.hardwareConcurrency\}\s*Cores`/,
        'SuiteLabView.tsx must render bilingual 核 / Cores unit'
    );
    assert.match(
        suiteLabSrc,
        /isZh\s*\?\s*`\$\{p\.ramGb\}\s*GB\s*内存`\s*:\s*`\$\{p\.ramGb\}\s*GB\s*RAM`/,
        'SuiteLabView.tsx must render bilingual GB 内存 / GB RAM unit'
    );
    assert.match(
        suiteLabSrc,
        /isZh\s*\?\s*`\$\{p\.storageGb\}\s*GB\s*存储`\s*:\s*`\$\{p\.storageGb\}\s*GB\s*Storage`/,
        'SuiteLabView.tsx must render bilingual GB 存储 / GB Storage unit'
    );
    assert.doesNotMatch(
        suiteLabSrc,
        /\$\{(?:p|selectedPreset)\.hardwareConcurrency\}T\b/,
        'SuiteLabView.tsx must never regress to legacy <N>T core suffix'
    );

    // 2. Seeded adversarial profile fuzzing across macOS / Windows / Linux presets
    const adversarialPayloads = [
        '</script><script>globalThis.__XSS_PWNED__=1;</script>',
        'LineSep\u2028ParaSep\u2029End',
        '"><img src=x onerror=alert(1)> & <!-- comment -->',
        "O'Reilly`s ${process.exit(1)} \\u003c/script\\u003e"
    ];

    for (let i = 0; i < 24; i += 1) {
        const preset = rng.pick(USABLE_DEVICE_PRESET_CATALOG);
        const profDir = path.join(suiteDir, `prof-${i}`);
        fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });

        const secretPw = `Pw#Secret_${i}_998877!`;
        const secretTotp = `JBSWY3DPEHPK3PX${i}`;
        const secretRpc = `rpc_tok_${i}_deadbeef`;
        const secretKnock = `knock_tok_${i}_cafebabe`;
        const advText = adversarialPayloads[i % adversarialPayloads.length];

        const startPath = writeProfileStartPage(profDir, {
            profile: {
                id: `chaos-brand-${i}`,
                serial_number: i + 1,
                name: `Env-${i} ${advText}`,
                notes: `Note ${advText}`,
                account_email: `user${i}@example.com`,
                account_password: secretPw,
                account_totp: secretTotp,
                password: secretPw,
                totp: secretTotp,
                secret: `raw_secret_${i}`,
                rpcToken: secretRpc,
                knockToken: secretKnock,
                start_urls: ['https://accounts.google.com/ServiceLogin']
            },
            preset,
            proxyLabel: `us-exit-${i}.isp.net:1080 ${advText}`,
            expectedSpec: {
                browserKind: 'camoufox',
                os: preset.os,
                cores: preset.hardwareConcurrency,
                ramGb: preset.ramGb,
                storageGb: preset.storageGb,
                gpuVendor: preset.webgl?.unmaskedVendor,
                gpuRenderer: preset.webgl?.unmaskedRenderer,
                account_password: secretPw,
                account_totp: secretTotp,
                rpcToken: secretRpc,
                knockToken: secretKnock
            }
        });

        const html = fs.readFileSync(startPath, 'utf8');

        // 6e1292f: Hardware core & RAM labels in start.html
        assert.ok(
            html.includes(`${preset.hardwareConcurrency} 核`),
            `start.html missing "${preset.hardwareConcurrency} 核" for ${preset.presetId}`
        );
        assert.ok(
            html.includes(`${preset.ramGb} GB 内存`),
            `start.html missing "${preset.ramGb} GB 内存" for ${preset.presetId}`
        );
        assert.doesNotMatch(
            html,
            new RegExp(`\\b${preset.hardwareConcurrency}T\\b`),
            `start.html regressed to legacy "${preset.hardwareConcurrency}T" suffix`
        );

        // 5c2afa1 & 705bfe5: Zero plaintext secrets anywhere in start.html
        for (const forbidden of [secretPw, secretTotp, secretRpc, secretKnock, `raw_secret_${i}`]) {
            assert.equal(
                html.includes(forbidden),
                false,
                `Plaintext secret "${forbidden}" leaked into start.html!`
            );
        }

        // Zero </script> breakout & zero unescaped U+2028/U+2029 inside inline <script>
        assert.equal((html.match(/<script>/gi) || []).length, 1, 'Expected exactly 1 <script> tag');
        assert.equal((html.match(/<\/script>/gi) || []).length, 1, 'Expected exactly 1 </script> tag');
        const scriptBody = extractStartPageScript(html);
        assert.equal(scriptBody.includes('\u2028'), false, 'Unescaped U+2028 leaked into inline <script>');
        assert.equal(scriptBody.includes('\u2029'), false, 'Unescaped U+2029 leaked into inline <script>');

        // Syntax-validate the inline script & verify __XSS_PWNED__ never executes
        const parseProbe = { __XSS_PWNED__: 0 };
        assert.doesNotThrow(() => new vm.Script(scriptBody), 'Inline start.html <script> failed JS syntax parse');
        assert.equal(parseProbe.__XSS_PWNED__, 0);

        // External links must never use target="_self" and must enforce target="_blank" + noopener noreferrer
        assert.equal(html.includes('target="_self"'), false, 'start.html must not contain target="_self"');
        const anchorTags = html.match(/<a\s+[^>]*href="https?:\/\/[^"]+"[^>]*>/gi) || [];
        assert.ok(anchorTags.length >= 1, 'Expected external quick-link anchors in start.html');
        for (const tag of anchorTags) {
            assert.match(tag, /target="_blank"/i, `Anchor missing target="_blank": ${tag}`);
            assert.match(tag, /rel="noopener noreferrer"/i, `Anchor missing rel="noopener noreferrer": ${tag}`);
        }
    }
});

test('Suite 1B: [5c2afa1 + 705bfe5] purgeStaleHudPayloads symlink/TTL boundary safety & purgeLegacyBundledAppExtensions idempotency', () => {
    const hudDir = path.join(tmpRoot, 'suite-1b-hud');
    const outsideDir = path.join(tmpRoot, 'suite-1b-outside');
    fs.mkdirSync(hudDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(outsideDir, { recursive: true, mode: 0o700 });

    const nowMs = 1_800_000_000_000;
    const maxAgeMs = 20_000;

    const stale1 = path.join(hudDir, '.hud-1001-1799999900000-aaaa1111.json');
    const staleExactBoundary = path.join(hudDir, '.hud-1002-1799999980000-bbbb2222.json');
    const freshYoung = path.join(hudDir, '.hud-1003-1799999995000-cccc3333.json');
    const unrelatedJson = path.join(hudDir, 'profiles-state.json');
    const hudSubdir = path.join(hudDir, '.hud-dir-trap.json');
    const outsideCanary = path.join(outsideDir, 'canary-secret.json');
    const hudSymlink = path.join(hudDir, '.hud-symlink-trap.json');

    for (const f of [stale1, staleExactBoundary, freshYoung, unrelatedJson, outsideCanary]) {
        fs.writeFileSync(f, '{"canary":true}\n', { mode: 0o600 });
    }
    fs.mkdirSync(hudSubdir, { mode: 0o700 });
    fs.symlinkSync(outsideCanary, hudSymlink);

    const setMtimeMs = (filePath, tsMs) => {
        const sec = tsMs / 1000;
        fs.utimesSync(filePath, sec, sec);
    };
    setMtimeMs(stale1, nowMs - 60_000);
    setMtimeMs(staleExactBoundary, nowMs - maxAgeMs);
    setMtimeMs(freshYoung, nowMs - (maxAgeMs - 2_000));
    setMtimeMs(unrelatedJson, nowMs - 120_000);
    setMtimeMs(outsideCanary, nowMs - 120_000);

    const removedCount = purgeStaleHudPayloads(hudDir, { maxAgeMs, nowMs });
    assert.equal(removedCount, 2, 'Expected exactly stale1 and exact-boundary .hud-*.json to be purged');
    assert.equal(fs.existsSync(stale1), false);
    assert.equal(fs.existsSync(staleExactBoundary), false);
    assert.equal(fs.existsSync(freshYoung), true, 'Fresh .hud-*.json below maxAgeMs must survive');
    assert.equal(fs.existsSync(unrelatedJson), true, 'Unrelated .json must never be deleted');
    assert.equal(fs.existsSync(hudSubdir), true, 'Directory matching .hud-*.json must not be unlinked');
    assert.equal(fs.lstatSync(hudSymlink).isSymbolicLink(), true, 'Symlink .hud-*.json must be skipped');
    assert.equal(fs.existsSync(outsideCanary), true, 'Symlink target canary must remain untouched');
    assert.equal(purgeStaleHudPayloads(path.join(tmpRoot, 'non-existent-hud-dir')), 0);

    // App bundle & flat runtime legacy google-qr-sms-helper extension purge chaos
    for (const addonKind of ['symlink', 'file', 'dir']) {
        const fakeApp = path.join(tmpRoot, `Camoufox-${addonKind}.app`);
        const resDir = path.join(fakeApp, 'Contents', 'Resources');
        const macExe = path.join(fakeApp, 'Contents', 'MacOS', 'camoufox');
        fs.mkdirSync(path.join(resDir, 'addons'), { recursive: true });
        fs.mkdirSync(path.join(resDir, 'browser', 'extensions'), { recursive: true });
        fs.mkdirSync(path.join(resDir, 'distribution', 'extensions'), { recursive: true });
        fs.mkdirSync(path.dirname(macExe), { recursive: true });
        fs.writeFileSync(macExe, '#!/bin/sh\n', { mode: 0o755 });

        const qrAddon = path.join(resDir, 'addons', 'google-qr-sms-helper');
        if (addonKind === 'symlink') {
            fs.symlinkSync(outsideDir, qrAddon);
        } else if (addonKind === 'file') {
            fs.writeFileSync(qrAddon, 'legacy-addon');
        } else {
            fs.mkdirSync(qrAddon, { recursive: true });
            fs.writeFileSync(path.join(qrAddon, 'manifest.json'), '{}');
        }

        const legacyXpi1 = path.join(resDir, 'browser', 'extensions', 'google-qr-sms-helper@camoufox.local.xpi');
        const legacyXpi2 = path.join(resDir, 'distribution', 'extensions', 'GOOGLE-QR-SMS-HELPER-1.0.XPI');
        const legacyXpiLocalDist = path.join(resDir, 'distribution', 'extensions', 'google-qr-sms-helper@camoufox.local.xpi');
        const legitXpi = path.join(resDir, 'browser', 'extensions', 'uBlock0@raymondhill.net.xpi');
        const legitAddon = path.join(resDir, 'addons', 'legit-helper');
        fs.writeFileSync(legacyXpi1, 'xpi1');
        fs.writeFileSync(legacyXpi2, 'xpi2');
        fs.writeFileSync(legacyXpiLocalDist, 'xpi3');
        fs.writeFileSync(legitXpi, 'legit-xpi');
        fs.mkdirSync(legitAddon, { recursive: true });

        if (addonKind === 'dir') {
            // Exercise server.mjs runtime purgeLegacyAppGlobalExtensions via macOS executable path
            hooks.purgeLegacyAppGlobalExtensions(macExe);
            assert.equal(fs.existsSync(legacyXpi1), false);
            assert.equal(fs.existsSync(legacyXpiLocalDist), false);
            // stage-resources.mjs purges remaining wildcard XPIs and addons/google-qr-sms-helper dir
            const remainingRemoved = purgeLegacyBundledAppExtensions(fakeApp);
            assert.equal(remainingRemoved.length, 2);
        } else {
            const stageRemoved = purgeLegacyBundledAppExtensions(fakeApp);
            assert.equal(stageRemoved.length, 4);
        }

        assert.equal(fs.existsSync(qrAddon), false);
        assert.equal(fs.existsSync(legacyXpi1), false);
        assert.equal(fs.existsSync(legacyXpi2), false);
        assert.equal(fs.existsSync(legacyXpiLocalDist), false);
        assert.equal(fs.existsSync(legitXpi), true, 'Legitimate neighbor XPI must survive');
        assert.equal(fs.existsSync(legitAddon), true, 'Legitimate neighbor addon dir must survive');
        assert.equal(fs.existsSync(outsideCanary), true, 'External symlink target must survive');
        assert.deepEqual(purgeLegacyBundledAppExtensions(fakeApp), [], 'Second purge must be idempotent');
    }
});

// ===========================================================================
// Suite 2 (d5a0309 + 705bfe5): 18-Dimensional start.html Live Self-Audit VM Chaos
// ===========================================================================

test('Suite 2A: [d5a0309 + 705bfe5] 18/18 baseline across macOS/Windows/Linux, strictly passive Checks 14 & 15, and -apple-system advisory vs real font leak', async () => {
    const presetMatrix = [
        USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'macos' && p.category?.includes('apple-silicon')),
        USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'macos' && p.category?.includes('intel-mac')),
        USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows'),
        USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'linux')
    ].filter(Boolean);
    assert.equal(presetMatrix.length, 4, 'Expected Apple Silicon, Intel Mac, Windows, and Linux presets');

    for (const preset of presetMatrix) {
        const dir = path.join(tmpRoot, `suite-2a-${preset.presetId}`);
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const startPath = writeProfileStartPage(dir, {
            profile: { id: `audit-${preset.presetId}`, serial_number: 1, name: preset.presetId },
            preset,
            expectedSpec: {
                browserKind: 'camoufox',
                os: preset.os,
                timezone: 'America/New_York',
                primaryLang: 'en-US'
            }
        });
        const html = fs.readFileSync(startPath, 'utf8');

        // 1. Clean baseline must achieve full 18/18 PASS with 0 active geo/media calls
        const baseline = await runStartPageAuditInVm(html, preset);
        const failedChecks = baseline.checks.filter((c) => !c.ok);
        assert.equal(
            baseline.checks.length,
            18,
            `Expected 18 checks for ${preset.presetId}, got ${baseline.checks.length}`
        );
        assert.deepEqual(
            failedChecks,
            [],
            `Baseline ${preset.presetId} failed checks: ${JSON.stringify(failedChecks)}`
        );
        assert.equal(baseline.getCurrentPositionCalls, 0, 'Check 14 must never call getCurrentPosition');
        assert.equal(baseline.getUserMediaCalls, 0, 'Check 15 must never call getUserMedia');
        assert.match(baseline.pillText, /18\/18 PASS/);

        // 2. Passive guarantee holds even under denied/granted/throwing permissions
        for (const permMode of ['denied', 'granted', 'throws']) {
            const res = await runStartPageAuditInVm(html, preset, {
                permissionsThrow: permMode === 'throws',
                permissions: {
                    geolocation: permMode === 'throws' ? 'prompt' : permMode,
                    camera: permMode === 'throws' ? 'prompt' : permMode,
                    microphone: permMode === 'throws' ? 'prompt' : permMode
                }
            });
            assert.equal(res.getCurrentPositionCalls, 0, `Check 14 called getCurrentPosition under ${permMode}`);
            assert.equal(res.getUserMediaCalls, 0, `Check 15 called getUserMedia under ${permMode}`);
            const c14 = res.checks.find((c) => c.name.startsWith('14.'));
            if (permMode === 'granted') {
                assert.equal(c14.ok, false, 'Unexpected geolocation=granted on start.html must flag Check 14');
            } else {
                assert.equal(c14.ok, true);
            }
        }

        // 3. -apple-system CSS keyword advisory on Windows/Linux vs real cross-OS font leak
        if (preset.os === 'windows' || preset.os === 'linux') {
            const appleKwRes = await runStartPageAuditInVm(html, preset, {
                measureText: (fontStr) => (fontStr.includes('-apple-system') ? 612 : 500)
            });
            const c12Advisory = appleKwRes.checks.find((c) => c.name.startsWith('12.'));
            assert.equal(c12Advisory.ok, true, `-apple-system keyword on ${preset.os} must remain advisory pass`);
            assert.match(c12Advisory.detail, /提示: -apple-system 由宿主机 CoreText 解析/);

            const realLeakRes = await runStartPageAuditInVm(html, preset, {
                measureText: (fontStr) => (fontStr.includes('"PingFang SC"') ? 640 : 500)
            });
            const c12Fail = realLeakRes.checks.find((c) => c.name.startsWith('12.'));
            assert.equal(c12Fail.ok, false, `Real PingFang SC font leak on ${preset.os} must fail Check 12`);
            assert.match(c12Fail.detail, /PingFang SC/);
        } else {
            const macWinFontLeak = await runStartPageAuditInVm(html, preset, {
                measureText: (fontStr) => (fontStr.includes('"Microsoft YaHei"') ? 640 : 500)
            });
            const c12MacFail = macWinFontLeak.checks.find((c) => c.name.startsWith('12.'));
            assert.equal(c12MacFail.ok, false, 'Real Microsoft YaHei font leak on macOS must fail Check 12');
        }
    }
});

test('Suite 2B: [d5a0309] Camoufox 159 false-positive immunity (suspended AudioContext resume, WebSerial>=159, Apple M1 bucket, cloudMode 1440x900 clamp, macOS mDNS port, Win11 0px scrollbar)', async () => {
    const macM3Max =
        USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp16-m3max-16c-64g') ||
        USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'macos' && p.hardwareConcurrency >= 12);
    const winPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows');
    assert.ok(macM3Max && winPreset);

    // 1. Apple M3 Max with Gecko sanitized "Apple M1, or similar" renderer + macOS mDNS port < 49152 + suspended->running AudioContext
    const macDir = path.join(tmpRoot, 'suite-2b-mac159');
    fs.mkdirSync(macDir, { recursive: true, mode: 0o700 });
    const macHtml = fs.readFileSync(
        writeProfileStartPage(macDir, {
            profile: { id: 'mac-159-fp-immunity', serial_number: 2 },
            preset: macM3Max,
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'macos',
                cores: macM3Max.hardwareConcurrency,
                gpuVendor: 'Apple',
                gpuRenderer: macM3Max.webgl.unmaskedRenderer,
                timezone: 'America/New_York',
                primaryLang: 'en-US'
            }
        }),
        'utf8'
    );

    const macRes = await runStartPageAuditInVm(macHtml, macM3Max, {
        webgl: { vendor: 'Apple', renderer: 'Apple M1, or similar' },
        hasWebSerial: true,
        audioState: 'suspended',
        audioOutputLatency: 0.014,
        audioResumeState: 'running',
        audioResumeDelayMs: 25,
        rtcCandidates: [
            'candidate:0 1 UDP 2122252543 9f8e7d6c-1234-4abc-8def-112233445566.local 41234 typ host'
        ]
    });
    assert.deepEqual(
        macRes.checks.filter((c) => !c.ok),
        [],
        `Camoufox 159 macOS false-positive immunity failed: ${JSON.stringify(macRes.checks.filter((c) => !c.ok))}`
    );
    const c13Mac = macRes.checks.find((c) => c.name.startsWith('13.'));
    assert.match(c13Mac.detail, /mDNS端口 41234 低于默认49152/);
    const c16Mac = macRes.checks.find((c) => c.name.startsWith('16.'));
    assert.equal(c16Mac.ok, true);
    assert.match(c16Mac.detail, /audio=running\s*\(resumed\)/);

    // Contrast: stuck suspended AudioContext with non-zero outputLatency MUST still fail Check 16
    const stuckAudioRes = await runStartPageAuditInVm(macHtml, macM3Max, {
        webgl: { vendor: 'Apple', renderer: 'Apple M1, or similar' },
        audioState: 'suspended',
        audioOutputLatency: 0.014,
        audioResumeState: 'suspended',
        audioResumeDelayMs: 15
    });
    assert.equal(
        stuckAudioRes.checks.find((c) => c.name.startsWith('16.')).ok,
        false,
        'Stuck suspended AudioContext with non-zero outputLatency must fail Check 16'
    );

    // 2. cloudMode 96-DPI Xvnc 1440x900@1x display clamp on Retina MacBook Pro must NOT trigger SKU panel false-positive
    const cloudClampMeta = buildHardwareCoherenceAuditMeta({
        preset: macM3Max,
        expectedSpec: {
            os: 'macos',
            cloudMode: true,
            cores: macM3Max.hardwareConcurrency,
            screenW: 1440,
            screenH: 900,
            dpr: 1,
            gpuVendor: 'Apple',
            gpuRenderer: 'Apple M1, or similar'
        }
    });
    assert.equal(cloudClampMeta.cloudDisplayClamp, true);
    assert.equal(cloudClampMeta.skuConfigChecked, true);
    assert.deepEqual(cloudClampMeta.skuConfigIssues, []);

    const cloudDir = path.join(tmpRoot, 'suite-2b-cloudclamp');
    fs.mkdirSync(cloudDir, { recursive: true, mode: 0o700 });
    const cloudHtml = fs.readFileSync(
        writeProfileStartPage(cloudDir, {
            profile: { id: 'mac-cloud-clamp', serial_number: 3 },
            preset: macM3Max,
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'macos',
                cloudMode: true,
                cores: macM3Max.hardwareConcurrency,
                screenW: 1440,
                screenH: 900,
                dpr: 1,
                gpuVendor: 'Apple',
                gpuRenderer: 'Apple M1, or similar',
                timezone: 'America/New_York',
                primaryLang: 'en-US'
            }
        }),
        'utf8'
    );
    const cloudRes = await runStartPageAuditInVm(cloudHtml, macM3Max, {
        webgl: { vendor: 'Apple', renderer: 'Apple M1, or similar' },
        screenW: 1440,
        screenH: 900,
        availW: 1440,
        availH: 860,
        devicePixelRatio: 1
    });
    assert.deepEqual(cloudRes.checks.filter((c) => !c.ok), []);

    // 3. Windows: WebSerial on Firefox 159 vs Firefox 135 vs forbidWebSerial, mDNS low port fail, and Win11 0px scrollbar
    const winDir = path.join(tmpRoot, 'suite-2b-win159');
    fs.mkdirSync(winDir, { recursive: true, mode: 0o700 });
    const winHtml = fs.readFileSync(
        writeProfileStartPage(winDir, {
            profile: { id: 'win-159', serial_number: 4 },
            preset: winPreset,
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'windows',
                timezone: 'America/New_York',
                primaryLang: 'en-US'
            }
        }),
        'utf8'
    );

    // Win11 0px scrollbar WITH Segoe UI Variable passes Check 18; WITHOUT Win11 marker fonts fails Check 18!
    const win11ScrollbarPass = await runStartPageAuditInVm(winHtml, winPreset, {
        hasWebSerial: true,
        scrollbarWidth: 0,
        measureText: (fontStr) => (fontStr.includes('"Segoe UI Variable"') ? 580 : 500)
    });
    assert.deepEqual(win11ScrollbarPass.checks.filter((c) => !c.ok), []);

    const win10ScrollbarLeak = await runStartPageAuditInVm(winHtml, winPreset, {
        scrollbarWidth: 0
    });
    const c18Leak = win10ScrollbarLeak.checks.find((c) => c.name.startsWith('18.'));
    assert.equal(c18Leak.ok, false);
    assert.match(c18Leak.detail, /0px 悬浮滚动条/);

    // Firefox 135 with navigator.serial MUST fail Checks 1, 8, and 18
    const ff135SerialLeak = await runStartPageAuditInVm(winHtml, winPreset, {
        uaMajor: 135,
        hasWebSerial: true
    });
    assert.equal(ff135SerialLeak.checks.find((c) => c.name.startsWith('1.')).ok, false);
    assert.equal(ff135SerialLeak.checks.find((c) => c.name.startsWith('8.')).ok, false);
    assert.equal(ff135SerialLeak.checks.find((c) => c.name.startsWith('18.')).ok, false);

    // Windows mDNS UDP port < 49152 MUST fail Check 13 (advisory is macOS-only!)
    const winLowPortFail = await runStartPageAuditInVm(winHtml, winPreset, {
        rtcCandidates: [
            'candidate:0 1 UDP 2122252543 9f8e7d6c-1234-4abc-8def-112233445566.local 41234 typ host'
        ]
    });
    assert.equal(winLowPortFail.checks.find((c) => c.name.startsWith('13.')).ok, false);
});

test('Suite 2C: [d5a0309] Anti-fake-green adversarial mutation matrix across all 18 start.html audit dimensions', async () => {
    const winPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows');
    const dir = path.join(tmpRoot, 'suite-2c-mutations');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

    const html = fs.readFileSync(
        writeProfileStartPage(dir, {
            profile: { id: 'win-mutations', serial_number: 5 },
            preset: winPreset,
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'windows',
                cores: winPreset.hardwareConcurrency,
                gpuVendor: winPreset.webgl.unmaskedVendor,
                gpuRenderer: winPreset.webgl.unmaskedRenderer,
                timezone: 'America/New_York',
                primaryLang: 'en-US'
            }
        }),
        'utf8'
    );

    const mutations = [
        {
            label: 'Check 1: navigator.webdriver=true',
            checkPrefix: '1.',
            overrides: { webdriver: true }
        },
        {
            label: 'Check 2: own property override on navigator + $cdc_ window global',
            checkPrefix: '2.',
            overrides: {
                extraWindow: { $cdc_asdjflasutopfhvcZLmcfl_: true },
                beforeRun(ctx) {
                    vm.runInContext(
                        'Object.defineProperty(navigator, "webdriver", { value: false, configurable: true });',
                        ctx
                    );
                }
            }
        },
        {
            label: 'Check 3: CPU hardwareConcurrency mismatch',
            checkPrefix: '3.',
            overrides: { hardwareConcurrency: winPreset.hardwareConcurrency + 4 }
        },
        {
            label: 'Check 4: Apple Metal WebGPU adapter leaked on Windows',
            checkPrefix: '4.',
            overrides: {
                webgpu: { info: { vendor: 'apple', architecture: 'metal-3' } }
            }
        },
        {
            label: 'Check 5: macOS 30-bit colorDepth leaked on Windows 24-bit screen',
            checkPrefix: '5.',
            overrides: { colorDepth: 30 }
        },
        {
            label: 'Check 6: Date.getTimezoneOffset contradicts Intl IANA timezone',
            checkPrefix: '6.',
            overrides: { timezoneOffsetMin: -480 }
        },
        {
            label: 'Check 7: navigator.languages duplicate/mismatch chain',
            checkPrefix: '7.',
            overrides: { language: 'zh-CN', languages: ['zh-CN', 'zh-cn'] }
        },
        {
            label: 'Check 8: Worker thread hardwareConcurrency & Chromium self.chrome leak',
            checkPrefix: '8.',
            overrides: {
                workerNavigator: { hardwareConcurrency: 2 },
                workerSelf: { chrome: { runtime: {} } }
            }
        },
        {
            label: 'Check 9: Dynamic iframe UA & clock drift > 50ms',
            checkPrefix: '9.',
            overrides: {
                iframeOverrides: {
                    performance: { timeOrigin: 1700000000500, now: () => 100 }
                }
            }
        },
        {
            label: 'Check 10: Per-call random Canvas noise & WebGL alpha!=255 drift + corrupted sin(1e6)',
            checkPrefix: '10.',
            overrides: {
                nonDeterministicCanvas: true,
                webgl: { alphaByte: 253 },
                useCorruptedMath: true
            }
        },
        {
            label: 'Check 11: macOS Samantha voice leaked into Windows speechSynthesis',
            checkPrefix: '11.',
            overrides: {
                voices: [
                    { name: 'Samantha', voiceURI: 'urn:moz-tts:osx:Samantha', lang: 'en-US', default: true }
                ]
            }
        },
        {
            label: 'Check 13: WebRTC IPv4-mapped IPv6 ::ffff:192.168.1.9 & NAT64 64:ff9b::10.0.0.1 leak',
            checkPrefix: '13.',
            overrides: {
                rtcCandidates: [
                    'candidate:1 1 UDP 2122252543 ::ffff:192.168.1.9 52345 typ host',
                    'candidate:2 1 UDP 2122252543 64:ff9b::10.0.0.1 52346 typ host'
                ]
            }
        },
        {
            label: 'Check 15: Unpermitted non-empty media device label leak while camera/mic permission=prompt',
            checkPrefix: '15.',
            overrides: {
                mediaDevicesList: [
                    { kind: 'videoinput', label: 'OBS Virtual Camera', deviceId: 'obs-1', groupId: 'g1' }
                ]
            }
        },
        {
            label: 'Check 17: Software SwiftShader WebGL renderer & portrait 1024x1366 tablet screen',
            checkPrefix: '17.',
            overrides: {
                webgl: {
                    vendor: 'Google Inc. (Google)',
                    renderer: 'ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)'
                }
            }
        },
        {
            label: 'Check 18: Non-monotonic performance.now() + V8 Playwright stack marker + Chromium navigator.usb',
            checkPrefix: '18.',
            overrides: {
                nonMonotonicPerf: true,
                extraNavBacking: { usb: {} },
                customErrorClass: class V8LeakedError extends Error {
                    constructor(msg) {
                        super(msg);
                        this.stack = 'Error: probe\n    at __playwright_evaluation_script__:1:12';
                    }
                }
            }
        }
    ];

    for (const m of mutations) {
        const res = await runStartPageAuditInVm(html, winPreset, m.overrides);
        const target = res.checks.find((c) => c.name.startsWith(m.checkPrefix));
        assert.ok(target, `Missing check ${m.checkPrefix} for ${m.label}`);
        assert.equal(
            target.ok,
            false,
            `${m.label} MUST fail check ${target.name}, but got PASS (${target.detail})`
        );
    }

    // Also verify degraded stock Firefox (browserKind='firefox') fails Checks 1, 4, 10 and Check 15 fails when fakeMediaStreams=true
    const degradedDir = path.join(tmpRoot, 'suite-2c-degraded');
    fs.mkdirSync(degradedDir, { recursive: true, mode: 0o700 });
    const degradedHtml = fs.readFileSync(
        writeProfileStartPage(degradedDir, {
            profile: { id: 'degraded-ff', serial_number: 6 },
            preset: winPreset,
            expectedSpec: {
                browserKind: 'firefox',
                os: 'windows',
                fakeMediaStreams: true,
                timezone: 'America/New_York',
                primaryLang: 'en-US'
            }
        }),
        'utf8'
    );
    const degradedRes = await runStartPageAuditInVm(degradedHtml, winPreset);
    for (const prefix of ['1.', '4.', '10.', '15.']) {
        assert.equal(
            degradedRes.checks.find((c) => c.name.startsWith(prefix)).ok,
            false,
            `Degraded browserKind=firefox / fakeMediaStreams=true must fail check ${prefix}`
        );
    }
});

// ===========================================================================
// Suite 3 (8d0d9b6 + #43 Bug 1 Fix): Camera Injection Media Permission Hygiene
// & buildInitSource / installCameraInjection Runtime VM Execution Chaos
// ===========================================================================

test(`Suite 3A (seed=${CHAOS_SEED}): [8d0d9b6] cameraFirefoxPrefs(), buildCoherentLaunchSpec, server.mjs buildCamoufoxLaunchBundle & client.startProfile NEVER disable media permissions`, async (t) => {
    const rng = createRng(CHAOS_SEED ^ 0x8d0d9b6);

    // 1. Fuzz cameraFirefoxPrefs() across 64 adversarial inputs — must ALWAYS return empty {}
    const fuzzInputs = [
        undefined,
        null,
        true,
        false,
        0,
        'frames',
        { mode: 'image', image: 'data:image/jpeg;base64,AA==' },
        { mode: 'frames', url: 'http://127.0.0.1:18888/frame.jpg', fps: 30 },
        { mode: 'pack', pack: { idle: ['AA=='] } },
        Object.create(null)
    ];
    for (let i = 0; i < 64; i += 1) {
        const arg = i < fuzzInputs.length ? fuzzInputs[i] : { mode: rng.pick(['off', 'image', 'frames']), fps: rng.int(-10, 120) };
        const prefs = cameraFirefoxPrefs(arg);
        assert.deepEqual(prefs, {}, 'cameraFirefoxPrefs() must strictly return {}');
        assert.equal(Object.hasOwn(prefs, 'media.navigator.permission.disabled'), false);
        assert.equal(Object.hasOwn(prefs, 'permissions.default.camera'), false);
    }

    // 2. Even with CAMERA_INJECT_URL active in env, buildCoherentLaunchSpec, buildCamoufoxLaunchBundle,
    //    and client.startProfile must NEVER emit media.navigator.permission.disabled=true or permissions.default.camera=1
    const prevCameraUrl = process.env.CAMERA_INJECT_URL;
    process.env.CAMERA_INJECT_URL = 'http://127.0.0.1:19876/frame.jpg';
    const { launches } = createMockCamoufoxHarness();

    t.after(async () => {
        restoreEnvKey('CAMERA_INJECT_URL', prevCameraUrl);
        await client.stopAllActiveProfiles('suite-3a-cleanup');
        await client.closeSharedBrowser();
        client.setCamoufoxModule(null);
    });

    const resolvedEnvCam = resolveCameraOptions(process.env, 'any-profile');
    assert.equal(resolvedEnvCam?.mode, 'frames');
    assert.equal(resolvedEnvCam?.url, 'http://127.0.0.1:19876/frame.jpg');

    const bundleTmp = path.join(tmpRoot, 'suite-3a-bundles');
    fs.mkdirSync(bundleTmp, { recursive: true, mode: 0o700 });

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

    for (const targetOs of ['macos', 'windows', 'linux']) {
        const preset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === targetOs);
        const spec = buildCoherentLaunchSpec({ preset, targetOs, headless: true });
        assert.notEqual(spec.firefox_user_prefs['media.navigator.permission.disabled'], true);
        assert.notEqual(spec.firefox_user_prefs['permissions.default.camera'], 1);

        const profileObj = {
            id: `cam-perm-${targetOs}`,
            name: `CamPerm-${targetOs}`,
            persona_id: preset.presetId,
            camera: { mode: 'frames', url: 'http://127.0.0.1:19876/frame.jpg', fps: 24 }
        };
        const geoLocale = hooks.resolveProfileGeoAndLocale(profileObj, preset, null);
        const ffBundle = await hooks.buildCamoufoxLaunchBundle({
            profile: profileObj,
            preset,
            geoLocale,
            browserKind: 'firefox',
            executablePath: stubCamoufoxExe,
            profileTmpDir: bundleTmp,
            headless: true,
            cloudMode: false
        });
        assert.equal(ffBundle.firefoxUserPrefs['media.navigator.permission.disabled'], false);
        assert.equal(ffBundle.firefoxUserPrefs['permissions.default.camera'], 0);
        assert.notEqual(ffBundle.firefoxUserPrefs['media.navigator.streams.fake'], true);

        if (installedCamoufoxExe) {
            const camouBundle = await hooks.buildCamoufoxLaunchBundle({
                profile: { ...profileObj, id: `cam-perm-sdk-${targetOs}` },
                preset,
                geoLocale,
                browserKind: 'camoufox',
                executablePath: installedCamoufoxExe,
                profileTmpDir: bundleTmp,
                headless: true,
                cloudMode: false
            });
            assert.equal(camouBundle.firefoxUserPrefs['media.navigator.permission.disabled'], false);
            assert.equal(camouBundle.firefoxUserPrefs['permissions.default.camera'], 0);
        }

        const clientProfDir = path.join(tmpRoot, 'suite-3a-client-profiles');
        fs.mkdirSync(clientProfDir, { recursive: true, mode: 0o700 });
        await client.startProfile(`client-cam-${targetOs}`, {
            os: targetOs,
            presetId: preset.presetId,
            profilesDir: clientProfDir,
            headless: true,
            geoip: false,
            recordTraffic: false
        });
        const launched = launches[launches.length - 1];
        assert.notEqual(launched.firefox_user_prefs?.['media.navigator.permission.disabled'], true);
        assert.notEqual(launched.firefox_user_prefs?.['permissions.default.camera'], 1);
    }
});

test('Suite 3B: [8d0d9b6 + Bug 1 Fix] camoufox-camera.mjs buildInitSource & installCameraInjection execute cleanly across image/frames/pack/off modes without TDZ or enumerateDevices tampering', async () => {
    function runCameraInitInVm(cfg, { documentStartNullRoot = false, xrayWrapped = false, strictCspNoFunction = false, separateXrayCanvas = false } = {}) {
        const src = buildInitSource(cfg);
        let nativeGumCalls = 0;
        let captureStreamCalls = 0;
        let wrapperDrawCalls = 0;
        let unwrappedDrawCalls = 0;
        const timers = [];
        const docListeners = new Map();

        class MockHTMLCanvasElement {
            constructor(role = 'direct') {
                this.width = 0;
                this.height = 0;
                this.isConnected = false;
                this.style = {};
                this.attrs = new Map();
                this._role = role;
            }
            setAttribute(k, v) {
                this.attrs.set(k, v);
            }
            getContext(kind) {
                if (kind !== '2d') return null;
                const role = this._role;
                return {
                    fillStyle: '',
                    filter: '',
                    globalAlpha: 1,
                    globalCompositeOperation: 'source-over',
                    save() {},
                    restore() {},
                    fillRect() {},
                    translate() {},
                    rotate() {},
                    scale() {},
                    drawImage() {
                        if (role === 'xray-wrapper') wrapperDrawCalls += 1;
                        if (role === 'xray-unwrapped') unwrappedDrawCalls += 1;
                    },
                    beginPath() {},
                    ellipse() {},
                    fill() {},
                    clip() {},
                    setTransform() {}
                };
            }
            captureStream(fps) {
                captureStreamCalls += 1;
                return {
                    id: `synthetic-stream-${captureStreamCalls}`,
                    active: true,
                    fps,
                    getVideoTracks: () => [{ kind: 'video', label: cfg?.label || CAMERA_DEFAULTS.label, readyState: 'live' }]
                };
            }
        }

        class MockMediaDevices {}
        const origProtoEnum = async function enumerateDevices() {
            return [{ kind: 'videoinput', label: '', deviceId: 'cam-1', groupId: 'grp-1' }];
        };
        const origProtoGum = async function getUserMedia() {
            nativeGumCalls += 1;
            throw new Error('Native OS camera must NEVER be invoked when virtual camera is armed');
        };
        MockMediaDevices.prototype.enumerateDevices = origProtoEnum;
        MockMediaDevices.prototype.getUserMedia = origProtoGum;
        const mdInstance = new MockMediaDevices();

        class MockNavigator {}
        MockNavigator.prototype.getUserMedia = function legacyGum() {
            nativeGumCalls += 1;
        };
        MockNavigator.prototype.mozGetUserMedia = MockNavigator.prototype.getUserMedia;
        const navInstance = Object.assign(new MockNavigator(), { mediaDevices: mdInstance });

        class MockImage {
            constructor() {
                this.width = 640;
                this.height = 480;
                this.complete = true;
                this.onload = null;
                this.onerror = null;
            }
            set src(v) {
                this._src = v;
                Promise.resolve().then(() => {
                    if (typeof this.onload === 'function') this.onload();
                });
            }
            get src() {
                return this._src;
            }
        }

        const hostNode = {
            children: [],
            appendChild(el) {
                el.isConnected = true;
                this.children.push(el);
            }
        };

        const pageWorld = {
            console,
            Math,
            Number,
            String,
            Boolean,
            Array,
            Object,
            Promise,
            Uint8Array,
            JSON,
            Error,
            TypeError,
            Function: strictCspNoFunction
                ? function BlockedByCsp() {
                      throw new Error('EvalError: call to Function() blocked by CSP');
                  }
                : Function,
            performance: { now: () => 1000 },
            HTMLCanvasElement: MockHTMLCanvasElement,
            MediaDevices: MockMediaDevices,
            Navigator: MockNavigator,
            navigator: navInstance,
            Image: MockImage,
            Blob: class MockBlob {
                constructor(parts) {
                    this.size = parts?.[0]?.length || 4;
                }
            },
            atob: (b64) => Buffer.from(b64, 'base64').toString('binary'),
            createImageBitmap: async () => ({ width: 320, height: 240, close() {} }),
            __camoufoxPullCameraFrame__: async () => ({
                ok: true,
                status: 200,
                mime: 'image/jpeg',
                base64: Buffer.from([0xff, 0xd8, 0xff, 0xd9]).toString('base64')
            }),
            setTimeout: (fn) => {
                timers.push(fn);
                return timers.length;
            },
            clearTimeout: () => {},
            setInterval: (fn) => {
                timers.push(fn);
                return timers.length;
            },
            document: {
                documentElement: documentStartNullRoot ? null : hostNode,
                body: documentStartNullRoot ? null : hostNode,
                addEventListener(ev, fn) {
                    docListeners.set(ev, fn);
                },
                createElement(tag) {
                    if (String(tag).toLowerCase() === 'canvas') {
                        if (separateXrayCanvas) {
                            const unwrapped = new MockHTMLCanvasElement('xray-unwrapped');
                            const wrapper = new MockHTMLCanvasElement('xray-wrapper');
                            wrapper.wrappedJSObject = unwrapped;
                            return wrapper;
                        }
                        return new MockHTMLCanvasElement('direct');
                    }
                    return {};
                }
            }
        };
        pageWorld.window = pageWorld;

        const sandboxWorld = xrayWrapped
            ? Object.assign(Object.create(pageWorld), {
                  wrappedJSObject: pageWorld
              })
            : pageWorld;
        if (xrayWrapped) {
            sandboxWorld.window = sandboxWorld;
        }

        const ctx = vm.createContext(sandboxWorld);
        vm.runInContext(src, ctx);

        if (documentStartNullRoot) {
            pageWorld.document.documentElement = hostNode;
            docListeners.get('DOMContentLoaded')?.();
        }

        return {
            src,
            ctx,
            pageWorld,
            hostNode,
            origProtoEnum,
            getNativeGumCalls: () => nativeGumCalls,
            getCaptureStreamCalls: () => captureStreamCalls,
            getWrapperDrawCalls: () => wrapperDrawCalls,
            getUnwrappedDrawCalls: () => unwrappedDrawCalls
        };
    }

    // 1. mode='off' is a complete no-op; adversarial numeric/null-proto boundaries never throw or produce 0/Infinity fps
    const offRun = runCameraInitInVm({ mode: 'off' });
    assert.equal(offRun.pageWorld.__CAMERA_INJECTED__, undefined);
    assert.equal(offRun.pageWorld.__CAMERA_READY__, undefined);

    const nullProtoTrap = Object.create(null);
    for (const badFps of [0.4, 0, -5, Number.NaN, Number.POSITIVE_INFINITY, 120, nullProtoTrap]) {
        const envOpt = resolveCameraOptions(
            { CAMERA_INJECT_URL: 'http://127.0.0.1:18888/f.jpg', CAMERA_INJECT_FPS: badFps },
            'trap-prof'
        );
        assert.equal(Number.isInteger(envOpt.fps) && envOpt.fps >= 1 && envOpt.fps <= 30, true);
        const initCode = buildInitSource({
            mode: 'frames',
            url: 'http://127.0.0.1:18888/f.jpg',
            fps: badFps,
            width: badFps,
            height: badFps,
            label: nullProtoTrap,
            deviceId: nullProtoTrap,
            noise: nullProtoTrap,
            face: { cx: nullProtoTrap, cy: -99, w: 99, h: Number.NaN }
        });
        assert.doesNotMatch(initCode, /"fps":\s*(?:0|null)\b/);
        assert.match(initCode, /"fps":30\b/);
    }
    assert.equal(resolveCameraOptions({ CAMERA_INJECT_URL: nullProtoTrap }, 'trap-prof'), null);

    // 2. Active modes ('image', 'frames', 'pack') across direct realm, document_start (null documentElement), Xray wrappedJSObject, and strict CSP
    const activeModes = [
        {
            label: 'image-direct',
            cfg: { mode: 'image', image: 'data:image/jpeg;base64,/9j/4AAQ', fps: 24, width: 960, height: 720 },
            opts: { documentStartNullRoot: true }
        },
        {
            label: 'frames-xray-csp',
            cfg: { mode: 'frames', url: 'http://127.0.0.1:18888/frame.jpg', fps: 30, width: 1280, height: 720 },
            opts: { xrayWrapped: true, strictCspNoFunction: true }
        },
        {
            label: 'pack-direct',
            cfg: { mode: 'pack', pack: { idle: ['/9j/4AAQ'], nod: ['/9j/4AAQ'] }, fps: 30, width: 640, height: 480 },
            opts: {}
        }
    ];

    for (const tc of activeModes) {
        const run = runCameraInitInVm(tc.cfg, tc.opts);
        const diag = run.pageWorld.__CAMERA_DIAG__;
        assert.ok(diag, `${tc.label}: __CAMERA_DIAG__ must be published`);
        assert.equal(diag.error, null, `${tc.label}: unexpected camera init error: ${diag.error}`);
        assert.equal(diag.armed, true, `${tc.label}: camera injection must arm cleanly`);
        assert.equal(run.pageWorld.__CAMERA_READY__, true, `${tc.label}: __CAMERA_READY__ must be true`);
        assert.equal(run.hostNode.children.length, 1, `${tc.label}: offscreen canvas must mount into DOM`);

        // Crucial 8d0d9b6 contract: enumerateDevices MUST remain 100% untouched!
        assert.equal(
            run.pageWorld.MediaDevices.prototype.enumerateDevices,
            run.origProtoEnum,
            `${tc.label}: MediaDevices.prototype.enumerateDevices must never be wrapped`
        );
        assert.equal(
            Object.hasOwn(run.pageWorld.navigator.mediaDevices, 'enumerateDevices'),
            false,
            `${tc.label}: navigator.mediaDevices must not gain an own enumerateDevices override`
        );

        // getUserMedia MUST return live synthetic MediaStream without touching native OS camera
        const stream1 = await run.pageWorld.navigator.mediaDevices.getUserMedia({ video: true });
        const stream2 = await run.pageWorld.navigator.mediaDevices.getUserMedia({ video: true });
        assert.equal(stream1.active, true);
        assert.notEqual(stream1.id, stream2.id, 'Each getUserMedia call must return a fresh captureStream');
        assert.equal(run.getNativeGumCalls(), 0, 'Native OS camera getUserMedia must never be called');
        assert.equal(run.getCaptureStreamCalls(), 2);

        // Strict CSP fallback must disable legacy navigator.getUserMedia (setting it to undefined) rather than leaving native hook
        if (tc.opts.strictCspNoFunction) {
            assert.equal(run.pageWorld.navigator.getUserMedia, undefined);
        } else {
            assert.equal(typeof run.pageWorld.__CAMERA_GESTURE__, 'function');
            if (tc.cfg.mode === 'image') {
                assert.equal(run.pageWorld.__CAMERA_GESTURE__('left', 400), true);
                assert.equal(run.pageWorld.__CAMERA_GESTURE__('unknown_gesture'), false);
            } else if (tc.cfg.mode === 'pack') {
                assert.equal(run.pageWorld.__CAMERA_GESTURE__('nod', 400), true);
                assert.equal(run.pageWorld.__CAMERA_GESTURE__('nonexistent'), false);
            }
        }

        // Re-evaluating buildInitSource in the same window must be a strict idempotent no-op
        vm.runInContext(run.src, run.ctx);
        assert.equal(run.hostNode.children.length, 1, 'Second init run must not mount duplicate canvas');
    }

    // 3. installCameraInjection WeakSet bridge deduplication & sessionstore restored-page injection
    const { makeContext } = createMockCamoufoxHarness();
    client.setCamoufoxModule(null);
    const mockCtx = makeContext();
    let restoredPageEvaluated = 0;
    const existingPage = await mockCtx.newPage();
    existingPage.evaluate = async (fn, code) => {
        restoredPageEvaluated += 1;
        assert.equal(typeof fn, 'function');
        assert.match(code, /__CAMERA_INJECTED__/);
    };

    assert.equal(await installCameraInjection(null, { mode: 'frames', url: 'http://127.0.0.1:9/f.jpg' }), false);
    assert.equal(await installCameraInjection(mockCtx, { mode: 'off' }), false);

    const armed1 = await installCameraInjection(mockCtx, {
        mode: 'frames',
        url: 'http://127.0.0.1:19999/frame.jpg',
        fps: 25
    });
    assert.equal(armed1, true);
    assert.equal(mockCtx._exposedFns.has('__camoufoxPullCameraFrame__'), true);
    assert.equal(mockCtx._initScripts.length, 1);
    assert.equal(restoredPageEvaluated, 1);

    // Calling installCameraInjection a second time on the SAME BrowserContext must NOT re-expose __camoufoxPullCameraFrame__
    let exposeCount = 1;
    mockCtx.exposeFunction = async () => {
        exposeCount += 1;
        throw new Error('Playwright throws if exposeFunction is registered twice on same context');
    };
    const armed2 = await installCameraInjection(mockCtx, {
        mode: 'frames',
        url: 'http://127.0.0.1:19999/frame.jpg',
        fps: 25
    });
    assert.equal(armed2, true);
    assert.equal(exposeCount, 1, 'bridgedContexts WeakSet must prevent duplicate exposeFunction');

    // 4. [P2-4 Regression] image mode under Xray (`xrayWrapped: true, separateXrayCanvas: true`) MUST draw onto unwrapped `uCtx`
    //    (0 draws on Xray wrapper `ctx`) AND expose `__CAMERA_GESTURE__` on `pageWorld`, plus case-insensitive `mode` normalization!
    const xrayImgRun = runCameraInitInVm(
        { mode: '  IMAGE  ', image: 'data:image/jpeg;base64,/9j/4AAQ', fps: 24, width: 960, height: 720 },
        { xrayWrapped: true, separateXrayCanvas: true }
    );
    assert.equal(xrayImgRun.pageWorld.__CAMERA_READY__, true);
    assert.equal(typeof xrayImgRun.pageWorld.__CAMERA_GESTURE__, 'function', 'Xray image mode must export __CAMERA_GESTURE__ to pageWorld');
    assert.equal(xrayImgRun.pageWorld.__CAMERA_GESTURE__('left', 500), true);
    await Promise.resolve();
    assert.equal(xrayImgRun.getWrapperDrawCalls(), 0, 'Xray image paintImage() must NOT draw onto sandbox wrapper ctx');
    assert.ok(xrayImgRun.getUnwrappedDrawCalls() >= 1, 'Xray image paintImage() must draw onto unwrapped page uCtx');

    assert.match(
        buildInitSource({ mode: 'FRAMES', url: 'http://127.0.0.1:18888/frame.jpg' }),
        /const MODE = "frames"/,
        'Uppercase FRAMES mode must normalize to "frames", never "off"'
    );
    const upperCtx = makeContext();
    assert.equal(await installCameraInjection(upperCtx, { mode: 'BOGUS_MODE' }), false);
    assert.equal(await installCameraInjection(upperCtx, { mode: 'FRAMES', url: '' }), false);
    assert.equal(await installCameraInjection(upperCtx, { mode: 'FRAMES', url: 'http://127.0.0.1:19998/frame.jpg' }), true);
    assert.equal(upperCtx._exposedFns.has('__camoufoxPullCameraFrame__'), true);
});

// ===========================================================================
// Suite 4 (9341633 + 54f7312): Cross-OS hardwareConcurrency × GPU × Screen Lockstep
// & Zero Camoufox LeakWarning Chaos
// ===========================================================================

test(`Suite 4 (seed=${CHAOS_SEED}): [9341633 + 54f7312] 100% of USABLE_DEVICE_PRESET_CATALOG (macOS Apple Silicon, Intel Mac, Windows, Linux) pass Camoufox coherence.validate with 0 LeakWarnings while contradictions fail closed`, () => {
    const leakWarnings = [];
    const onWarning = (w) => {
        if (w?.name === 'LeakWarning' || String(w).includes('LeakWarning')) {
            leakWarnings.push(w.message || String(w));
        }
    };
    process.on('warning', onWarning);

    try {
        // 1. Every usable preset across macOS (M1-M4 + Intel Mac), Windows, and Linux must build cleanly with 0 LeakWarnings
        for (const preset of USABLE_DEVICE_PRESET_CATALOG) {
            for (const cloudMode of [false, true]) {
                const spec = buildCoherentLaunchSpec({
                    preset,
                    targetOs: preset.os,
                    headless: cloudMode,
                    cloudMode,
                    ...(cloudMode ? { maxDisplayWidth: 1440, maxDisplayHeight: 900 } : {})
                });

                assert.equal(Number.isInteger(spec.config['navigator.hardwareConcurrency']), true);
                assert.ok(spec.config['navigator.hardwareConcurrency'] >= 2);
                assert.equal(Array.isArray(spec.webgl_config), true);
                assert.equal(spec.webgl_config.length, 2);

                const shortOs = preset.os === 'macos' ? 'mac' : (preset.os === 'linux' ? 'lin' : 'win');
                const camouSnapshot = {
                    ...spec.config,
                    'webGl:vendor': spec.webgl_config[0],
                    'webGl:renderer': spec.webgl_config[1],
                    ...(spec.cpu?.arch ? { 'cpu:arch': spec.cpu.arch } : {}),
                    ...(spec.cpu?.manufacturer ? { 'cpu:manufacturer': spec.cpu.manufacturer } : {})
                };

                assertCoherentCamouConfig(camouSnapshot, shortOs, {
                    firefoxUserPrefs: spec.firefox_user_prefs
                });
                validateCamoufoxCoherence(camouSnapshot, shortOs);
            }
        }
        assert.deepEqual(
            leakWarnings,
            [],
            `Expected 0 Camoufox LeakWarnings across all ${USABLE_DEVICE_PRESET_CATALOG.length} presets, got: ${JSON.stringify(leakWarnings)}`
        );
    } finally {
        process.off('warning', onWarning);
    }

    // 2. Contradictory macOS & Windows hardware combinations MUST fail closed
    const m1Air = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mba-m1-8c-8g') ||
        USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'macos' && p.cpuModel === 'Apple M1');
    const intelMac = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp13-intel-i5-iris655');
    const amdWin = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows' && /Ryzen/i.test(p.cpuModel || ''));
    assert.ok(m1Air && intelMac && amdWin);

    // Apple Silicon forced to non-Apple-Silicon 18 cores (with overrides.strict=true) & M1 SKU audit forced to 24 cores -> fail closed!
    assert.throws(
        () =>
            buildCoherentLaunchSpec({
                preset: m1Air,
                targetOs: 'macos',
                overrides: { cores: 18, strict: true }
            }),
        /Apple Silicon core count 18/i,
        'Apple Silicon preset with impossible 18 cores must fail closed under strict mode'
    );
    const m1SkuMismatch = buildHardwareCoherenceAuditMeta({
        preset: m1Air,
        expectedSpec: { os: 'macos', cores: 24 }
    });
    assert.equal(m1SkuMismatch.skuConfigChecked, true);
    assert.equal(
        m1SkuMismatch.skuConfigIssues.length > 0,
        true,
        'Apple M1 (8-core max SKU) paired with 24 cores must fail SKU hardware audit'
    );

    // Cross-OS GPU contradictions on macOS (Windows ANGLE renderer) & Intel Mac notched panel -> fail closed!
    assert.throws(
        () =>
            buildCoherentLaunchSpec({
                preset: intelMac,
                targetOs: 'macos',
                overrides: {
                    gpu: ['Google Inc. (Intel)', 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)']
                }
            }),
        /Windows ANGLE renderer|cannot be used on macOS/i,
        'Windows ANGLE renderer on macOS must fail closed'
    );
    const intelMacPanelMismatch = buildHardwareCoherenceAuditMeta({
        preset: intelMac,
        expectedSpec: { os: 'macos', cores: 8, screenW: 1512, screenH: 982, dpr: 2 }
    });
    assert.equal(intelMacPanelMismatch.skuConfigChecked, true);
    assert.equal(
        intelMacPanelMismatch.skuConfigIssues.length > 0,
        true,
        'Intel Mac with notched Apple Silicon 1512x982 panel must fail SKU panel audit'
    );

    // AMD Ryzen APU forced to Intel-only 14 cores -> fail closed!
    assert.throws(
        () =>
            buildCoherentLaunchSpec({
                preset: amdWin,
                targetOs: 'windows',
                overrides: { cores: 14 }
            }),
        /Coherence|cores|14|SKU|AMD|Ryzen/i,
        'AMD Ryzen preset with Intel-only 14 thread count must fail closed'
    );
});

// ===========================================================================
// Suite 5 (e69c91d): Camoufox humanize Iterable Crash Patcher & Config Fuzzing
// ===========================================================================

test('Suite 5A: [e69c91d] farm/scripts/fix-humanize.mjs isolated patcher, idempotency, backup, error exit codes & inline arrow function VM verification', () => {
    const fixScriptPath = path.join(REPO_ROOT, 'farm/scripts/fix-humanize.mjs');
    const realHumanizePwPath = path.join(
        REPO_ROOT,
        'node_modules/camoufox/dist/_humanize_playwright.js'
    );
    const realBackupPath = realHumanizePwPath + '.orig';

    // 1. Reproduce the exact underlying Camoufox driver_defaults.pageFunction defect:
    //    pageFunction(src) returns `() => undefined` whose toString() is `src`.
    //    Direct invocation returns `undefined`, crashing `const [w, h] = ...` with TypeError!
    const wrappedViewport = pageFunction('() => [innerWidth, innerHeight]');
    assert.equal(wrappedViewport(), undefined);
    assert.throws(
        () => {
            const [w, h] = wrappedViewport();
            return [w, h];
        },
        TypeError,
        'Direct call to pageFunction(VIEWPORT)() must reproduce non-iterable TypeError'
    );

    // 2. Build an unpatched _humanize_playwright.js fixture in an isolated temp workdir
    //    (either from real .orig backup or synthesized from real file by reverting [farm patch] blocks)
    const unpatchedFixture = fs.existsSync(realBackupPath)
        ? fs.readFileSync(realBackupPath, 'utf8')
        : [
              'export const VIEWPORT = "() => [innerWidth, innerHeight]";',
              'export const FRAME_ORIGIN = "e => { if (window === window.top) return null; const r = e.getBoundingClientRect(); return [r.x, r.y]; }";',
              'function host(page) {',
              '    return {',
              '        offset: async (target) => {',
              '            const origin = await target.evaluate(pageFunction(FRAME_ORIGIN), undefined, { timeout: timeout() });',
              '            return origin;',
              '        },',
              '        viewport: () => page.evaluate(pageFunction(VIEWPORT)),',
              '    };',
              '}',
              'async function clickToFocus(locator, timeout) {',
              '    if (!(await locator.evaluate(pageFunction(FILL_NEEDS_CLICK), undefined, {',
              '        timeout,',
              '    })))',
              '        return;',
              '}'
          ].join('\n');
    assert.equal(unpatchedFixture.includes('[farm patch]'), false, 'Unpatched fixture must not start patched');

    const workDir = path.join(tmpRoot, 'suite-5a-humanize-workdir');
    const targetFile = path.join(workDir, 'node_modules/camoufox/dist/_humanize_playwright.js');
    fs.mkdirSync(path.dirname(targetFile), { recursive: true, mode: 0o700 });

    // 2a. Missing file -> exits with status 1
    let missingExitCode = 0;
    try {
        execFileSync(process.execPath, [fixScriptPath], { cwd: workDir, stdio: 'pipe' });
    } catch (err) {
        missingExitCode = err.status;
    }
    assert.equal(missingExitCode, 1, 'Missing _humanize_playwright.js must exit with code 1');

    // 2b. Drifted file with 0 matching anchors -> exits with status 2
    fs.writeFileSync(targetFile, '// completely drifted camoufox file\nexport const X = 1;\n');
    let driftedExitCode = 0;
    try {
        execFileSync(process.execPath, [fixScriptPath], { cwd: workDir, stdio: 'pipe' });
    } catch (err) {
        driftedExitCode = err.status;
    }
    assert.equal(driftedExitCode, 2, 'Drifted _humanize_playwright.js with 0 anchors must exit with code 2');
    try {
        fs.unlinkSync(targetFile + '.orig');
    } catch {}

    // 2c. Unpatched file -> applies all 3 patches, creates .orig backup, exits 0
    fs.writeFileSync(targetFile, unpatchedFixture);
    const out1 = execFileSync(process.execPath, [fixScriptPath], {
        cwd: workDir,
        encoding: 'utf8'
    });
    assert.match(out1, /已应用 3 处补丁/);
    assert.equal(fs.existsSync(targetFile + '.orig'), true, '.orig backup must be created');
    assert.equal(fs.readFileSync(targetFile + '.orig', 'utf8'), unpatchedFixture);

    const patchedSrc = fs.readFileSync(targetFile, 'utf8');
    assert.equal(patchedSrc.includes('page.evaluate(pageFunction(VIEWPORT))'), false);
    assert.equal(patchedSrc.includes('target.evaluate(pageFunction(FRAME_ORIGIN)'), false);
    assert.equal(patchedSrc.includes('locator.evaluate(pageFunction(FILL_NEEDS_CLICK)'), false);
    assert.equal(patchedSrc.includes('[farm patch]'), true);

    // 2d. Second run -> strictly idempotent, skips without touching file or .orig
    const out2 = execFileSync(process.execPath, [fixScriptPath], {
        cwd: workDir,
        encoding: 'utf8'
    });
    assert.match(out2, /已打过补丁，跳过/);
    assert.equal(fs.readFileSync(targetFile, 'utf8'), patchedSrc);

    // 3. Directly execute the 3 patched arrow functions in VM to prove iterable & DOM semantics!
    const viewportFn = vm.runInNewContext('() => [innerWidth, innerHeight]', {
        innerWidth: 1440,
        innerHeight: 815
    });
    const [vw, vh] = viewportFn();
    assert.deepEqual([vw, vh], [1440, 815]);

    const frameOriginCode =
        '(e) => { if (window === window.top) return null; const r = e.getBoundingClientRect(); return [r.x, r.y]; }';
    const topWin = {};
    topWin.top = topWin;
    const topOriginFn = vm.runInNewContext(frameOriginCode, { window: topWin });
    assert.equal(topOriginFn({ getBoundingClientRect: () => ({ x: 10, y: 20 }) }), null);

    const childWin = { top: topWin };
    const iframeOriginFn = vm.runInNewContext(frameOriginCode, { window: childWin });
    assert.deepEqual(
        Array.from(iframeOriginFn({ getBoundingClientRect: () => ({ x: 42.5, y: 108 }) })),
        [42.5, 108]
    );

    const fillNeedsClickFn = vm.runInNewContext(`(${FILL_NEEDS_CLICK})`, {});
    const makeField = ({
        localName = 'input',
        type = 'email',
        disabled = false,
        readOnly = false,
        isContentEditable = false,
        focused = false
    } = {}) => {
        const el = {
            localName,
            type,
            disabled,
            readOnly,
            isContentEditable,
            matches: (sel) => sel.includes(localName),
            closest: () => null,
            contains: (node) => node === el,
            getRootNode: () => ({ activeElement: focused ? el : null })
        };
        return el;
    };
    assert.equal(fillNeedsClickFn(makeField({ localName: 'input', type: 'email', focused: false })), true);
    assert.equal(fillNeedsClickFn(makeField({ localName: 'input', type: 'email', focused: true })), false);
    assert.equal(fillNeedsClickFn(makeField({ localName: 'input', type: 'email', disabled: true })), false);
    assert.equal(fillNeedsClickFn(makeField({ localName: 'input', type: 'email', readOnly: true })), false);
    assert.equal(fillNeedsClickFn(makeField({ localName: 'input', type: 'checkbox', focused: false })), false);
    assert.equal(fillNeedsClickFn(makeField({ localName: 'textarea', type: null, focused: false })), true);
    assert.equal(fillNeedsClickFn(makeField({ localName: 'div', isContentEditable: true, focused: false })), true);
});

test('Suite 5B: [e69c91d] camoufox/dist/humanize.js normalize(), myuri(), raw(), drivenChannels() boundary & malformed config fuzzing', () => {
    // 1. Disabled / raw modes
    for (const offVal of [null, undefined, false]) {
        const norm = normalizeHumanize(offVal);
        assert.deepEqual(drivenChannels(offVal), []);
        for (const ch of HUMANIZE_CHANNELS) {
            assert.equal(norm.engines[ch].engine, 'raw');
        }
    }

    // 2. Full myuri mode
    const normTrue = normalizeHumanize(true);
    assert.deepEqual(drivenChannels(true), ['mouse', 'keyboard', 'scroll']);
    for (const ch of HUMANIZE_CHANNELS) {
        assert.equal(normTrue.engines[ch].engine, 'myuri');
    }

    // 3. Valid custom per-channel + boundary seeds [0, 2**32 - 1]
    const customMove = async () => {};
    const customCfg = {
        mouse: humanizeMyuri({ move: customMove }),
        scroll: humanizeRaw(),
        seed: 2 ** 32 - 1
    };
    const normCustom = normalizeHumanize(customCfg);
    assert.equal(normCustom.seed, 4294967295);
    assert.equal(normCustom.engines.mouse.options.move, customMove);
    assert.equal(normCustom.engines.keyboard.engine, 'myuri');
    assert.equal(normCustom.engines.scroll.engine, 'raw');
    assert.deepEqual(drivenChannels(customCfg), ['mouse', 'keyboard']);

    // 4. Malformed configs MUST throw ValueError / Error cleanly (zero silent coercion)
    const invalidConfigs = [
        [],
        'true',
        123,
        { unknownChannel: humanizeMyuri() },
        { seed: -1 },
        { seed: 2 ** 32 },
        { seed: 3.1415 },
        { seed: Number.NaN },
        { settings: [] },
        { settings: 'fast' },
        { mouse: true },
        { mouse: { engine: 'raw', options: { unexpected: 1 } } },
        // Misplaced part: keyboard 'type' placed inside 'mouse' channel!
        { mouse: humanizeMyuri({ type: async () => {} }) }
    ];
    for (const bad of invalidConfigs) {
        assert.throws(
            () => normalizeHumanize(bad),
            /humanize|seed|settings|channel|part|engine/i,
            `Malformed humanize config ${JSON.stringify(bad)} must throw`
        );
    }
    assert.throws(() => humanizeMyuri({ nonexistentPart: () => {} }), /no part/);
    assert.throws(() => humanizeMyuri({ move: 'not-a-function' }), /takes the function/);
    assert.ok(Array.isArray(HUMANIZE_CHANNEL_PARTS.mouse));
});

// ===========================================================================
// Suite 6 (52388be / 9ce02fa / a46aa46 / 1e4ce1a + #43 Bug 2 Fix):
// webgl-fp.js Retry Storm, client.startProfile fingerprint_preset + Shared Browser
// GPU/CPU Isolation, and AdsPower/Ziniao Null-Safe Preset Sanitization
// ===========================================================================

test(`Suite 6A (seed=${CHAOS_SEED}): [52388be + 9ce02fa + a46aa46 + Bug 2 Fix] webgl-fp.js filtering/retry storm & client.startProfile fingerprint_preset + shared-browser GPU/CPU isolation`, async (t) => {
    assert.equal(OR_SIMILAR_SUFFIX, ', or similar');
    const softwareRe = /Basic Render Driver|SwiftShader|llvmpipe|Software Rasterizer|Mesa OffScreen/i;

    // 1. buildPatchedPreset across windows / macos / linux & ffVersion formats
    for (const [osName, ffVer] of [
        ['windows', '159.0'],
        ['macos', 150],
        ['linux', null]
    ]) {
        const picked1 = await buildPatchedPreset(osName, { ffVersion: ffVer });
        assert.ok(picked1 && picked1.preset, `Expected valid preset from buildPatchedPreset(${osName})`);
        assert.equal(
            softwareRe.test(String(picked1.renderer || '')),
            false,
            `Software rasterizer leaked through buildPatchedPreset(${osName}): ${picked1.renderer}`
        );
        assert.match(String(picked1.screen || ''), /^\d+x\d+$/);

        // Must be structuredClone'd (mutating returned preset never pollutes subsequent draws)
        picked1.preset.webgl.unmaskedRenderer = 'MUTATED_SENTINEL';
        const picked2 = await buildPatchedPreset(osName, { ffVersion: ffVer });
        assert.notEqual(picked2.renderer, 'MUTATED_SENTINEL');
    }

    // 2. readWebgl(page) normal extraction & rejection fallback
    const okFp = await readWebgl({
        evaluate: async () => ({
            vendor: 'Apple',
            renderer: 'Apple M1, or similar',
            screen: '1512x982',
            ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0'
        })
    });
    assert.equal(okFp.vendor, 'Apple');
    assert.equal(okFp.renderer, 'Apple M1, or similar');

    const failedFp = await readWebgl({
        evaluate: async () => {
            throw new Error('Target page, context or browser has been closed');
        }
    });
    assert.deepEqual(failedFp, { vendor: null, renderer: null, screen: null, ua: null });

    // 3. startWithCleanFingerprint retry storm:
    //    - Retries `prof`, `prof-fp1`, `prof-fp2` ONLY on `/No recorded WebGL data/i` (direct & err.cause)
    //    - Succeeds on 3rd attempt
    const triedIds = [];
    const logs = [];
    const retryRes = await startWithCleanFingerprint(
        async (id, proxy, opts) => {
            triedIds.push(id);
            assert.equal(proxy, 'socks5://127.0.0.1:1080');
            assert.ok(opts.fingerprint_preset && typeof opts.fingerprint_preset === 'object');
            if (triedIds.length === 1) {
                throw new Error('ValueError: No recorded WebGL data for ("Apple", "Unrecorded Prototype GPU")');
            }
            if (triedIds.length === 2) {
                const wrapped = new Error('Camoufox launch failed');
                wrapped.cause = new Error('No recorded WebGL data for pair');
                throw wrapped;
            }
            return {
                getPage: async () => ({
                    evaluate: async () => ({
                        vendor: opts.fingerprint_preset.webgl?.unmaskedVendor || 'Google Inc. (NVIDIA)',
                        renderer: opts.fingerprint_preset.webgl?.unmaskedRenderer || 'ANGLE (NVIDIA), or similar',
                        screen: '1920x1080',
                        ua: 'Mozilla/5.0 Firefox/159.0'
                    })
                })
            };
        },
        async () => {},
        'acct-01',
        'socks5://127.0.0.1:1080',
        { os: 'windows', ff_version: '159.0' },
        { maxAttempts: 5, log: (m) => logs.push(m) }
    );
    assert.equal(retryRes.attempts, 3);
    assert.deepEqual(triedIds, ['acct-01', 'acct-01-fp1', 'acct-01-fp2']);
    assert.ok(logs.some((l) => l.includes('[原生WebGL]')));

    //    - Non-WebGL error (e.g. proxy auth / ECONNREFUSED) MUST rethrow immediately on attempt 1!
    let nonWebglCalls = 0;
    await assert.rejects(
        () =>
            startWithCleanFingerprint(
                async () => {
                    nonWebglCalls += 1;
                    throw new Error('ERR_PROXY_CONNECTION_FAILED: socks5 proxy unreachable');
                },
                async () => {},
                'acct-proxy-fail',
                'socks5://127.0.0.1:1080',
                { os: 'windows' },
                { maxAttempts: 5 }
            ),
        /ERR_PROXY_CONNECTION_FAILED/
    );
    assert.equal(nonWebglCalls, 1, 'Non-WebGL error must rethrow immediately without burning retries');

    //    - Exhausting all maxAttempts on No recorded WebGL data throws last error
    let exhaustedCalls = 0;
    await assert.rejects(
        () =>
            startWithCleanFingerprint(
                async () => {
                    exhaustedCalls += 1;
                    throw new Error(`No recorded WebGL data (attempt ${exhaustedCalls})`);
                },
                async () => {},
                'acct-exhaust',
                null,
                { os: 'linux' },
                { maxAttempts: 3 }
            ),
        /No recorded WebGL data \(attempt 3\)/
    );
    assert.equal(exhaustedCalls, 3);

    // 4. client.startProfile top-level fingerprint_preset forwarding + shared-browser GPU/CPU isolation (#43 Bug 2 fix!)
    const { launches, contexts } = createMockCamoufoxHarness();
    const profDir = path.join(tmpRoot, 'suite-6a-client-fp');
    fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });

    t.after(async () => {
        await client.stopAllActiveProfiles('suite-6a-cleanup');
        await client.closeSharedBrowser();
        client.setCamoufoxModule(null);
    });

    // 4a. Dedicated browser mode forwards top-level `fingerprint_preset` -> `launchOpts.fingerprint_preset`
    const customWinPreset = (await buildPatchedPreset('windows', { ffVersion: 159 })).preset;
    await client.startProfile('ded-fp-preset', {
        os: 'windows',
        profilesDir: profDir,
        useSharedBrowser: false,
        headless: true,
        geoip: false,
        recordTraffic: false,
        fingerprint_preset: customWinPreset
    });
    assert.equal(launches.length, 1);
    assert.deepEqual(launches[0].fingerprint_preset, customWinPreset);

    // 4b. Shared browser mode with `canvas_noise: false` (macOS default!) and TWO DIFFERENT GPU presets:
    //     Must NOT collide on sharedBrowsers cache key or throw Camoufox contextIdentity ValueError!
    const macPresetApple = {
        navigator: { platform: 'MacIntel', hardwareConcurrency: 8 },
        webgl: { unmaskedVendor: 'Apple', unmaskedRenderer: 'Apple M1, or similar' },
        screen: { width: 1440, height: 900 }
    };
    const macPresetAmd = {
        navigator: { platform: 'MacIntel', hardwareConcurrency: 16 },
        webgl: { unmaskedVendor: 'ATI Technologies Inc.', unmaskedRenderer: 'AMD Radeon Pro 5500M OpenGL Engine' },
        screen: { width: 1792, height: 1120 }
    };

    await client.startProfile('shared-mac-apple', {
        os: 'macos',
        profilesDir: profDir,
        useSharedBrowser: true,
        headless: false,
        canvas_noise: false,
        geoip: false,
        recordTraffic: false,
        fingerprint_preset: macPresetApple
    });
    await client.startProfile('shared-mac-amd', {
        os: 'macos',
        profilesDir: profDir,
        useSharedBrowser: true,
        headless: false,
        canvas_noise: false,
        geoip: false,
        recordTraffic: false,
        preset: macPresetAmd
    });
    // Both must succeed (0 contextIdentity ValueError) and launch 2 distinct shared browsers pinned to their respective GPUs!
    // Note: contexts[0] is the dedicated browser's context from 4a; contexts[1] and contexts[2] are the 2 shared-browser contexts.
    assert.equal(launches.length, 3, 'Distinct GPUs on canvas_noise=false shared browsers must isolate browser instances');
    assert.deepEqual(launches[1].webgl_config, ['Apple', 'Apple M1, or similar']);
    assert.deepEqual(launches[2].webgl_config, ['ATI Technologies Inc.', 'AMD Radeon Pro 5500M OpenGL Engine']);
    assert.deepEqual(contexts[1].contextOpts.preset, macPresetApple);
    assert.deepEqual(contexts[2].contextOpts.preset, macPresetAmd);

    // 4c. Shared browser mode with explicit distinct `cpu` configs must also isolate shared browsers,
    //     while a 3rd profile with IDENTICAL `(os, canvas_noise: false, webgl_config)` reuses the matching shared browser!
    await client.startProfile('shared-mac-apple-reuse', {
        os: 'macos',
        profilesDir: profDir,
        useSharedBrowser: true,
        headless: false,
        canvas_noise: false,
        geoip: false,
        recordTraffic: false,
        fingerprint_preset: macPresetApple
    });
    assert.equal(launches.length, 3, 'Identical macOS GPU preset must reuse existing matching shared browser');

    // Invalid uppercase 'Apple' manufacturer fails closed at assertCoherentCamouConfig,
    // while canonical lowercase 'apple' succeeds and creates its own isolated shared browser!
    await assert.rejects(
        () =>
            client.startProfile('shared-mac-bad-cpu-case', {
                os: 'macos',
                profilesDir: profDir,
                useSharedBrowser: true,
                headless: false,
                canvas_noise: false,
                geoip: false,
                recordTraffic: false,
                webgl_config: ['Apple', 'Apple M1, or similar'],
                cpu: { arch: 'arm', manufacturer: 'Apple' }
            }),
        /cpu-matches-hardware|CAMOUFOX_COHERENCE_VIOLATION/i
    );

    await client.startProfile('shared-mac-custom-cpu', {
        os: 'macos',
        profilesDir: profDir,
        useSharedBrowser: true,
        headless: false,
        canvas_noise: false,
        geoip: false,
        recordTraffic: false,
        webgl_config: ['Apple', 'Apple M1, or similar'],
        cpu: { arch: 'arm', manufacturer: 'apple' }
    });
    assert.equal(launches.length, 4, 'Explicitly distinct cpu option must not collide with cpu=null shared browser');

    // 4d. [P1-2 Regression]
    //   (i) Apple Silicon host running non-Apple AMD Mac donor preset defaults canvas_noise to true (presetWebglPair extracted before resolveDefaultCanvasNoise)
    assert.equal(
        resolveDefaultCanvasNoise({
            targetOs: 'macos',
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M3 Max',
            webglDonor: ['ATI Technologies Inc.', 'AMD Radeon Pro 5500M OpenGL Engine']
        }),
        true
    );

    //   (ii) `geoip: true` (where `effectiveLaunchConfig === null`) MUST STILL enforce `assertCoherentCamouConfig` fail-closed!
    await assert.rejects(
        () =>
            client.startProfile('shared-mac-bad-cpu-geoip-true', {
                os: 'macos',
                profilesDir: profDir,
                useSharedBrowser: true,
                headless: false,
                canvas_noise: false,
                geoip: true,
                recordTraffic: false,
                webgl_config: ['Apple', 'Apple M1, or similar'],
                cpu: { arch: 'arm', manufacturer: 'Apple' }
            }),
        /cpu-matches-hardware|CAMOUFOX_COHERENCE_VIOLATION/i
    );
    await assert.rejects(
        () =>
            client.startProfile('shared-win-apple-preset-geoip-true', {
                os: 'windows',
                profilesDir: profDir,
                useSharedBrowser: true,
                headless: false,
                canvas_noise: false,
                geoip: true,
                recordTraffic: false,
                fingerprint_preset: macPresetApple
            }),
        (err) => err?.code === 'CAMOUFOX_COHERENCE_VIOLATION' && /gpu-matches-os/i.test(err.message)
    );

    //   (iii) Shared-browser `env` & `cpu` key-order insensitivity + `undefined` filtering:
    //         differently ordered keys and trailing `undefined` values MUST reuse the exact same shared browser!
    const beforeEnvOrderLaunches = launches.length;
    await client.startProfile('shared-env-order-a', {
        os: 'macos',
        profilesDir: profDir,
        useSharedBrowser: true,
        headless: false,
        canvas_noise: false,
        geoip: false,
        recordTraffic: false,
        fingerprint_preset: macPresetApple,
        cpu: { arch: 'arm', manufacturer: 'apple', extraUndefined: undefined },
        env: { TZ: 'America/Chicago', LANG: 'en_US.UTF-8' }
    });
    assert.equal(launches.length, beforeEnvOrderLaunches + 1);
    await client.startProfile('shared-env-order-b', {
        os: 'macos',
        profilesDir: profDir,
        useSharedBrowser: true,
        headless: false,
        canvas_noise: false,
        geoip: false,
        recordTraffic: false,
        fingerprint_preset: macPresetApple,
        cpu: { manufacturer: 'apple', arch: 'arm' },
        env: { LANG: 'en_US.UTF-8', TZ: 'America/Chicago' }
    });
    assert.equal(launches.length, beforeEnvOrderLaunches + 1, 'Permuted env/cpu key order and undefined fields must hit identical shared-browser configKey');
});

test(`Suite 6B (seed=${CHAOS_SEED}): [1e4ce1a + 705bfe5] sanitizeAdsPowerProfileToCoherentPreset & sanitizeZiniaoProfileToCoherentPreset null-safe GPU limits, mediaDevices object shape & strictAppleSystemFont contract`, () => {
    // 1. Adversarial AdsPower & Ziniao raw profiles with unlisted/software GPUs, odd cores, 6GB RAM, Windows hostnames on macOS, random locally-administered MACs
    const adsCases = [
        {
            fbccId: 'ads-unknown-gpu-1',
            Platform: 'Win32',
            HardwareConcurrency: 7,
            DeviceMemory: 6,
            UNMASKED_RENDERER_WEBGL: 'Unlisted Quantum Prototype GPU X9999'
        },
        {
            fbccId: 'ads-swiftshader-mac',
            Platform: 'MacIntel',
            DeviceName: 'DESKTOP-WINLEAK99',
            HardwareConcurrency: 3,
            DeviceMemory: 12,
            UNMASKED_RENDERER_WEBGL: 'Google SwiftShader'
        },
        {
            fbccId: 'ads-empty-linux',
            Platform: 'Linux x86_64',
            HardwareConcurrency: 18,
            UNMASKED_RENDERER_WEBGL: ''
        }
    ];

    for (const rawAds of adsCases) {
        const res = sanitizeAdsPowerProfileToCoherentPreset(rawAds);
        assert.ok(res.healedPresetId);
        assert.equal(res.validation.passed, true, `Healed AdsPower profile must pass SKU validation: ${JSON.stringify(res.validation)}`);
        const expectedOs = rawAds.Platform === 'MacIntel' ? 'macos' : (rawAds.Platform.includes('Linux') ? 'linux' : 'windows');
        const fullCoherence = evaluatePlatformCoherence(res.healedTelemetry, expectedOs, {
            strict: true
        });
        assert.equal(fullCoherence.passed, true, `Healed AdsPower telemetry failed coherence: ${JSON.stringify(fullCoherence)}`);
        assert.equal(fullCoherence.score, 100);

        // 1e4ce1a null-safe lookupGpuPerformanceSpec guard: limits must always be finite positive integers
        const limits = res.healedTelemetry?.webgpu?.limits;
        if (limits) {
            assert.equal(Number.isFinite(limits.maxBufferSize) && limits.maxBufferSize > 0, true);
            assert.equal(Number.isFinite(limits.maxComputeWorkgroupSizeX) && limits.maxComputeWorkgroupSizeX > 0, true);
        }

        // 1e4ce1a mediaDevices shape guard: stackAndMediaHygiene.mediaDevices MUST be a metadata object, NEVER an Array!
        const mdMeta = res.healedTelemetry?.stackAndMediaHygiene?.mediaDevices;
        assert.equal(Boolean(mdMeta && typeof mdMeta === 'object' && !Array.isArray(mdMeta)), true);
        assert.equal(mdMeta.available, true);
        assert.equal(mdMeta.enumerateDevicesNative, true);
        assert.equal(mdMeta.unpermittedLabelsLeaked, false);
    }

    const ziniaoRes = sanitizeZiniaoProfileToCoherentPreset({
        ContainerId: 'ziniao-chaos-01',
        os: 'mac',
        device_info_str: 'LAPTOP-9988WIN',
        mac_address_str: 'FE:12:34:56:78:9A', // bit 1 === 1 (locally administered random MAC)
        browser_custome_v1: {
            os: 'mac',
            concurrent_hardware_num: 3,
            memery_device: 6,
            webgl_metadata: { switcher: 1, render: 'Unknown Virtual Adapter 0x0000' },
            port_scan_protection: { switcher: 1, value: '35174, 9222, invalid, 70000' }
        },
        canvas_fingerprint_skip_hosts: 'aliyun.com|taobao.com'
    });
    assert.equal(ziniaoRes.validation.passed, true);
    assert.equal(Array.isArray(ziniaoRes.healedTelemetry.stackAndMediaHygiene.mediaDevices), false);
    assert.deepEqual(ziniaoRes.absorbedSecurityPolicy.portScanProtection.allowedPorts, [35174, 9222]);
    assert.deepEqual(ziniaoRes.absorbedSecurityPolicy.canvasSkipHosts, ['aliyun.com', 'taobao.com']);
    assert.ok(ziniaoRes.repairsApplied.length >= 4);

    // 2. coherence-auditor.js Check 11 (-apple-system advisory on Windows/Linux vs strictAppleSystemFont: true hard fail)
    const baseTelemetry = sanitizeAdsPowerProfileToCoherentPreset({
        fbccId: 'auditor-apple-sys-font',
        Platform: 'Win32'
    }).healedTelemetry;
    const withAppleSys = structuredClone(baseTelemetry);
    withAppleSys.appleSystemFontMetrics = {
        leaked: true,
        appleSystemMonospaceWidth: 612,
        monospaceWidth: 500
    };

    const defaultAudit = evaluatePlatformCoherence(withAppleSys, 'windows', {
        strict: true
    });
    const fontCheckDefault = defaultAudit.checks.find((c) => c.name === 'storage-pdf-fonts-coherence');
    assert.equal(fontCheckDefault.passed, true, '-apple-system on Windows must be advisory pass by default');
    assert.match(
        String(fontCheckDefault.details || ''),
        /WARN:.*-apple-system/i,
        'Expected -apple-system advisory warning in storage-pdf-fonts-coherence details'
    );

    const strictAppleAudit = evaluatePlatformCoherence(withAppleSys, 'windows', {
        strict: true,
        strictAppleSystemFont: true
    });
    const fontCheckStrict = strictAppleAudit.checks.find((c) => c.name === 'storage-pdf-fonts-coherence');
    assert.equal(fontCheckStrict.passed, false, 'strictAppleSystemFont: true must hard-fail -apple-system on Windows');
    assert.ok(CAMOUFOX_COHERENCE_CONSTANTS);
});
