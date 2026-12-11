import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import {
    buildHardwareCoherenceAuditMeta,
    writeProfileStartPage,
    purgeStaleHudPayloads,
    resolvePyObjcPythonSync,
    spawnBrowserAccountHud
} from '../desktop/browser-branding.mjs';
import { USABLE_DEVICE_PRESET_CATALOG } from '../src/camoufox/device-presets.js';
import { purgeLegacyBundledAppExtensions } from '../desktop/scripts/stage-resources.mjs';

function extractStartPageScript(html) {
    const match = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(match, 'start.html must contain an inline <script> block');
    return match[1];
}

/**
 * Execute `runLiveSelfAudit()` extracted from generated `start.html` inside a
 * controlled VM sandbox so we can deterministically verify Checks 12, 14, 15, 16
 * against real-world coherent and leaky browser environments.
 */
async function runStartPageSelfAuditInSandbox(html, envOverrides = {}) {
    const scriptBody = extractStartPageScript(html);

    const elements = new Map();
    const makeEl = (id = '', tag = 'div') => ({
        id,
        tagName: String(tag || 'div').toUpperCase(),
        textContent: '',
        innerHTML: '',
        style: {},
        ...(tag === 'div' && envOverrides.scrollbarWidth !== undefined
            ? { offsetWidth: 100, clientWidth: 100 - envOverrides.scrollbarWidth }
            : {}),
        ...(tag === 'iframe' && envOverrides.iframeWindow
            ? { contentWindow: envOverrides.iframeWindow }
            : {}),
        setAttribute() {},
        getContext(kind) {
            if (kind === '2d') {
                let currentFont = '';
                return {
                    fillStyle: '',
                    get font() { return currentFont; },
                    set font(val) { currentFont = String(val || ''); },
                    fillRect() {},
                    fillText() {},
                    getImageData() {
                        const buf = new Uint8ClampedArray(240 * 60 * 4);
                        if (!envOverrides.blankCanvas) {
                            buf[0] = 255; buf[1] = 102; buf[2] = 0; buf[3] = 255;
                        }
                        return { data: buf };
                    },
                    measureText(txt) {
                        if (typeof envOverrides.measureText === 'function') {
                            return { width: envOverrides.measureText(currentFont, txt) };
                        }
                        return { width: 500 };
                    }
                };
            }
            if ((kind === 'webgl2' || kind === 'webgl' || kind === 'experimental-webgl') && envOverrides.webgl) {
                const glSpec = envOverrides.webgl;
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
                        if (param === 0x9245 || param === 0x1f00) return glSpec.vendor ?? 'Google Inc. (Intel)';
                        if (param === 0x9246 || param === 0x1f01) return glSpec.renderer ?? 'ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)';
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
                        for (let i = 0; i < out.length; i += 4) {
                            out[i] = 51; out[i + 1] = 102; out[i + 2] = 153; out[i + 3] = 255;
                        }
                    }
                };
            }
            return null;
        },
        toDataURL() { return 'data:image/png;base64,AAAA'; }
    });
    for (const id of ['live-audit-pill', 'audit-summary-bar', 'audit-checks-grid']) {
        elements.set(id, makeEl(id));
    }

    const nativeFn = (name) => {
        const fn = function () {};
        Object.defineProperty(fn, 'name', { value: name, configurable: true });
        return fn;
    };

    const origToString = Function.prototype.toString;
    const customNativeFns = new Set();

    let getCurrentPositionCalls = 0;
    let getUserMediaCalls = 0;

    const makeMediaDevices = () => {
        const enumerateDevices = async () => envOverrides.mediaDevicesList ?? [
            { kind: 'videoinput', label: '' },
            { kind: 'audioinput', label: '' }
        ];
        const getUserMedia = async (constraints) => {
            getUserMediaCalls += 1;
            if (typeof envOverrides.getUserMedia === 'function') {
                return envOverrides.getUserMedia(constraints);
            }
            throw new Error('NotAllowedError');
        };
        customNativeFns.add(enumerateDevices);
        customNativeFns.add(getUserMedia);
        return { enumerateDevices, getUserMedia };
    };

    const perms = envOverrides.permissions ?? {
        geolocation: 'prompt',
        camera: 'prompt',
        microphone: 'prompt'
    };

    const nav = {
        userAgent: envOverrides.userAgent ?? 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0',
        platform: envOverrides.platform ?? 'Win32',
        appVersion: envOverrides.appVersion ?? '5.0 (Windows)',
        oscpu: envOverrides.oscpu ?? 'Windows NT 10.0; Win64; x64',
        hardwareConcurrency: envOverrides.hardwareConcurrency ?? 8,
        maxTouchPoints: envOverrides.maxTouchPoints ?? 0,
        language: envOverrides.language ?? 'en-US',
        languages: envOverrides.languages ?? ['en-US', 'en'],
        webdriver: false,
        mediaDevices: makeMediaDevices(),
        permissions: {
            async query({ name }) {
                return { state: perms[name] ?? 'prompt' };
            }
        },
        geolocation: {
            getCurrentPosition(success, error) {
                getCurrentPositionCalls += 1;
                if (envOverrides.geoSilentResolve) {
                    setTimeout(() => success({ coords: { latitude: 40.7128, longitude: -74.006 } }), 1);
                } else if (envOverrides.geoReject) {
                    setTimeout(() => error({ code: 1 }), 1);
                }
            }
        },
        ...(envOverrides.webgpu !== undefined
            ? {
                gpu: {
                    async requestAdapter() {
                        return envOverrides.webgpu;
                    }
                }
            }
            : {}),
        ...(envOverrides.storageEstimate !== undefined
            ? {
                storage: {
                    async estimate() {
                        return envOverrides.storageEstimate;
                    }
                }
            }
            : {}),
        ...(envOverrides.extraNavigator || {})
    };

    const audioState = envOverrides.audioState ?? 'suspended';
    const audioOutputLatency = envOverrides.audioOutputLatency ?? 0;
    const audioSampleRate = envOverrides.audioSampleRate ?? 44100;
    const audioDestination = envOverrides.audioDestination ?? { maxChannelCount: 2, channelCount: 2 };
    const audioResumeState = envOverrides.audioResumeState ?? null;
    const audioResumeLatency = envOverrides.audioResumeLatency;
    const audioResumeDelayMs = envOverrides.audioResumeDelayMs ?? 0;

    class MockAudioContext {
        constructor() {
            this.state = audioState;
            this.sampleRate = audioSampleRate;
            this.outputLatency = audioOutputLatency;
            this.destination = audioDestination;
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
            if (typeof audioResumeLatency === 'number') {
                this.outputLatency = audioResumeLatency;
            }
            for (const fn of (this._listeners.get('statechange') || [])) {
                try { fn(); } catch {}
            }
        }
        async close() {}
    }

    const float64FromHex = (hi, lo) => {
        const b = new ArrayBuffer(8);
        const dv = new DataView(b);
        dv.setUint32(0, hi >>> 0, false);
        dv.setUint32(4, lo >>> 0, false);
        return dv.getFloat64(0, false);
    };
    // SpiderMonkey 159 fdlibm exact IEEE-754 values (Node.js V8 differs by 1 ULP on Math.pow(PI, -100))
    const smPowPiNeg100 = float64FromHex(0x359cd906, 0x5a12ae75);
    const smTanNeg1e300 = float64FromHex(0xbff6be41, 0x1f37ac77);
    const sandboxMath = envOverrides.useRawHostMath
        ? Math
        : Object.create(Math, {
            pow: {
                value: (x, y) => (x === Math.PI && y === -100 ? smPowPiNeg100 : Math.pow(x, y)),
                configurable: true
            },
            tan: {
                value: (x) => (x === -1e300 ? smTanNeg1e300 : Math.tan(x)),
                configurable: true
            }
        });

    const blobStore = new Map();
    const MockBlob = envOverrides.enableWorker
        ? class MockBlob {
            constructor(parts) {
                this._code = Array.isArray(parts) ? parts.join('') : String(parts || '');
            }
        }
        : undefined;
    const MockURL = envOverrides.enableWorker
        ? {
            createObjectURL(blob) {
                const u = 'blob:mock-' + Math.random().toString(36).slice(2);
                blobStore.set(u, blob?._code || '');
                return u;
            },
            revokeObjectURL(u) {
                blobStore.delete(u);
            }
        }
        : undefined;
    const MockWorker = envOverrides.enableWorker
        ? class MockWorker {
            constructor(url) {
                this._code = blobStore.get(url) || '';
                this.onmessage = null;
                this.onerror = null;
            }
            postMessage(msg) {
                setTimeout(() => {
                    try {
                        const workerNav = {
                            userAgent: nav.userAgent,
                            platform: nav.platform,
                            hardwareConcurrency: nav.hardwareConcurrency,
                            language: nav.language,
                            languages: nav.languages,
                            webdriver: nav.webdriver,
                            ...(envOverrides.workerNavigator || {})
                        };
                        const workerSelf = {
                            navigator: workerNav,
                            Intl: envOverrides.workerIntl || envOverrides.intlMock || Intl,
                            Math: sandboxMath,
                            Array,
                            Boolean,
                            onmessage: null,
                            postMessage: (payload) => {
                                this.onmessage?.({ data: payload });
                            },
                            ...(envOverrides.workerSelf || {})
                        };
                        workerSelf.self = workerSelf;
                        const wCtx = vm.createContext(workerSelf);
                        vm.runInContext(this._code, wCtx);
                        if (typeof workerSelf.onmessage === 'function') {
                            workerSelf.onmessage({ data: msg });
                        } else {
                            this.onerror?.(new Error('worker onmessage missing'));
                        }
                    } catch (err) {
                        this.onerror?.(err);
                    }
                }, 1);
            }
            terminate() {}
        }
        : undefined;

    const sandbox = {
        console,
        setTimeout,
        clearTimeout,
        setInterval,
        clearInterval,
        Promise,
        Math: sandboxMath,
        Date: envOverrides.dateMock || Date,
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
        Intl: envOverrides.intlMock || Intl,
        Blob: MockBlob,
        URL: MockURL,
        Worker: MockWorker,
        navigator: nav,
        screen: envOverrides.screen ?? { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 },
        devicePixelRatio: envOverrides.devicePixelRatio ?? 1,
        outerWidth: envOverrides.outerWidth ?? 1280,
        outerHeight: envOverrides.outerHeight ?? 800,
        ...(envOverrides.innerWidth !== undefined ? { innerWidth: envOverrides.innerWidth } : {}),
        ...(envOverrides.innerHeight !== undefined ? { innerHeight: envOverrides.innerHeight } : {}),
        ...(envOverrides.performance !== undefined ? { performance: envOverrides.performance } : {}),
        ...(envOverrides.rtcCandidates !== undefined
            ? {
                RTCPeerConnection: class MockRTCPeerConnection {
                    createDataChannel() {}
                    async createOffer() { return { sdp: '' }; }
                    async setLocalDescription() {
                        setTimeout(() => {
                            for (const cand of envOverrides.rtcCandidates) {
                                this.onicecandidate?.({ candidate: { candidate: cand } });
                            }
                            this.onicecandidate?.({ candidate: null });
                        }, 1);
                    }
                    close() {}
                }
            }
            : {}),
        ReportingObserver: function ReportingObserver() {},
        AudioContext: MockAudioContext,
        speechSynthesis: {
            getVoices: () => envOverrides.voices ?? [
                { name: 'Microsoft David', voiceURI: 'urn:moz-tts:sapi:Microsoft David', lang: 'en-US', default: true }
            ]
        },
        matchMedia: envOverrides.matchMedia ?? (() => ({ matches: true })),
        document: {
            readyState: 'complete',
            body: { appendChild() {}, removeChild() {} },
            createElement: (tag) => makeEl('', tag),
            getElementById: (id) => elements.get(id) || null,
            addEventListener() {},
            ...(envOverrides.extraDocument || {})
        },
        ...(envOverrides.extraWindow || {})
    };
    sandbox.window = sandbox;

    // Prevent auto-scheduling on load; we invoke runLiveSelfAudit() explicitly and capture checks.
    const instrumentedScript = scriptBody
        .replace('const checks = [];', 'const checks = []; globalThis.__capturedChecks = checks;')
        .replace('__scheduleSelfAudit();', '');

    const ctx = vm.createContext(sandbox);
    // Patch Function.prototype.toString inside the VM context so our mock mediaDevices functions look native
    vm.runInContext(`
      const __origToString = Function.prototype.toString;
      const __nativeMark = new WeakSet();
      globalThis.__markNativeInSandbox = (fn) => __nativeMark.add(fn);
      Function.prototype.toString = function () {
        if (__nativeMark.has(this)) return 'function ' + (this.name || '') + '() { [native code] }';
        return __origToString.call(this);
      };
      __nativeMark.add(Function.prototype.toString);
      ${envOverrides.nonNativeEnumerateDevices ? '' : '__nativeMark.add(navigator.mediaDevices.enumerateDevices);'}
      ${envOverrides.nonNativeGetUserMedia ? '' : '__nativeMark.add(navigator.mediaDevices.getUserMedia);'}
    `, ctx);
    if (typeof envOverrides.beforeRun === 'function') {
        envOverrides.beforeRun(ctx, sandbox);
    }

    vm.runInContext(instrumentedScript, ctx);
    await vm.runInContext('runLiveSelfAudit()', ctx);
    return {
        checks: ctx.__capturedChecks,
        getCurrentPositionCalls,
        getUserMediaCalls
    };
}

test('P0 #5: start.html never writes plaintext password, TOTP secret, or target="_self" links', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'branding-p0-5-'));
    try {
        const startPath = writeProfileStartPage(tmp, {
            profile: {
                id: 'prof-sec-1',
                serial_number: 7,
                name: 'Sec Test',
                account_email: 'alice@example.com',
                account_password: 'S3cr3t!Password#2026',
                account_totp: 'JBSWY3DPEHPK3PXP'
            },
            preset: { os: 'windows', deviceModel: 'Dell XPS 16' },
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'windows',
                fakeMediaStreams: false,
                audioOutputLatency: null
            }
        });

        const html = fs.readFileSync(startPath, 'utf8');
        // Secrets must never appear anywhere in start.html
        assert.equal(html.includes('S3cr3t!Password#2026'), false, 'raw password leaked into start.html');
        assert.equal(html.includes('JBSWY3DPEHPK3PXP'), false, 'raw TOTP seed leaked into start.html');
        assert.equal(html.includes('const __pw'), false, '__pw global must be removed');
        assert.equal(html.includes('const __totp'), false, '__totp global must be removed');
        assert.equal(html.includes('id="pw-val"'), false, '#pw-val secret container must be removed');
        assert.equal(html.includes('computeTotpCode'), false, 'inline TOTP computation must be removed');
        assert.equal(html.includes('togglePw'), false, 'togglePw must be removed');

        // Safe non-secret status indicators must be rendered
        assert.ok(html.includes('已配置（请在 Camoufox Studio 或悬浮窗查看/复制）'));
        assert.ok(html.includes('已配置（请在 Camoufox Studio 或悬浮窗查看/复制动态码）'));

        // Quick links must open in a new tab with noopener noreferrer, never _self
        assert.equal(html.includes('target="_self"'), false, 'start.html must not contain target="_self" links');
        const quickLinks = html.match(/<div class="quick-bar">[\s\S]*?<\/div>/)?.[0] || '';
        const anchorTags = quickLinks.match(/<a\s[^>]+>/g) || [];
        assert.ok(anchorTags.length >= 6, 'expected quick-bar anchor tags');
        for (const tag of anchorTags) {
            assert.ok(tag.includes('target="_blank"'), `expected target="_blank" in ${tag}`);
            assert.ok(tag.includes('rel="noopener noreferrer"'), `expected rel="noopener noreferrer" in ${tag}`);
        }
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('P0 #2, #3, #8, #9 & P1 #11: start.html self-audit checks stay strictly passive and accept stock Firefox 159', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'branding-audit-'));
    try {
        const startPath = writeProfileStartPage(tmp, {
            profile: { id: 'prof-win-1', serial_number: 1, name: 'Win Profile' },
            preset: { os: 'windows', deviceModel: 'Dell XPS 16' },
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'windows',
                fakeMediaStreams: false,
                audioOutputLatency: 0.022
            }
        });
        const html = fs.readFileSync(startPath, 'utf8');

        // 1. Clean stock Firefox 159 Windows profile (Gamepad + WebMIDI present, fakeMediaStreams=false,
        //    geo prompt passive, suspended AudioContext outputLatency === 0, -apple-system matches fallback)
        const cleanRun = await runStartPageSelfAuditInSandbox(html, {
            extraNavigator: {
                getGamepads: () => [],
                requestMIDIAccess: async () => ({})
            },
            audioState: 'suspended',
            audioOutputLatency: 0,
            measureText: () => 500
        });
        const byPrefix = (list, prefix) => list.find((c) => c.name.startsWith(prefix));
        assert.equal(cleanRun.getCurrentPositionCalls, 0, 'start.html must NEVER call getCurrentPosition() on auto-load (triggers doorhanger)');
        assert.equal(cleanRun.getUserMediaCalls, 0, 'start.html must NEVER call getUserMedia() on auto-load');
        assert.equal(byPrefix(cleanRun.checks, '12.').ok, true, 'Check 12 should pass when -apple-system falls back');
        assert.equal(byPrefix(cleanRun.checks, '14.').ok, true, 'Check 14 should pass passively when geoPermission=prompt');
        assert.equal(byPrefix(cleanRun.checks, '15.').ok, true, 'Check 15 should pass passively when fakeMediaStreams=false');
        assert.equal(byPrefix(cleanRun.checks, '16.').ok, true, 'Check 16 should pass with stock Gamepad/WebMIDI and suspended outputLatency===0');

        // 2. Surface -apple-system CoreText resolution on Windows as an advisory note (not a red hard fail)
        const appleSysRun = await runStartPageSelfAuditInSandbox(html, {
            measureText: (font) => (font.includes('-apple-system') ? 450 : 500)
        });
        const c12Advisory = byPrefix(appleSysRun.checks, '12.');
        assert.equal(c12Advisory.ok, true, 'Check 12 must not red-fail Windows profiles for upstream CoreText -apple-system alias');
        assert.ok(c12Advisory.detail.includes('-apple-system'), 'Check 12 should surface -apple-system advisory note in detail');

        // 2b. Named macOS font leak on Windows must still hard-fail Check 12
        const namedFontLeakRun = await runStartPageSelfAuditInSandbox(html, {
            measureText: (font) => (font.includes('PingFang SC') ? 420 : 500)
        });
        const c12Leak = byPrefix(namedFontLeakRun.checks, '12.');
        assert.equal(c12Leak.ok, false, 'Check 12 must fail when a named macOS font leaks on Windows');
        assert.ok(c12Leak.detail.includes('PingFang SC'));

        // 3. Check 14 fails if geolocation permission is pre-granted
        const geoGrantedRun = await runStartPageSelfAuditInSandbox(html, {
            permissions: { geolocation: 'granted', camera: 'prompt', microphone: 'prompt' }
        });
        assert.equal(byPrefix(geoGrantedRun.checks, '14.').ok, false, 'Check 14 must fail when geoPermission=granted');

        // 4. Detect suspended AudioContext non-zero outputLatency contradiction (P1 #11)
        const audioLeakRun = await runStartPageSelfAuditInSandbox(html, {
            audioState: 'suspended',
            audioOutputLatency: 0.022
        });
        const c16Leak = byPrefix(audioLeakRun.checks, '16.');
        assert.equal(c16Leak.ok, false, 'Check 16 must fail when AudioContext.state=suspended reports outputLatency !== 0');
        assert.ok(c16Leak.detail.includes('suspended'));

        // 5. Check 15 must reject expectedSpec.fakeMediaStreams === true
        const badSpecPath = writeProfileStartPage(tmp, {
            profile: { id: 'prof-win-2', serial_number: 2, name: 'Bad Fake Stream Spec' },
            preset: { os: 'windows', deviceModel: 'Dell XPS 16' },
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'windows',
                fakeMediaStreams: true
            }
        });
        const badSpecRun = await runStartPageSelfAuditInSandbox(fs.readFileSync(badSpecPath, 'utf8'));
        assert.equal(byPrefix(badSpecRun.checks, '15.').ok, false, 'Check 15 must fail when fakeMediaStreams is true');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('P0 #7: purgeLegacyBundledAppExtensions removes stale app-global and distribution google-qr-sms-helper*.xpi', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'stage-ext-purge-'));
    try {
        const fakeApp = path.join(tmp, 'Camoufox.app');
        const browserExtDir = path.join(fakeApp, 'Contents', 'Resources', 'browser', 'extensions');
        const distExtDir = path.join(fakeApp, 'Contents', 'Resources', 'distribution', 'extensions');
        const addonsDir = path.join(fakeApp, 'Contents', 'Resources', 'addons');
        fs.mkdirSync(browserExtDir, { recursive: true });
        fs.mkdirSync(distExtDir, { recursive: true });
        fs.mkdirSync(addonsDir, { recursive: true });

        const legacyBrowserXpi = path.join(browserExtDir, 'google-qr-sms-helper@camoufox.local.xpi');
        const legacyDistXpi = path.join(distExtDir, 'google-qr-sms-helper-v1.1.1.xpi');
        const unrelatedXpi = path.join(browserExtDir, 'ublock@raymondhill.net.xpi');
        const qrSymlink = path.join(addonsDir, 'google-qr-sms-helper');
        const uboDir = path.join(addonsDir, 'UBO');

        fs.writeFileSync(legacyBrowserXpi, 'fake-xpi-1');
        fs.writeFileSync(legacyDistXpi, 'fake-xpi-2');
        fs.writeFileSync(unrelatedXpi, 'keep-me');
        fs.mkdirSync(uboDir, { recursive: true });
        fs.symlinkSync('/nonexistent/machine-specific/path', qrSymlink);

        const removed = purgeLegacyBundledAppExtensions(fakeApp);
        assert.equal(removed.length, 3);
        assert.equal(fs.existsSync(legacyBrowserXpi), false, 'browser/extensions legacy xpi must be deleted');
        assert.equal(fs.existsSync(legacyDistXpi), false, 'distribution/extensions legacy xpi must be deleted');
        assert.equal(fs.lstatSync(qrSymlink, { throwIfNoEntry: false }), undefined, 'addons symlink must be deleted');
        assert.equal(fs.existsSync(unrelatedXpi), true, 'unrelated extensions must be preserved');
        assert.equal(fs.existsSync(uboDir), true, 'UBO addon dir must be preserved');

        // Verify stage-resources.mjs invokes purgeLegacyBundledAppExtensions BEFORE codesign
        const stageScriptPath = fileURLToPath(new URL('../desktop/scripts/stage-resources.mjs', import.meta.url));
        const stageSrc = fs.readFileSync(stageScriptPath, 'utf8');
        const purgePos = stageSrc.indexOf('purgeLegacyBundledAppExtensions(dstApp)');
        const codesignPos = stageSrc.indexOf("'/usr/bin/codesign', ['--force', '--deep', '--sign', '-', dstApp]");
        assert.ok(purgePos > 0 && codesignPos > 0 && purgePos < codesignPos, 'purge must run BEFORE ad-hoc codesigning');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('P2 #28: purgeStaleHudPayloads & spawnBrowserAccountHud clean up crashed/stale .hud-*.json secret files', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hud-cleanup-'));
    try {
        const staleFile = path.join(tmp, '.hud-1234-100000.json');
        const freshFile = path.join(tmp, '.hud-1234-999999.json');
        const otherFile = path.join(tmp, 'keep.json');
        fs.writeFileSync(staleFile, '{"password":"OLD_SECRET"}');
        fs.writeFileSync(freshFile, '{"password":"ACTIVE_SECRET"}');
        fs.writeFileSync(otherFile, '{"ok":true}');

        const oldDate = new Date(Date.now() - 30000);
        fs.utimesSync(staleFile, oldDate, oldDate);

        const removed = purgeStaleHudPayloads(tmp, { maxAgeMs: 15000 });
        assert.equal(removed, 1);
        assert.equal(fs.existsSync(staleFile), false, 'stale .hud-*.json must be purged');
        assert.equal(fs.existsSync(freshFile), true, 'fresh .hud-*.json within grace window must remain');
        assert.equal(fs.existsSync(otherFile), true, 'non-hud files must remain untouched');

        if (process.platform === 'darwin') {
            // Spawn a fake python that passes the PyObjC probe but crashes immediately without deleting payload
            const fakePy = path.join(tmp, 'fake-python.sh');
            fs.writeFileSync(fakePy, '#!/bin/sh\nif [ "$1" = "-c" ]; then exit 0; fi\nexit 1\n', { mode: 0o755 });
            const prevEnv = process.env.CAMOUFOX_PYOBJC_PYTHON;
            process.env.CAMOUFOX_PYOBJC_PYTHON = fakePy;
            try {
                // Create another stale file to confirm spawn purges stale files too
                const stale2 = path.join(tmp, '.hud-999-100001.json');
                fs.writeFileSync(stale2, '{"password":"STALE2"}');
                fs.utimesSync(stale2, oldDate, oldDate);

                // Clean freshFile first so we only observe new spawn's payload
                fs.unlinkSync(freshFile);

                const hud = spawnBrowserAccountHud({
                    profile: {
                        id: 'prof-hud-1',
                        serial_number: 5,
                        account_email: 'hud@example.com',
                        account_password: 'CRASH_TEST_PASSWORD',
                        account_totp: 'JBSWY3DPEHPK3PXP'
                    },
                    pid: process.pid,
                    runtimeRoot: tmp
                });
                assert.ok(hud, 'spawnBrowserAccountHud should return handle');

                // Wait for fake-python to exit and trigger child.once('exit', cleanupPayload)
                await new Promise((r) => setTimeout(r, 350));

                const remainingHudFiles = fs.readdirSync(tmp).filter((f) => f.startsWith('.hud-') && f.endsWith('.json'));
                assert.deepEqual(remainingHudFiles, [], 'crashed HUD process must not leave .hud-*.json secret files on disk');
                hud.close();
            } finally {
                if (prevEnv === undefined) delete process.env.CAMOUFOX_PYOBJC_PYTHON;
                else process.env.CAMOUFOX_PYOBJC_PYTHON = prevEnv;
            }
        }
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('resolvePyObjcPythonSync discovers versioned Homebrew python3.x even when default python3 lacks PyObjC', () => {
    if (process.platform !== 'darwin') return;
    const prevEnv = process.env.CAMOUFOX_PYOBJC_PYTHON;
    const prevDisable = process.env.CAMOUFOX_DISABLE_PYOBJC;
    delete process.env.CAMOUFOX_PYOBJC_PYTHON;
    delete process.env.CAMOUFOX_DISABLE_PYOBJC;
    try {
        const py = resolvePyObjcPythonSync({ bypassCache: true });
        // If any Homebrew python3.x on this machine has Foundation/AppKit/objc, it must be discovered.
        if (fs.existsSync('/opt/homebrew/lib/python3.14/site-packages/Foundation')) {
            assert.ok(py, 'must resolve a PyObjC-capable Python when python3.14 has PyObjC installed');
            assert.match(py, /python3/);
        }
    } finally {
        if (prevEnv === undefined) delete process.env.CAMOUFOX_PYOBJC_PYTHON;
        else process.env.CAMOUFOX_PYOBJC_PYTHON = prevEnv;
        if (prevDisable === undefined) delete process.env.CAMOUFOX_DISABLE_PYOBJC;
        else process.env.CAMOUFOX_DISABLE_PYOBJC = prevDisable;
    }
});

test('Check 17: all USABLE_DEVICE_PRESET_CATALOG entries pass buildHardwareCoherenceAuditMeta with zero SKU issues', () => {
    assert.ok(Array.isArray(USABLE_DEVICE_PRESET_CATALOG) && USABLE_DEVICE_PRESET_CATALOG.length > 0);
    for (const preset of USABLE_DEVICE_PRESET_CATALOG) {
        const meta = buildHardwareCoherenceAuditMeta({
            profile: { id: `preset-check-${preset.presetId}` },
            preset,
            expectedSpec: {
                os: preset.os,
                cores: preset.hardwareConcurrency,
                gpuVendor: preset.webgl?.unmaskedVendor,
                gpuRenderer: preset.webgl?.unmaskedRenderer,
                screenW: preset.screen?.width,
                screenH: preset.screen?.height,
                dpr: preset.screen?.devicePixelRatio,
                deviceModel: preset.deviceModel,
                cpuModel: preset.cpuModel,
                gpuModel: preset.gpuModel,
                ramGb: preset.ramGb,
                storageGb: preset.storageGb,
                architecture: preset.architecture,
                osVersion: preset.osVersion,
                maxTouchPoints: typeof preset.maxTouchPoints === 'number' ? preset.maxTouchPoints : 0,
                webgpuAdapterInfo: preset.webgl?.GPUAdapterInfo || null
            }
        });
        assert.equal(meta.skuConfigChecked, true, `preset ${preset.presetId} must run SKU config audit`);
        assert.deepEqual(
            meta.skuConfigIssues,
            [],
            `preset ${preset.presetId} (${preset.deviceModel}) failed hardware SKU audit: ${meta.skuConfigIssues.join('; ')}`
        );
    }
});

test('Check 17: live hardware coherence audit passes coherent macOS/Windows SKUs and catches cross-dimensional contradictions', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'branding-hw-coherence-'));
    const byPrefix = (list, prefix) => list.find((c) => c.name.startsWith(prefix));
    const realisticMacMatchMedia = (q) => {
        if (q.includes('rec2020') || q.includes('color-gamut: p3') || q.includes('dynamic-range: high') || q.includes('pointer: coarse')) {
            return { matches: false };
        }
        return { matches: true };
    };
    try {
        // 1. Coherent macOS Apple M3 Max 16-core 1728x1117 @2x with Gecko-sanitized "Apple M1, or similar"
        const macPath = writeProfileStartPage(tmp, {
            profile: { id: 'prof-mac-ok', serial_number: 11, name: 'Mac M3 Max' },
            preset: {
                os: 'macos',
                deviceModel: 'MacBook Pro 16" (M3 Max, 2023)',
                cpuModel: 'Apple M3 Max',
                gpuModel: 'Apple M3 Max',
                hardwareConcurrency: 16,
                ramGb: 48,
                storageGb: 1024,
                architecture: 'arm',
                osVersion: '15.3.1',
                screen: { width: 1728, height: 1117, devicePixelRatio: 2 },
                webgl: {
                    unmaskedVendor: 'Apple',
                    unmaskedRenderer: 'Apple M1, or similar',
                    GPUAdapterInfo: { vendor: 'apple', architecture: 'metal-3' }
                }
            },
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'macos',
                cores: 16,
                gpuVendor: 'Apple',
                gpuRenderer: 'Apple M1, or similar',
                screenW: 1728,
                screenH: 1117,
                dpr: 2,
                deviceModel: 'MacBook Pro 16" (M3 Max, 2023)',
                cpuModel: 'Apple M3 Max',
                gpuModel: 'Apple M3 Max',
                ramGb: 48,
                storageGb: 1024,
                architecture: 'arm',
                osVersion: '15.3.1',
                maxTouchPoints: 0,
                fakeMediaStreams: false
            }
        });
        const macHtml = fs.readFileSync(macPath, 'utf8');
        assert.ok(macHtml.includes('18 维'));
        const macOkRun = await runStartPageSelfAuditInSandbox(macHtml, {
            userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0',
            platform: 'MacIntel',
            appVersion: '5.0 (Macintosh)',
            oscpu: 'Intel Mac OS X 10.15',
            hardwareConcurrency: 16,
            maxTouchPoints: 0,
            screen: { width: 1728, height: 1117, availWidth: 1728, availHeight: 1092, colorDepth: 30, pixelDepth: 30 },
            devicePixelRatio: 2,
            audioSampleRate: 48000,
            matchMedia: realisticMacMatchMedia,
            webgl: {
                vendor: 'Apple',
                renderer: 'Apple M1, or similar',
                maxTextureSize: 16384,
                maxCubeMapTextureSize: 16384,
                maxRenderbufferSize: 16384,
                maxViewportDims: [16384, 16384],
                aliasedLineWidthRange: [1, 1]
            },
            webgpu: {
                info: { vendor: 'apple', architecture: 'metal-3' },
                limits: { maxBufferSize: 2147483644, maxTextureDimension2D: 32767, maxComputeWorkgroupSizeX: 1024 }
            },
            storageEstimate: { quota: 50 * 1024 ** 3, usage: 1024 * 1024 }
        });
        assert.equal(macOkRun.checks.length, 18, 'start.html must run 18 self-audit checks');
        const c17MacOk = byPrefix(macOkRun.checks, '17.');
        assert.equal(c17MacOk.ok, true, `Expected coherent macOS M3 Max to pass Check 17, got: ${c17MacOk.detail}`);
        assert.ok(c17MacOk.detail.includes('Apple M3 Max'));
        assert.equal(byPrefix(macOkRun.checks, '18.').ok, true, `Expected coherent macOS M3 Max to pass Check 18, got: ${byPrefix(macOkRun.checks, '18.').detail}`);

        // 2. Live WebGL ALIASED_LINE_WIDTH_RANGE=[1, 10] on macOS Metal fails Check 17
        const macBadLineRun = await runStartPageSelfAuditInSandbox(macHtml, {
            hardwareConcurrency: 16,
            screen: { width: 1728, height: 1117, availWidth: 1728, availHeight: 1092, colorDepth: 30, pixelDepth: 30 },
            devicePixelRatio: 2,
            matchMedia: realisticMacMatchMedia,
            webgl: {
                vendor: 'Apple',
                renderer: 'Apple M1, or similar',
                aliasedLineWidthRange: [1, 10]
            }
        });
        const c17BadLine = byPrefix(macBadLineRun.checks, '17.');
        assert.equal(c17BadLine.ok, false, 'Check 17 must fail on ALIASED_LINE_WIDTH_RANGE=[1, 10] on macOS Metal');
        assert.ok(c17BadLine.detail.includes('ALIASED_LINE_WIDTH_RANGE'));

        // 3. Live macOS Gecko reporting (color-gamut: p3)===true fails Check 17
        const macBadP3Run = await runStartPageSelfAuditInSandbox(macHtml, {
            hardwareConcurrency: 16,
            screen: { width: 1728, height: 1117, availWidth: 1728, availHeight: 1092, colorDepth: 30, pixelDepth: 30 },
            devicePixelRatio: 2,
            matchMedia: (q) => ({ matches: !q.includes('rec2020') && !q.includes('pointer: coarse') }),
            webgl: { vendor: 'Apple', renderer: 'Apple M1, or similar' }
        });
        const c17BadP3 = byPrefix(macBadP3Run.checks, '17.');
        assert.equal(c17BadP3.ok, false, 'Check 17 must fail when macOS Gecko reports color-gamut: p3');
        assert.ok(c17BadP3.detail.includes('color-gamut: p3'));

        // 4. Live Intel Mac GPU behind notched Apple Silicon panel 1728x1117 fails Check 17
        const intelNotchRun = await runStartPageSelfAuditInSandbox(macHtml, {
            hardwareConcurrency: 16,
            screen: { width: 1728, height: 1117, availWidth: 1728, availHeight: 1092, colorDepth: 30, pixelDepth: 30 },
            devicePixelRatio: 2,
            matchMedia: realisticMacMatchMedia,
            webgl: { vendor: 'Intel Inc.', renderer: 'Intel(R) Iris(TM) Plus Graphics OpenGL Engine' }
        });
        const c17IntelNotch = byPrefix(intelNotchRun.checks, '17.');
        assert.equal(c17IntelNotch.ok, false, 'Check 17 must fail when Intel Mac GPU renders on notched Apple Silicon panel');
        assert.ok(c17IntelNotch.detail.includes('刘海屏'));

        // 5. Static SKU config violation (Apple M3 base with 18GB RAM) fails Check 17
        const badSkuPath = writeProfileStartPage(tmp, {
            profile: { id: 'prof-bad-sku', serial_number: 12, name: 'Bad M3 RAM' },
            preset: {
                os: 'macos',
                deviceModel: 'MacBook Air 13.6" (M3, 2024)',
                cpuModel: 'Apple M3',
                gpuModel: 'Apple M3',
                hardwareConcurrency: 8,
                ramGb: 18,
                storageGb: 512,
                screen: { width: 1470, height: 956, devicePixelRatio: 2 },
                webgl: { unmaskedVendor: 'Apple', unmaskedRenderer: 'Apple M3' }
            }
        });
        const badSkuRun = await runStartPageSelfAuditInSandbox(fs.readFileSync(badSkuPath, 'utf8'), {
            hardwareConcurrency: 8,
            screen: { width: 1470, height: 956, availWidth: 1470, availHeight: 931, colorDepth: 30, pixelDepth: 30 },
            devicePixelRatio: 2,
            matchMedia: realisticMacMatchMedia,
            webgl: { vendor: 'Apple', renderer: 'Apple M3' }
        });
        const c17BadSku = byPrefix(badSkuRun.checks, '17.');
        assert.equal(c17BadSku.ok, false, 'Check 17 must fail on invalid Apple M3 18GB RAM SKU config');
        assert.ok(c17BadSku.detail.includes('18GB'));

        // 6. Windows ANGLE shader mismatch, Intel-only cores vs AMD APU, WebGPU cross-vendor, deviceMemory & storage quota ceiling
        const winPath = writeProfileStartPage(tmp, {
            profile: { id: 'prof-win-hw', serial_number: 13, name: 'Win Desktop' },
            preset: {
                os: 'windows',
                deviceModel: 'Custom Desktop PC',
                cpuModel: 'Intel Core i7-13700K',
                gpuModel: 'NVIDIA GeForce RTX 3060',
                hardwareConcurrency: 24,
                ramGb: 32,
                storageGb: 512,
                screen: { width: 1920, height: 1080, devicePixelRatio: 1 },
                webgl: {
                    unmaskedVendor: 'Google Inc. (NVIDIA)',
                    unmaskedRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)'
                }
            }
        });
        const winHtml = fs.readFileSync(winPath, 'utf8');
        const winOkRun = await runStartPageSelfAuditInSandbox(winHtml, {
            hardwareConcurrency: 24,
            webgl: {
                vendor: 'Google Inc. (NVIDIA)',
                renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)'
            },
            storageEstimate: { quota: 20 * 1024 ** 3, usage: 1024 }
        });
        assert.equal(byPrefix(winOkRun.checks, '17.').ok, true, `Clean Windows desktop should pass Check 17: ${byPrefix(winOkRun.checks, '17.').detail}`);

        const winBadRun = await runStartPageSelfAuditInSandbox(winHtml, {
            hardwareConcurrency: 14,
            webgl: {
                vendor: 'Google Inc. (AMD)',
                renderer: 'ANGLE (NVIDIA, Radeon 780M Direct3D11 vs_3_0 ps_3_0, D3D11)'
            },
            webgpu: {
                info: { vendor: 'apple', architecture: 'metal-3' },
                limits: { maxBufferSize: 2147483648, maxTextureDimension2D: 16384, maxComputeWorkgroupSizeX: 1024 }
            },
            extraNavigator: { deviceMemory: 8 },
            audioDestination: { maxChannelCount: 1, channelCount: 1 },
            storageEstimate: { quota: 1024 * 1024 ** 3, usage: 0 }
        });
        const c17WinBad = byPrefix(winBadRun.checks, '17.');
        assert.equal(c17WinBad.ok, false, 'Check 17 must catch multi-dimensional Windows hardware contradictions');

        // Also test isolated storage quota exceeding physical disk
        const winQuotaBad = await runStartPageSelfAuditInSandbox(winHtml, {
            hardwareConcurrency: 24,
            webgl: {
                vendor: 'Google Inc. (NVIDIA)',
                renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)'
            },
            storageEstimate: { quota: 800 * 1024 ** 3, usage: 0 }
        });
        assert.equal(byPrefix(winQuotaBad.checks, '17.').ok, false, 'Check 17 must fail when storage.estimate().quota exceeds physical storageGb');
        assert.ok(byPrefix(winQuotaBad.checks, '17.').detail.includes('quota'));

        // Also test isolated Chromium deviceMemory leak on Gecko
        const winDmBad = await runStartPageSelfAuditInSandbox(winHtml, {
            hardwareConcurrency: 24,
            webgl: {
                vendor: 'Google Inc. (NVIDIA)',
                renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)'
            },
            extraNavigator: { deviceMemory: 8 }
        });
        assert.equal(byPrefix(winDmBad.checks, '17.').ok, false, 'Check 17 must fail when Gecko exposes navigator.deviceMemory');
        assert.ok(byPrefix(winDmBad.checks, '17.').detail.includes('deviceMemory'));
        assert.equal(byPrefix(winDmBad.checks, '18.').ok, false, 'Check 18 must also fail when Gecko exposes navigator.deviceMemory');

        // 7. Strengthened checks: Check 18 Gecko API surface, Windows 0px overlay scrollbar, non-monotonic perf.now,
        //    Check 13 WebRTC public proxy-bypass IP & UDP ephemeral port, Check 17 software rasterizer & shader precision,
        //    Check 5 chrome height, Check 2 document $cdc_ leak, Check 10 blank canvas
        const winStrictPath = writeProfileStartPage(tmp, {
            profile: { id: 'prof-win-strict', serial_number: 14, name: 'Win Strict' },
            preset: {
                os: 'windows',
                deviceModel: 'Custom Desktop PC',
                cpuModel: 'Intel Core i7-13700K',
                gpuModel: 'NVIDIA GeForce RTX 3060',
                hardwareConcurrency: 24,
                ramGb: 32,
                storageGb: 512,
                screen: { width: 1920, height: 1080, devicePixelRatio: 1 },
                webgl: {
                    unmaskedVendor: 'Google Inc. (NVIDIA)',
                    unmaskedRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)'
                }
            },
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'windows',
                expectedPublicIp: '203.0.113.10',
                cores: 24,
                gpuVendor: 'Google Inc. (NVIDIA)',
                gpuRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)',
                pciDeviceId: '0x2504',
                screenW: 1920,
                screenH: 1080,
                dpr: 1,
                cpuModel: 'Intel Core i7-13700K',
                gpuModel: 'NVIDIA GeForce RTX 3060',
                ramGb: 32,
                storageGb: 512,
                fakeMediaStreams: false
            }
        });
        const winStrictHtml = fs.readFileSync(winStrictPath, 'utf8');

        // 7a. WebRTC proxy-bypass public IP leak & out-of-range UDP ephemeral port
        const rtcBypassRun = await runStartPageSelfAuditInSandbox(winStrictHtml, {
            hardwareConcurrency: 24,
            rtcCandidates: ['candidate:1 1 UDP 2122252543 198.51.100.99 54321 typ srflx']
        });
        assert.equal(byPrefix(rtcBypassRun.checks, '13.').ok, false, 'Check 13 must fail on WebRTC public proxy-bypass IP leak');
        assert.ok(byPrefix(rtcBypassRun.checks, '13.').detail.includes('198.51.100.99'));

        const rtcBadPortRun = await runStartPageSelfAuditInSandbox(winStrictHtml, {
            hardwareConcurrency: 24,
            rtcCandidates: ['candidate:1 1 UDP 2122252543 203.0.113.10 35000 typ srflx']
        });
        assert.equal(byPrefix(rtcBadPortRun.checks, '13.').ok, false, 'Check 13 must fail on Linux-range UDP port in Windows profile');
        assert.ok(byPrefix(rtcBadPortRun.checks, '13.').detail.includes('35000'));

        // 7b. Windows 0px overlay scrollbar leak + Chromium bluetooth API + non-monotonic performance.now()
        let perfCounter = 100;
        const envBadRun = await runStartPageSelfAuditInSandbox(winStrictHtml, {
            hardwareConcurrency: 24,
            scrollbarWidth: 0,
            extraNavigator: { bluetooth: {} },
            extraWindow: { openDatabase() {}, screenX: 0 },
            performance: { now: () => (perfCounter -= 5) }
        });
        const c18Bad = byPrefix(envBadRun.checks, '18.');
        assert.equal(c18Bad.ok, false, 'Check 18 must catch Chromium API leaks, missing mozInnerScreenX, non-monotonic timer & 0px scrollbar');
        assert.ok(c18Bad.detail.includes('navigator.bluetooth'));

        const sbOnlyBadRun = await runStartPageSelfAuditInSandbox(winStrictHtml, {
            hardwareConcurrency: 24,
            scrollbarWidth: 0
        });
        assert.equal(byPrefix(sbOnlyBadRun.checks, '18.').ok, false, 'Check 18 must catch macOS 0px overlay scrollbar leak on Windows');
        assert.ok(byPrefix(sbOnlyBadRun.checks, '18.').detail.includes('滚动条'));

        // 7c. Software rasterizer, low shader precision, PCI ID mismatch & iframe WebGL mismatch in Check 17
        const swGlRun = await runStartPageSelfAuditInSandbox(winStrictHtml, {
            hardwareConcurrency: 24,
            webgl: {
                vendor: 'Google Inc. (Google)',
                renderer: 'ANGLE (Google, Google SwiftShader (0x00009999) Direct3D11 vs_5_0 ps_5_0, D3D11)',
                highFloatPrecision: 16,
                maxVertexAttribs: 8
            }
        });
        const c17Sw = byPrefix(swGlRun.checks, '17.');
        assert.equal(c17Sw.ok, false, 'Check 17 must catch SwiftShader, low shader precision, low vertex attribs & PCI ID mismatch');

        // 7d. Check 5 headless/tampered chrome height < 70, Check 2 document $cdc_ leak, Check 10 blank canvas
        const chromeBlankCdcRun = await runStartPageSelfAuditInSandbox(winStrictHtml, {
            hardwareConcurrency: 24,
            outerWidth: 1280,
            outerHeight: 800,
            innerWidth: 1280,
            innerHeight: 790,
            blankCanvas: true,
            extraDocument: { $cdc_asdjflasutopfhvcZLmcfl_: {} }
        });
        assert.equal(byPrefix(chromeBlankCdcRun.checks, '2.').ok, false, 'Check 2 must fail on document $cdc_ automation global leak');
        assert.equal(byPrefix(chromeBlankCdcRun.checks, '5.').ok, false, 'Check 5 must fail when non-fullscreen window chrome height < 70px');
        assert.equal(byPrefix(chromeBlankCdcRun.checks, '10.').ok, false, 'Check 10 must fail when Canvas 2D returns all-zero blank buffer');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Generated start.html <script> regex escapes, inline JSON XSS/secret sanitization & null-input safety', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'branding-regex-audit-'));
    try {
        // 1. Minimal/null input + XSS + U+2028/U+2029 + secret stripping in expectedSpec
        const xssPath = writeProfileStartPage(tmp, {
            profile: null,
            preset: null,
            proxy: { last_ip: '</script><script>window.__xss=1</script>\u2028\u2029' },
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'mac',
                notes: '</script>&<img onerror=alert(1)>',
                account_password: 'SHOULD_BE_STRIPPED_PW',
                account_totp: 'SHOULD_BE_STRIPPED_TOTP',
                rpcToken: 'SHOULD_BE_STRIPPED_RPC_TOKEN'
            }
        });
        const html = fs.readFileSync(xssPath, 'utf8');
        assert.equal(html.includes('SHOULD_BE_STRIPPED_PW'), false, 'expectedSpec password must be stripped');
        assert.equal(html.includes('SHOULD_BE_STRIPPED_TOTP'), false, 'expectedSpec TOTP must be stripped');
        assert.equal(html.includes('SHOULD_BE_STRIPPED_RPC_TOKEN'), false, 'expectedSpec rpcToken must be stripped');
        assert.equal(html.includes('</script><script>'), false, 'inline script JSON must escape </script>');
        assert.equal(html.includes('\u2028'), false, 'inline script JSON must escape U+2028');
        assert.equal(html.includes('\u2029'), false, 'inline script JSON must escape U+2029');

        const script = extractStartPageScript(html);
        // Must compile cleanly as valid JavaScript
        assert.doesNotThrow(() => new vm.Script(script), 'generated start.html <script> must have valid JS syntax');

        // Guard against accidental double-escaped regex sequences in emitted JS (e.g. \\s, \\d, \\b, \\w)
        assert.equal(/\\\\[sdbwSDBW]/.test(script), false, 'emitted <script> must not contain double-escaped \\\\s/\\\\d/\\\\b/\\\\w');

        // Extract key regexes directly from emitted <script> and execute them against positive & negative inputs
        const evalExtractedRegex = (needle) => {
            const line = script.split('\n').find((l) => l.includes(needle));
            assert.ok(line, `expected to find regex line containing: ${needle}`);
            const rxMatch = line.match(/(\/(?:\\.|[^/\\\r\n])+\/[gimsuy]*)/);
            assert.ok(rxMatch, `expected regex literal on line: ${line}`);
            return vm.runInNewContext(rxMatch[1]);
        };

        const nativeRe = evalExtractedRegex('const nativeRe =');
        assert.equal(nativeRe.test('function get userAgent() {\n    [native code]\n}'), true);
        assert.equal(nativeRe.test('function toString() { [native code] }'), true);
        assert.equal(nativeRe.test('function getParameter() { return "spoof"; }'), false);

        const uaVerRe = evalExtractedRegex('const uaVerMatch =');
        assert.equal(uaVerRe.exec('Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0')?.[1], '159');

        const rvFullRe = evalExtractedRegex('const rvFullVerMatch =');
        assert.equal(rvFullRe.exec('Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0')?.[1], '159.0');

        const autoGlobalRe = evalExtractedRegex('const autoGlobalRe =');
        for (const bad of ['cdc_adoQpoasnfa76pfcZLmcfl_Array', '$cdc_hook', '$chrome_asyncScriptInfo', '__playwright__binding__', '__webdriver_evaluate', 'domAutomationController', 'callPhantom']) {
            assert.equal(autoGlobalRe.test(bad), true, `autoGlobalRe must match ${bad}`);
        }
        for (const clean of ['__ip', '__name', '__expected', 'location', 'navigator']) {
            assert.equal(autoGlobalRe.test(clean), false, `autoGlobalRe must not match ${clean}`);
        }

        const shortOffRe = evalExtractedRegex('offVal.match(');
        assert.deepEqual([...(shortOffRe.exec('GMT+9') || [])].slice(1, 4), ['+', '9', undefined]);
        assert.deepEqual([...(shortOffRe.exec('GMT-04:30') || [])].slice(1, 4), ['-', '04', '30']);

        const isPrivateIpRe = evalExtractedRegex('const isPrivateIp =');
        for (const priv of [
            '0.0.0.0', '10.0.0.1', '127.0.0.1', '169.254.10.20', '172.16.0.1', '172.31.255.254',
            '192.168.1.50', '100.64.0.1', '100.127.255.1', '192.0.0.1', '198.18.0.1', '198.19.255.1',
            '::', '::1', 'fe80::1', 'febf:1234::1', 'fc00::1', 'fd12:3456:789a::1',
            '::ffff:192.168.1.1', '::ffff:10.0.0.1', '::ffff:172.20.1.1',
            '::ffff:7f00:0001', '::ffff:c0a8:0101', '::ffff:0a00:0001', '::ffff:ac1f:0001',
            '64:ff9b::10.1.2.3', '64:ff9b::192.168.0.1'
        ]) {
            assert.equal(isPrivateIpRe.test(priv), true, `isPrivateIp must detect private/internal IP ${priv}`);
        }
        for (const pub of ['203.0.113.10', '8.8.8.8', '172.32.0.1', '100.128.0.1', '2001:4860:4860::8888', '2606:4700:4700::1111', 'a1b2c3d4.local']) {
            assert.equal(isPrivateIpRe.test(pub), false, `isPrivateIp must not flag public/mDNS address ${pub}`);
        }

        const angleRenRe = evalExtractedRegex('const angleRen =');
        const angleM = angleRenRe.exec('ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)');
        assert.equal(angleM?.[1]?.trim(), 'NVIDIA');

        const pciRe = evalExtractedRegex('const livePciM =');
        assert.equal(pciRe.exec('ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)')?.[1], '2504');

        const stackAtRe = evalExtractedRegex('!errStack.includes(\'@\')');
        assert.equal(stackAtRe.test('Error: probe\n    at runLiveSelfAudit (<anonymous>:1:10)'), true);
        assert.equal(stackAtRe.test('runLiveSelfAudit@file:///tmp/start.html:720:15'), false);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Camoufox 159 false-positive regressions: powPi(-7.3), 48kHz audio, macOS Samantha & Linux Bulgarian+Alex, cloudMode 1440x900 clamp, DPR matchMedia, Liberation Sans, Mac mini & cameraInject', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'branding-camoufox159-fp-'));
    const byPrefix = (list, prefix) => list.find((c) => c.name.startsWith(prefix));
    const realisticMacMatchMedia = (q) => {
        if (q.includes('rec2020') || q.includes('color-gamut: p3') || q.includes('dynamic-range: high') || q.includes('pointer: coarse') || q.includes('orientation: portrait')) {
            return { matches: false };
        }
        // Simulate @2x subpixel rounding where exact (height: 714px) misses by <1px but ±1px range matches
        if (q === '(height: 714px)') return { matches: false };
        if (q === '(min-height: 713px) and (max-height: 715px)') return { matches: true };
        return { matches: true };
    };
    try {
        // 1. Notched MacBook Pro 14" M3 Pro in cloudMode (clamped to 1440x900@1x) + ja-JP with stock Samantha default voice + live Worker powPi(-7.3)
        const m3ProPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'macos' && /M3 Pro/i.test(p.cpuModel || ''));
        assert.ok(m3ProPreset, 'expected M3 Pro preset in catalog');
        const cloudMacPath = writeProfileStartPage(tmp, {
            profile: { id: 'prof-cloud-m3pro', serial_number: 21, name: 'Cloud M3 Pro JA', languages: ['ja-JP', 'ja', 'en-US'], timezone: 'Asia/Tokyo' },
            preset: m3ProPreset,
            expectedSpec: {
                browserKind: 'camoufox',
                uaMajor: 159,
                os: 'macos',
                cloudMode: true,
                forbidWebSerial: true,
                cores: m3ProPreset.hardwareConcurrency,
                gpuVendor: 'Apple',
                gpuRenderer: 'Apple M1, or similar',
                screenW: 1440,
                screenH: 900,
                dpr: 1,
                timezone: 'Asia/Tokyo',
                primaryLang: 'ja-JP',
                languages: ['ja-JP', 'ja', 'en-US'],
                canvasNoiseActive: true,
                fakeMediaStreams: false,
                deviceModel: m3ProPreset.deviceModel,
                cpuModel: m3ProPreset.cpuModel,
                gpuModel: m3ProPreset.gpuModel,
                ramGb: m3ProPreset.ramGb,
                storageGb: m3ProPreset.storageGb,
                architecture: m3ProPreset.architecture,
                osVersion: m3ProPreset.osVersion,
                maxTouchPoints: 0
            }
        });
        const cloudMacHtml = fs.readFileSync(cloudMacPath, 'utf8');
        const jaIntl = {
            ...Intl,
            DateTimeFormat: function (...args) {
                const inst = new Intl.DateTimeFormat(...args);
                if (args.length === 0) {
                    return {
                        resolvedOptions: () => ({ locale: 'ja-JP', timeZone: 'Asia/Tokyo' }),
                        formatToParts: (d) => inst.formatToParts(d)
                    };
                }
                return inst;
            },
            NumberFormat: function () { return { resolvedOptions: () => ({ locale: 'ja-JP' }) }; },
            Collator: function () { return { resolvedOptions: () => ({ locale: 'ja-JP' }) }; },
            PluralRules: function () { return { resolvedOptions: () => ({ locale: 'ja-JP' }) }; }
        };
        const tokyoDateMock = function (...args) {
            if (args.length === 0) {
                return {
                    getTimezoneOffset: () => -540,
                    toString: () => 'Fri Dec 11 2026 01:30:00 GMT+0900 (Japan Standard Time)'
                };
            }
            return new Date(...args);
        };
        const cloudMacRun = await runStartPageSelfAuditInSandbox(cloudMacHtml, {
            enableWorker: true,
            intlMock: jaIntl,
            dateMock: tokyoDateMock,
            userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0',
            platform: 'MacIntel',
            appVersion: '5.0 (Macintosh)',
            oscpu: 'Intel Mac OS X 10.15',
            hardwareConcurrency: m3ProPreset.hardwareConcurrency,
            maxTouchPoints: 0,
            language: 'ja-JP',
            languages: ['ja-JP', 'ja', 'en-US'],
            screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 875, colorDepth: 30, pixelDepth: 30 },
            devicePixelRatio: 1,
            outerWidth: 1280,
            outerHeight: 800,
            innerWidth: 1280,
            innerHeight: 714,
            audioSampleRate: 48000,
            voices: [
                { name: 'Samantha', voiceURI: 'urn:moz-tts:osx:com.apple.voice.compact.en-US.Samantha', lang: 'en-US', default: true },
                { name: 'Kyoko', voiceURI: 'urn:moz-tts:osx:com.apple.voice.compact.ja-JP.Kyoko', lang: 'ja-JP', default: false }
            ],
            matchMedia: realisticMacMatchMedia,
            webgl: {
                vendor: 'Apple',
                renderer: 'Apple M1, or similar',
                maxTextureSize: 8192,
                maxCubeMapTextureSize: 8192,
                maxRenderbufferSize: 8192,
                maxViewportDims: [16384, 16384],
                aliasedLineWidthRange: [1, 1]
            }
        });
        for (const num of ['5.', '6.', '7.', '8.', '10.', '11.', '17.', '18.']) {
            const chk = byPrefix(cloudMacRun.checks, num);
            assert.equal(chk.ok, true, `Cloud M3 Pro ja-JP must pass Check ${num}, got: ${chk.detail}`);
        }

        // Also confirm Check 10 catches V8's 1-ULP powPiNeg100 (0x359cd9065a12ae74) when masquerading as macOS Gecko
        const v8SpoofOnMacRun = await runStartPageSelfAuditInSandbox(cloudMacHtml, {
            useRawHostMath: true,
            intlMock: jaIntl,
            dateMock: tokyoDateMock,
            userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0',
            platform: 'MacIntel',
            appVersion: '5.0 (Macintosh)',
            oscpu: 'Intel Mac OS X 10.15',
            hardwareConcurrency: m3ProPreset.hardwareConcurrency,
            language: 'ja-JP',
            languages: ['ja-JP', 'ja', 'en-US'],
            webgl: { vendor: 'Apple', renderer: 'Apple M1, or similar' }
        });
        if (Math.pow(Math.PI, -100) !== 1.9275814160560206e-50) {
            assert.equal(byPrefix(v8SpoofOnMacRun.checks, '10.').ok, false, 'Check 10 must catch V8 pow(PI,-100) ULP drift on macOS Gecko');
        }

        // Non-cloud M3 Pro with forbidden 1440x900@2x panel must STILL fail Check 17
        const nonCloudBadPanelMeta = buildHardwareCoherenceAuditMeta({
            profile: { id: 'non-cloud-m3pro-bad', overrides: { screen: { width: 1440, height: 900, device_pixel_ratio: 2 } } },
            preset: m3ProPreset,
            expectedSpec: { os: 'macos', cloudMode: false, cores: m3ProPreset.hardwareConcurrency, screenW: 1440, screenH: 900, dpr: 2 }
        });
        assert.equal(nonCloudBadPanelMeta.cloudDisplayClamp, false);
        assert.ok(nonCloudBadPanelMeta.skuConfigIssues.length > 0, 'non-cloud M3 Pro with 1440x900 override must fail static SKU panel check');

        // Worker leaking self.chrome or userAgentData must fail Check 8
        const leakyWorkerRun = await runStartPageSelfAuditInSandbox(cloudMacHtml, {
            enableWorker: true,
            intlMock: jaIntl,
            dateMock: tokyoDateMock,
            userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0',
            platform: 'MacIntel',
            appVersion: '5.0 (Macintosh)',
            oscpu: 'Intel Mac OS X 10.15',
            hardwareConcurrency: m3ProPreset.hardwareConcurrency,
            language: 'ja-JP',
            languages: ['ja-JP', 'ja', 'en-US'],
            workerSelf: { chrome: {} },
            workerNavigator: { userAgentData: {} }
        });
        assert.equal(byPrefix(leakyWorkerRun.checks, '8.').ok, false, 'Check 8 must fail when Worker leaks self.chrome or userAgentData');

        // 2. Windows 48000Hz AudioContext + Liberation Sans font + cameraInjected virtual camera + forbidWebSerial enforcement
        const winCamDir = fs.mkdtempSync(path.join(tmp, 'win-cam-'));
        const winCamPath = writeProfileStartPage(winCamDir, {
            profile: { id: 'prof-win-cam', serial_number: 22, name: 'Win Cam Profile' },
            preset: { os: 'windows', deviceModel: 'Dell XPS 16' },
            expectedSpec: {
                browserKind: 'camoufox',
                uaMajor: 159,
                os: 'windows',
                cameraInjected: true,
                expectWebcam: true,
                expectMic: true,
                forbidWebSerial: false,
                fakeMediaStreams: false
            }
        });
        const winCamHtml = fs.readFileSync(winCamPath, 'utf8');
        const winCamOk = await runStartPageSelfAuditInSandbox(winCamHtml, {
            audioSampleRate: 48000,
            nonNativeGetUserMedia: true,
            extraNavigator: { serial: {} },
            measureText: (font) => (font.includes('Liberation Sans') ? 470 : 500)
        });
        assert.equal(winCamOk.getUserMediaCalls, 0, 'cameraInjected audit must remain strictly passive (0 getUserMedia calls)');
        assert.equal(byPrefix(winCamOk.checks, '1.').ok, true, 'Check 1 must allow stock Firefox 159 navigator.serial when forbidWebSerial is false');
        assert.equal(byPrefix(winCamOk.checks, '11.').ok, true, `Check 11 must accept 48000Hz on Windows: ${byPrefix(winCamOk.checks, '11.').detail}`);
        assert.equal(byPrefix(winCamOk.checks, '12.').ok, true, 'Check 12 must not false-positive on Liberation Sans on Windows');
        assert.equal(byPrefix(winCamOk.checks, '15.').ok, true, `Check 15 must accept cameraInjected wrapped getUserMedia when enumerateDevices is native: ${byPrefix(winCamOk.checks, '15.').detail}`);
        assert.equal(byPrefix(winCamOk.checks, '16.').ok, true);
        assert.equal(byPrefix(winCamOk.checks, '18.').ok, true);

        // Even with cameraInjected: true, a non-native enumerateDevices wrapper MUST fail Check 15
        const winBadEnum = await runStartPageSelfAuditInSandbox(winCamHtml, {
            audioSampleRate: 48000,
            nonNativeGetUserMedia: true,
            nonNativeEnumerateDevices: true
        });
        assert.equal(byPrefix(winBadEnum.checks, '15.').ok, false, 'Check 15 must fail if enumerateDevices is wrapped in JS');

        // 3. Headless desktop Mac mini (cam=0, mic=0) + Linux Ubuntu appVersion + Linux eSpeak Bulgarian+Alex + Calibri metric alias
        const linDir = fs.mkdtempSync(path.join(tmp, 'lin-ubuntu-'));
        const linPath = writeProfileStartPage(linDir, {
            profile: { id: 'prof-lin-1', serial_number: 23, name: 'Linux Desktop', languages: ['km-KH', 'km', 'en-US'], timezone: 'Asia/Phnom_Penh' },
            preset: { os: 'linux', deviceModel: 'System76 Workstation' },
            expectedSpec: {
                browserKind: 'camoufox',
                uaMajor: 159,
                os: 'linux',
                forbidWebSerial: true,
                expectWebcam: false,
                expectMic: true,
                primaryLang: 'km-KH',
                languages: ['km-KH', 'km', 'en-US'],
                timezone: 'Asia/Phnom_Penh',
                fakeMediaStreams: false
            }
        });
        const linHtml = fs.readFileSync(linPath, 'utf8');
        const kmIntl = {
            ...Intl,
            DateTimeFormat: function (...args) {
                const inst = new Intl.DateTimeFormat(...args);
                if (args.length === 0) {
                    return {
                        resolvedOptions: () => ({ locale: 'km-KH', timeZone: 'Asia/Phnom_Penh' }),
                        formatToParts: (d) => inst.formatToParts(d)
                    };
                }
                return inst;
            },
            NumberFormat: function () { return { resolvedOptions: () => ({ locale: 'km-KH' }) }; },
            Collator: function () { return { resolvedOptions: () => ({ locale: 'km-KH' }) }; },
            PluralRules: function () { return { resolvedOptions: () => ({ locale: 'km-KH' }) }; }
        };
        const phnomDateMock = function (...args) {
            if (args.length === 0) {
                return {
                    getTimezoneOffset: () => -420,
                    toString: () => 'Fri Dec 11 2026 00:30:00 GMT+0700 (Indochina Time)'
                };
            }
            return new Date(...args);
        };
        const linOk = await runStartPageSelfAuditInSandbox(linHtml, {
            intlMock: kmIntl,
            dateMock: phnomDateMock,
            userAgent: 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0',
            platform: 'Linux x86_64',
            appVersion: '5.0 (X11; Ubuntu)',
            oscpu: 'Linux x86_64',
            language: 'km-KH',
            languages: ['km-KH', 'km', 'en-US'],
            audioSampleRate: 48000,
            mediaDevicesList: [{ kind: 'audioinput', label: '' }],
            voices: [
                { name: 'Bulgarian+Alex', voiceURI: 'urn:moz-tts:speechd:Bulgarian+Alex?bg', lang: 'bg', default: false },
                { name: 'English (America)', voiceURI: 'urn:moz-tts:speechd:English%20(America)?en-US', lang: 'en-US', default: false }
            ],
            measureText: (font) => (font.includes('Calibri') || font.includes('Cambria') ? 460 : 500)
        });
        for (const num of ['1.', '6.', '7.', '11.', '12.', '15.', '16.', '18.']) {
            const chk = byPrefix(linOk.checks, num);
            assert.equal(chk.ok, true, `Linux Ubuntu km-KH desktop must pass Check ${num}, got: ${chk.detail}`);
        }

        // When forbidWebSerial: true (Studio default), navigator.serial MUST fail Checks 1, 16, and 18
        const linSerialLeak = await runStartPageSelfAuditInSandbox(linHtml, {
            intlMock: kmIntl,
            dateMock: phnomDateMock,
            userAgent: 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0',
            platform: 'Linux x86_64',
            appVersion: '5.0 (X11; Ubuntu)',
            oscpu: 'Linux x86_64',
            language: 'km-KH',
            languages: ['km-KH', 'km', 'en-US'],
            audioSampleRate: 48000,
            mediaDevicesList: [{ kind: 'audioinput', label: '' }],
            extraNavigator: { serial: {} }
        });
        assert.equal(byPrefix(linSerialLeak.checks, '1.').ok, false, 'Check 1 must fail on navigator.serial when forbidWebSerial is true');
        assert.equal(byPrefix(linSerialLeak.checks, '16.').ok, false, 'Check 16 must fail on navigator.serial when forbidWebSerial is true');
        assert.equal(byPrefix(linSerialLeak.checks, '18.').ok, false, 'Check 18 must fail on navigator.serial when forbidWebSerial is true');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Adversarial blind-spot hardening: WebIDL toString-spoofed prototype wrapper, bounded DPR matchMedia, WebRTC dual-stack IPv6 bypass & 4-way Intl/BCP47/Date tampering', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'branding-adversarial-'));
    const byPrefix = (list, prefix) => list.find((c) => c.name.startsWith(prefix));
    try {
        const startPath = writeProfileStartPage(tmp, {
            profile: { id: 'prof-adv-1', serial_number: 31, name: 'Adv Win', languages: ['zh-CN', 'zh'], timezone: 'Asia/Shanghai' },
            preset: { os: 'windows', deviceModel: 'Dell XPS 16' },
            expectedSpec: {
                browserKind: 'camoufox',
                uaMajor: 159,
                os: 'windows',
                expectedPublicIp: '203.0.113.10',
                ipv4OnlyProxy: true,
                forbidWebSerial: true,
                dpr: 1,
                primaryLang: 'zh-CN',
                languages: ['zh-CN', 'zh'],
                timezone: 'Asia/Shanghai',
                fakeMediaStreams: false
            }
        });
        const html = fs.readFileSync(startPath, 'utf8');

        // 1. zh-CN navigator.language paired with Intl resolving zh-Hans-CN must PASS Checks 7 & 18
        const zhHansIntl = {
            ...Intl,
            DateTimeFormat: function (...args) {
                const inst = new Intl.DateTimeFormat(...args);
                if (args.length === 0) {
                    return {
                        resolvedOptions: () => ({ locale: 'zh-Hans-CN', timeZone: 'Asia/Shanghai' }),
                        formatToParts: (d) => inst.formatToParts(d)
                    };
                }
                return inst;
            },
            NumberFormat: function () { return { resolvedOptions: () => ({ locale: 'zh-Hans-CN' }) }; },
            Collator: function () { return { resolvedOptions: () => ({ locale: 'zh-Hans-CN' }) }; },
            PluralRules: function () { return { resolvedOptions: () => ({ locale: 'zh-Hans-CN' }) }; }
        };
        const shanghaiDateMock = function (...args) {
            if (args.length === 0) {
                return {
                    getTimezoneOffset: () => -480,
                    toString: () => 'Fri Dec 11 2026 00:30:00 GMT+0800 (China Standard Time)'
                };
            }
            return new Date(...args);
        };
        const zhOkRun = await runStartPageSelfAuditInSandbox(html, {
            intlMock: zhHansIntl,
            dateMock: shanghaiDateMock,
            language: 'zh-CN',
            languages: ['zh-CN', 'zh'],
            voices: [{ name: 'Microsoft Huihui', voiceURI: 'urn:moz-tts:sapi:Microsoft Huihui', lang: 'zh-CN', default: false }]
        });
        assert.equal(byPrefix(zhOkRun.checks, '6.').ok, true);
        assert.equal(byPrefix(zhOkRun.checks, '7.').ok, true);
        assert.equal(byPrefix(zhOkRun.checks, '18.').ok, true);

        // 2. Genuine WebIDL prototype passes Check 2, while toString-spoofed JS function wrapper or Symbol injection fails Check 2
        const installAuthenticNavigatorPrototype = (ctx, sbx, { tamperWebGl = false, injectSymbol = false } = {}) => {
            function Navigator() {}
            const backing = { vendor: '', pdfViewerEnabled: true, cookieEnabled: true, ...sbx.navigator };
            const navInst = Object.create(Navigator.prototype);
            for (const [k, val] of Object.entries(backing)) {
                const getter = { [`get ${k}`]() {
                    if (!(this instanceof Navigator)) throw new sbx.TypeError('Illegal invocation');
                    return val;
                } }[`get ${k}`];
                Object.defineProperty(Navigator.prototype, k, {
                    get: getter,
                    enumerable: true,
                    configurable: true
                });
                ctx.__markNativeInSandbox(getter);
            }
            if (injectSymbol) {
                navInst[sbx.Symbol('__stealth')] = 1;
            }
            sbx.Navigator = Navigator;
            sbx.navigator = navInst;

            function WebGLRenderingContext() {}
            if (tamperWebGl) {
                // Regular JS `function` has `.prototype` even when Function.prototype.toString is spoofed
                WebGLRenderingContext.prototype.getParameter = function getParameter(pname) { return pname; };
            } else {
                // Method shorthand has no `.prototype`, matching real C++ WebIDL methods
                WebGLRenderingContext.prototype.getParameter = { getParameter(pname) { return pname; } }.getParameter;
            }
            WebGLRenderingContext.prototype.readPixels = { readPixels() {} }.readPixels;
            WebGLRenderingContext.prototype.drawArrays = { drawArrays(m, f, c) { return [m, f, c]; } }.drawArrays;
            sbx.WebGLRenderingContext = WebGLRenderingContext;
            ctx.__markNativeInSandbox(WebGLRenderingContext.prototype.getParameter);
            ctx.__markNativeInSandbox(WebGLRenderingContext.prototype.readPixels);
            ctx.__markNativeInSandbox(WebGLRenderingContext.prototype.drawArrays);
        };

        const cleanWebIdlRun = await runStartPageSelfAuditInSandbox(html, {
            intlMock: zhHansIntl,
            dateMock: shanghaiDateMock,
            language: 'zh-CN',
            languages: ['zh-CN', 'zh'],
            beforeRun: (ctx, sbx) => installAuthenticNavigatorPrototype(ctx, sbx)
        });
        assert.equal(byPrefix(cleanWebIdlRun.checks, '2.').ok, true, `Authentic WebIDL prototype should pass Check 2: ${byPrefix(cleanWebIdlRun.checks, '2.').detail}`);

        const spoofedWebGlProtoRun = await runStartPageSelfAuditInSandbox(html, {
            intlMock: zhHansIntl,
            dateMock: shanghaiDateMock,
            language: 'zh-CN',
            languages: ['zh-CN', 'zh'],
            beforeRun: (ctx, sbx) => installAuthenticNavigatorPrototype(ctx, sbx, { tamperWebGl: true })
        });
        assert.equal(byPrefix(spoofedWebGlProtoRun.checks, '2.').ok, false, 'Check 2 must catch JS function wrapper spoofing toString via .prototype presence');
        assert.ok(byPrefix(spoofedWebGlProtoRun.checks, '2.').detail.includes('WebGL.getParameter'));

        const symbolLeakRun = await runStartPageSelfAuditInSandbox(html, {
            intlMock: zhHansIntl,
            dateMock: shanghaiDateMock,
            language: 'zh-CN',
            languages: ['zh-CN', 'zh'],
            beforeRun: (ctx, sbx) => installAuthenticNavigatorPrototype(ctx, sbx, { injectSymbol: true })
        });
        assert.equal(byPrefix(symbolLeakRun.checks, '2.').ok, false, 'Check 2 must catch hidden Symbol own property on navigator');
        assert.ok(byPrefix(symbolLeakRun.checks, '2.').detail.includes('Symbol(__stealth)'));

        // 3. Bounded DPR matchMedia catches spoofed window.devicePixelRatio=1 when CSS media engine reports 2dppx
        const dprSpoofRun = await runStartPageSelfAuditInSandbox(html, {
            intlMock: zhHansIntl,
            dateMock: shanghaiDateMock,
            language: 'zh-CN',
            languages: ['zh-CN', 'zh'],
            devicePixelRatio: 1,
            matchMedia: (q) => {
                if (q.includes('rec2020') || q.includes('orientation: portrait')) return { matches: false };
                if (q === '(resolution: 1dppx)') return { matches: false };
                if (q.includes('max-resolution: 1.02dppx')) return { matches: false };
                return { matches: true };
            }
        });
        assert.equal(byPrefix(dprSpoofRun.checks, '5.').ok, false, 'Check 5 must fail when CSS resolution exceeds bounded max-resolution');

        // 4. WebRTC dual-stack global IPv6 candidate behind IPv4-only proxy + hex IPv4-mapped loopback
        const ipv6BypassRun = await runStartPageSelfAuditInSandbox(html, {
            intlMock: zhHansIntl,
            dateMock: shanghaiDateMock,
            language: 'zh-CN',
            languages: ['zh-CN', 'zh'],
            rtcCandidates: ['candidate:1 1 UDP 2122252543 240e:3b7:3240:1234::8888 54321 typ host']
        });
        assert.equal(byPrefix(ipv6BypassRun.checks, '13.').ok, false, 'Check 13 must catch dual-stack global IPv6 proxy-bypass leak');
        assert.ok(byPrefix(ipv6BypassRun.checks, '13.').detail.includes('240e:3b7'));

        const hexMappedPrivateRun = await runStartPageSelfAuditInSandbox(html, {
            intlMock: zhHansIntl,
            dateMock: shanghaiDateMock,
            language: 'zh-CN',
            languages: ['zh-CN', 'zh'],
            rtcCandidates: ['candidate:1 1 UDP 2122252543 [::ffff:c0a8:0101] 54321 typ host']
        });
        assert.equal(byPrefix(hexMappedPrivateRun.checks, '13.').ok, false, 'Check 13 must catch bracketed hex IPv4-mapped private IPv6 leak');

        // 5. Malformed underscore BCP-47 tag in navigator.languages & split Intl.NumberFormat / Date.toString() GMT offset
        const badLocaleSplitIntl = {
            ...zhHansIntl,
            NumberFormat: function () { return { resolvedOptions: () => ({ locale: 'de-DE' }) }; }
        };
        const splitRun = await runStartPageSelfAuditInSandbox(html, {
            intlMock: badLocaleSplitIntl,
            dateMock: function (...args) {
                if (args.length === 0) {
                    return {
                        getTimezoneOffset: () => -480,
                        toString: () => 'Thu Dec 10 2026 16:30:00 GMT+0000 (Coordinated Universal Time)'
                    };
                }
                return new Date(...args);
            },
            language: 'zh-CN',
            languages: ['zh-CN', 'zh_CN']
        });
        assert.equal(byPrefix(splitRun.checks, '7.').ok, false, 'Check 7 must reject underscore non-BCP47 entry in navigator.languages');
        assert.equal(byPrefix(splitRun.checks, '18.').ok, false, 'Check 18 must catch 4-way Intl locale split and Date.toString() GMT offset mismatch');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('Check 16 audio outputLatency anti-regression: attempts bounded resume() before flagging suspended contradiction', async () => {
    // 1. Source-level guard: Check 16 in browser-branding.mjs must retain bounded ac.resume() -> running evaluation
    const brandingSrc = fs.readFileSync(
        path.resolve(process.cwd(), 'fingerprint', 'desktop', 'browser-branding.mjs'),
        'utf8'
    );
    const c16Start = brandingSrc.indexOf('// 16. Peripheral & Privacy Hardening');
    const c16End = brandingSrc.indexOf('// 17. Hardware SKU', c16Start);
    assert.ok(c16Start > 0 && c16End > c16Start, 'Check 16 section must exist in browser-branding.mjs');
    const c16Src = brandingSrc.slice(c16Start, c16End);
    assert.ok(c16Src.includes('ac.resume()'), 'Check 16 must attempt ac.resume() before raising suspendedLatencyLeak');
    assert.ok(c16Src.includes('audioResumedToRunning'), 'Check 16 must track resume() transition to running');
    assert.ok(
        c16Src.indexOf('ac.resume()') < c16Src.indexOf('suspendedLatencyLeak = true'),
        'Check 16 must evaluate ac.resume() before setting suspendedLatencyLeak = true'
    );

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'branding-c16-audio-'));
    try {
        const startPath = writeProfileStartPage(tmp, {
            profile: { id: 'prof-c16-1', serial_number: 16, name: 'Check16 Audio Test' },
            preset: { os: 'macos', deviceModel: 'MacBook Air (M1, 2020)' },
            expectedSpec: {
                browserKind: 'camoufox',
                os: 'macos',
                fakeMediaStreams: false,
                audioOutputLatency: null
            }
        });
        const html = fs.readFileSync(startPath, 'utf8');
        const byPrefix = (list, prefix) => list.find((c) => c.name.startsWith(prefix));

        // 2. Initial { state: 'suspended', outputLatency: 0.01 } that transitions to 'running' on resume() must NOT alarm
        const resumedRun = await runStartPageSelfAuditInSandbox(html, {
            audioState: 'suspended',
            audioOutputLatency: 0.01,
            audioResumeState: 'running',
            audioSampleRate: 48000
        });
        const c16Resumed = byPrefix(resumedRun.checks, '16.');
        assert.equal(c16Resumed.ok, true, 'Check 16 must pass when suspended outputLatency=0.01 transitions to running on resume()');
        assert.ok(c16Resumed.detail.includes('audio=running'), `expected audio=running in detail, got: ${c16Resumed.detail}`);
        assert.ok(c16Resumed.detail.includes('latency=0.01s'), `expected latency=0.01s in detail, got: ${c16Resumed.detail}`);

        // 2b. Slow CoreAudio wake (>150ms, within 600ms budget) transitioning to 'running' must also pass
        const slowResumeRun = await runStartPageSelfAuditInSandbox(html, {
            audioState: 'suspended',
            audioOutputLatency: 0.011,
            audioResumeState: 'running',
            audioResumeDelayMs: 220,
            audioSampleRate: 48000
        });
        const c16Slow = byPrefix(slowResumeRun.checks, '16.');
        assert.equal(c16Slow.ok, true, 'Check 16 must pass when macOS CoreAudio resume takes 220ms (<600ms budget)');
        assert.ok(c16Slow.detail.includes('audio=running (resumed)'), `expected resumed running detail, got: ${c16Slow.detail}`);

        // 3. { state: 'suspended', outputLatency: 0 } must pass cleanly
        const zeroRun = await runStartPageSelfAuditInSandbox(html, {
            audioState: 'suspended',
            audioOutputLatency: 0,
            audioSampleRate: 48000
        });
        const c16Zero = byPrefix(zeroRun.checks, '16.');
        assert.equal(c16Zero.ok, true, 'Check 16 must pass when state=suspended and outputLatency=0');
        assert.ok(c16Zero.detail.includes('audio=suspended') && c16Zero.detail.includes('latency=0s'));

        // 4. Stuck suspended (resume() does NOT transition to running) with non-zero outputLatency must STILL fail
        const stuckRun = await runStartPageSelfAuditInSandbox(html, {
            audioState: 'suspended',
            audioOutputLatency: 0.01,
            audioResumeState: 'suspended',
            audioSampleRate: 48000
        });
        const c16Stuck = byPrefix(stuckRun.checks, '16.');
        assert.equal(c16Stuck.ok, false, 'Check 16 must still fail when state remains suspended after resume() with non-zero outputLatency');
        assert.ok(c16Stuck.detail.includes('音频状态矛盾'));
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
