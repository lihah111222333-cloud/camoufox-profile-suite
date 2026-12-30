// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression & Integration Suite for 2026-12-30 Telemetry Fingerprint Audit Fixes:
//   1. P1 SpeechSynthesis macOS 184-voice preservation + per-bundle AppleLanguages isolation + 49-locale alignment
//   2. P1 navigator.mediaDevices.enumerateDevices() concurrent pre-warm + 3500ms default budget + transient retry
//   3. P2 WebRTC ICE link_local=false / loopback=false hardening + compact non-PII webrtcCandidateBreakdown
//   4. P2 Canvas BFP placeholder pref cleanup + top-level web-origin CanvasRandomization self-audit probe

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { pathToFileURL } from 'node:url';

const tmpStateDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-dec30-fixes-')));
const isolatedStateDir = path.join(tmpStateDir, 'state');
const isolatedStorageDir = path.join(tmpStateDir, 'storage');
const isolatedProfilesDir = path.join(tmpStateDir, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const { applyDeterministicCanvasNoisePrefs } = await import('../fingerprint/src/camoufox/launch-profile-builder.js');
const {
    writeProfileStartPage,
    syncMacosProfileBundleLocaleDefaults
} = await import('../fingerprint/desktop/browser-branding.mjs');
const { isInternalTelemetryUrl } = await import('../fingerprint/desktop/browser-telemetry.mjs');
const serverMod = await import('../fingerprint/desktop/server.mjs');
const { __serverTestHooks: hooks } = serverMod;
const serverSource = fs.readFileSync(new URL('../fingerprint/desktop/server.mjs', import.meta.url), 'utf8');

test.after(() => {
    try {
        hooks.flushPendingStateSync();
    } catch {}
    try {
        fs.rmSync(tmpStateDir, { recursive: true, force: true });
    } catch {}
});

function extractStartPageScript(html) {
    const match = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(match, 'start.html must contain an inline <script> block');
    return match[1];
}

async function runStartPageAudit(html, envOverrides = {}, { maxWaitMs = 5000 } = {}) {
    const scriptBody = extractStartPageScript(html);
    const elements = new Map();
    const makeEl = (id = '', tag = 'div') => ({
        id,
        tagName: String(tag || 'div').toUpperCase(),
        textContent: '',
        innerHTML: '',
        style: {},
        dataset: {},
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
                        buf[0] = 255; buf[1] = 102; buf[2] = 0; buf[3] = 255;
                        return { data: buf };
                    },
                    measureText() { return { width: 500 }; }
                };
            }
            if (kind === 'webgl2' || kind === 'webgl' || kind === 'experimental-webgl') {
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
                    getSupportedExtensions() { return ['WEBGL_debug_renderer_info']; },
                    getShaderPrecisionFormat() { return { rangeMin: 127, rangeMax: 127, precision: 23 }; },
                    getExtension(ext) {
                        if (ext === 'WEBGL_debug_renderer_info') {
                            return { UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246 };
                        }
                        return null;
                    },
                    getParameter(param) {
                        if (param === 0x9245 || param === 0x1f00) return 'Apple';
                        if (param === 0x9246 || param === 0x1f01) return 'Apple M1, or similar';
                        if (param === 0x0d33 || param === 0x851c || param === 0x84e8) return 16384;
                        if (param === 0x0d3a) return [16384, 16384];
                        if (param === 0x846e) return [1, 1];
                        if (param === 0x8869) return 16;
                        if (param === 0x8b4d) return 32;
                        if (param === 0x8dfc) return 30;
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

    const enumerateDevices = envOverrides.enumerateDevicesImpl || (async () => [
        { kind: 'videoinput', label: '' },
        { kind: 'audioinput', label: '' }
    ]);
    const getUserMedia = async () => { throw new Error('NotAllowedError'); };
    const permissionsQuery = async () => ({ state: 'prompt' });

    const navProtoProps = {
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0',
        platform: 'MacIntel',
        appVersion: '5.0 (Macintosh)',
        oscpu: 'Intel Mac OS X 10.15',
        vendor: '',
        hardwareConcurrency: 10,
        maxTouchPoints: 0,
        language: 'en-US',
        languages: ['en-US', 'en'],
        webdriver: false,
        pdfViewerEnabled: true,
        cookieEnabled: true,
        mediaDevices: { enumerateDevices, getUserMedia },
        permissions: { query: permissionsQuery }
    };
    const navProto = {};
    const navNativeGetters = [];
    for (const [prop, val] of Object.entries(navProtoProps)) {
        const getter = {
            [prop]() {
                if (this !== nav) throw new TypeError('Illegal invocation');
                return val;
            }
        }[prop];
        Object.defineProperty(getter, 'name', { value: `get ${prop}`, configurable: true });
        delete getter.prototype;
        navNativeGetters.push(getter);
        Object.defineProperty(navProto, prop, { get: getter, enumerable: true, configurable: true });
    }
    const nav = Object.create(navProto);

    class MockAudioContext {
        constructor() {
            this.state = 'suspended';
            this.sampleRate = 48000;
            this.outputLatency = 0;
            this.destination = { maxChannelCount: 2, channelCount: 2 };
        }
        addEventListener() {}
        removeEventListener() {}
        async resume() {}
        async close() {}
    }

    const float64FromHex = (hi, lo) => {
        const b = new ArrayBuffer(8);
        const dv = new DataView(b);
        dv.setUint32(0, hi >>> 0, false);
        dv.setUint32(4, lo >>> 0, false);
        return dv.getFloat64(0, false);
    };
    const smPowPiNeg100 = float64FromHex(0x359cd906, 0x5a12ae75);
    const smTanNeg1e300 = float64FromHex(0xbff6be41, 0x1f37ac77);
    const sandboxMath = Object.create(Math, {
        pow: { value: (x, y) => (x === Math.PI && y === -100 ? smPowPiNeg100 : Math.pow(x, y)), configurable: true },
        tan: { value: (x) => (x === -1e300 ? smTanNeg1e300 : Math.tan(x)), configurable: true }
    });

    class MockRTCPeerConnection {
        constructor(config) {
            this._config = config;
            this.onicecandidate = null;
            this._closed = false;
        }
        createDataChannel() {}
        async createOffer() { return { sdp: 'v=0' }; }
        async setLocalDescription() {
            const list = envOverrides.rtcCandidates || [];
            setTimeout(() => {
                if (this._closed) return;
                for (const cand of list) {
                    this.onicecandidate?.({ candidate: { candidate: cand } });
                }
                this.onicecandidate?.({ candidate: null });
            }, 5);
        }
        close() { this._closed = true; }
    }

    const replacedUrls = [];
    const mockLocation = {
        pathname: '/start.html',
        search: '',
        hash: envOverrides.locationHash || ''
    };
    const mockHistory = {
        replaceState(_state, _title, url) {
            replacedUrls.push(url);
            mockLocation.hash = '';
        }
    };

    const sandbox = {
        console,
        setTimeout,
        clearTimeout,
        setInterval,
        clearInterval,
        Promise,
        Math: sandboxMath,
        Date,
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
        Intl,
        JSON,
        decodeURIComponent,
        encodeURIComponent,
        location: mockLocation,
        history: mockHistory,
        navigator: nav,
        screen: { width: 1512, height: 982, availWidth: 1512, availHeight: 944, colorDepth: 30, pixelDepth: 30 },
        devicePixelRatio: 2,
        outerWidth: 1280,
        outerHeight: 800,
        innerWidth: 1280,
        innerHeight: 714,
        RTCPeerConnection: MockRTCPeerConnection,
        ReportingObserver: function ReportingObserver() {},
        AudioContext: MockAudioContext,
        speechSynthesis: {
            getVoices: () => [
                { name: 'Samantha', voiceURI: 'urn:moz-tts:osx:com.apple.voice.compact.en-US.Samantha', lang: 'en-US', default: true }
            ]
        },
        matchMedia: () => ({ matches: true }),
        document: {
            readyState: 'complete',
            body: { appendChild() {}, removeChild() {} },
            createElement: (tag) => makeEl('', tag),
            getElementById: (id) => elements.get(id) || null,
            addEventListener() {}
        }
    };
    sandbox.window = sandbox;

    const instrumentedScript = scriptBody
        .replace('const checks = [];', 'const checks = []; globalThis.__capturedChecks = checks;')
        .replace('__scheduleSelfAudit();', '');

    const ctx = vm.createContext(sandbox);
    vm.runInContext(`
      const __origToString = Function.prototype.toString;
      const __nativeMark = new WeakSet();
      globalThis.__markNative = (fn) => __nativeMark.add(fn);
      Function.prototype.toString = function () {
        if (__nativeMark.has(this)) return 'function ' + (this.name || '') + '() { [native code] }';
        return __origToString.call(this);
      };
      __nativeMark.add(Function.prototype.toString);
      __nativeMark.add(navigator.mediaDevices.enumerateDevices);
      __nativeMark.add(navigator.mediaDevices.getUserMedia);
    `, ctx);
    for (const g of navNativeGetters) ctx.__markNative(g);
    delete ctx.__markNative;

    vm.runInContext(instrumentedScript, ctx);
    const startMs = Date.now();
    await Promise.race([
        vm.runInContext('runLiveSelfAudit()', ctx),
        new Promise((_, reject) => setTimeout(() => reject(new Error(`runLiveSelfAudit timed out after ${maxWaitMs}ms`)), maxWaitMs))
    ]);
    const durationMs = Date.now() - startMs;
    const grid = elements.get('audit-checks-grid');
    const summary = grid?.dataset?.auditJson ? JSON.parse(grid.dataset.auditJson) : null;
    const checks = ctx.__capturedChecks || [];
    return { summary, checks, durationMs, replacedUrls, mockLocation, auditDone: grid?.dataset?.auditDone === '1' };
}

function makeStartPageHtml(expectedSpec = {}) {
    const startDir = fs.mkdtempSync(path.join(tmpStateDir, 'start-dec30-'));
    const startPath = writeProfileStartPage(startDir, {
        profile: { id: 'dec30-profile', name: 'Dec30 Audit Test', serial_number: 1, languages: ['en-US', 'en'], timezone: 'America/New_York' },
        preset: {
            os: 'macos',
            deviceModel: 'MacBook Pro 14 (M3 Pro)',
            hardwareConcurrency: 10,
            screen: { width: 1512, height: 982, devicePixelRatio: 2 },
            webgl: { unmaskedVendor: 'Apple', unmaskedRenderer: 'Apple M1, or similar' }
        },
        expectedSpec: {
            browserKind: 'camoufox',
            uaMajor: 159,
            os: 'macos',
            cores: 10,
            gpuVendor: 'Apple',
            gpuRenderer: 'Apple M1, or similar',
            screenW: 1512,
            screenH: 982,
            dpr: 2,
            timezone: 'America/New_York',
            primaryLang: 'en-US',
            languages: ['en-US', 'en'],
            fakeMediaStreams: false,
            ...expectedSpec
        }
    });
    return fs.readFileSync(startPath, 'utf8');
}

test('Fix 1: macOS SpeechSynthesis keeps all 184 voices when hostProcessLocaleIsolated=true and aligns canonical defaults across 49+ locales', async () => {
    const sampleMacVoices = [
        { name: 'Albert', lang: 'en-US', voiceUri: 'urn:moz-tts:osx:com.apple.speech.synthesis.voice.Albert', isDefault: false },
        { name: 'Eddy (Spanish (Spain))', lang: 'es-ES', voiceUri: 'urn:moz-tts:osx:com.apple.eloquence.es-ES.Eddy', isDefault: false },
        { name: 'Tingting', lang: 'zh-CN', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.zh-CN.Tingting', isDefault: true },
        { name: 'Meijia', lang: 'zh-TW', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.zh-TW.Meijia', isDefault: false },
        { name: 'Sinji', lang: 'zh-HK', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.zh-HK.Sinji', isDefault: false },
        { name: 'Samantha', lang: 'en-US', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.en-US.Samantha', isDefault: true },
        { name: 'Daniel', lang: 'en-GB', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.en-GB.Daniel', isDefault: false },
        { name: 'Damayanti', lang: 'id-ID', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.id-ID.Damayanti', isDefault: false },
        { name: 'Amira', lang: 'ms-MY', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.ms-MY.Amira', isDefault: false },
        { name: 'Mónica', lang: 'es-ES', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.es-ES.Monica', isDefault: false },
        { name: 'Paulina', lang: 'es-MX', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.es-MX.Paulina', isDefault: false },
        { name: 'Majed', lang: 'ar-001', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.ar-001.Maged', isDefault: false },
        { name: 'Alva', lang: 'sv-SE', voiceUri: 'urn:moz-tts:osx:com.apple.voice.compact.sv-SE.Alva', isDefault: false }
    ];

    const cases = [
        { primaryLang: 'en-US', expectedDefault: 'Samantha' },
        { primaryLang: 'en-CA', expectedDefault: 'Samantha' },
        { primaryLang: 'en-GB', expectedDefault: 'Daniel' },
        { primaryLang: 'id-ID', expectedDefault: 'Damayanti' },
        { primaryLang: 'ms-MY', expectedDefault: 'Amira' },
        { primaryLang: 'es-AR', expectedDefault: 'Mónica' },
        { primaryLang: 'es-MX', expectedDefault: 'Paulina' },
        { primaryLang: 'km-KH', expectedDefault: 'Samantha' },
        { primaryLang: 'zh-CN', expectedDefault: 'Tingting' },
        { primaryLang: 'zh-TW', expectedDefault: 'Meijia' },
        { primaryLang: 'zh-HK', expectedDefault: 'Sinji' },
        { primaryLang: 'ar-SA', expectedDefault: 'Majed' },
        { primaryLang: 'sv-SE', expectedDefault: 'Alva' }
    ];

    for (const tc of cases) {
        const res = hooks.sanitizeMacOsSpeechVoices(sampleMacVoices, { primaryLang: tc.primaryLang }, { hostProcessLocaleIsolated: true });
        assert.equal(res.length, sampleMacVoices.length, `${tc.primaryLang}: must preserve ALL stock macOS voices without dropping Tingting/Meijia/Sinji`);
        const defaults = res.filter((v) => v.isDefault);
        assert.equal(defaults.length, 1, `${tc.primaryLang}: strictly 1 default voice`);
        assert.equal(defaults[0].name, tc.expectedDefault, `${tc.primaryLang}: expected canonical Apple default ${tc.expectedDefault}, got ${defaults[0].name}`);
    }

    // Invalid bundle IDs must always be rejected (even on darwin)
    assert.equal(await syncMacosProfileBundleLocaleDefaults('com.apple.Safari', { primaryLang: 'en-US' }), false);
    assert.equal(await syncMacosProfileBundleLocaleDefaults('com.camoufox.bad;rm -rf /', { primaryLang: 'en-US' }), false);
    assert.equal(await syncMacosProfileBundleLocaleDefaults('', { primaryLang: 'en-US' }), false);

    // buildCamoufoxLaunchBundle separates cache entries by hostProcessLocaleIsolated & preserves all 184 voices on macOS preset
    const installedCamoufox = hooks.discoverInstalledCamoufoxCandidates().find((c) => c?.executable && fs.existsSync(c.executable));
    let bundleExe = installedCamoufox?.executable || null;
    if (!bundleExe) {
        const fakeBinDir = fs.mkdtempSync(path.join(tmpStateDir, 'fake-camoufox-bin-'));
        bundleExe = path.join(fakeBinDir, 'camoufox-bin');
        fs.writeFileSync(bundleExe, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
        fs.writeFileSync(path.join(fakeBinDir, 'application.ini'), '[App]\nVendor=Mozilla\nName=Firefox\nVersion=159.0\nBuildID=20261201000000\n', 'utf8');
        fs.writeFileSync(path.join(fakeBinDir, 'properties.json'), '[]\n', 'utf8');
    }
    const preset = hooks.findPreset('mac-mba13-m1-8c-16g');
    const profile = { id: 'dec30-voice-iso', persona_id: preset.presetId, fp_seed: 98765 };
    const geoLocale = hooks.resolveProfileGeoAndLocale(profile, preset, { country: 'US', timezone: 'America/New_York' });
    const bundleIso = await hooks.buildCamoufoxLaunchBundle({
        profile, preset, geoLocale, headless: true, cloudMode: false,
        proxy: null, relay: null, executablePath: bundleExe,
        browserMajor: '159', browserKind: 'camoufox', homepageUrl: 'about:blank',
        hostProcessLocaleIsolated: true
    });
    const env = bundleIso.launchEnv || bundleIso.env || {};
    let rawCfg = '';
    for (let i = 1; env[`CAMOU_CONFIG_${i}`]; i++) rawCfg += env[`CAMOU_CONFIG_${i}`];
    assert.ok(rawCfg.length > 0, 'CAMOU_CONFIG env must be populated');
    const parsedCfg = JSON.parse(rawCfg);
    assert.equal(parsedCfg.voices.length, 184, 'Isolated macOS Camoufox bundle must preserve all 184 authentic macOS voices');
    assert.ok(parsedCfg.voices.some((v) => v.name === 'Tingting'), 'Tingting must remain present in 184-voice macOS catalog');
    assert.ok(parsedCfg.voices.some((v) => v.name === 'Meijia'), 'Meijia must remain present in 184-voice macOS catalog');
    assert.ok(parsedCfg.voices.some((v) => v.name === 'Sinji'), 'Sinji must remain present in 184-voice macOS catalog');
    const defaultVoices = parsedCfg.voices.filter((v) => v.isDefault);
    assert.equal(defaultVoices.length, 1);
    assert.equal(defaultVoices[0].name, 'Samantha');
});

test('Fix 2: start.html pre-warms enumerateDevices(), raises default budget to 3500ms, retries transient cold-boot error, and stays bounded on true hang', async () => {
    const html = makeStartPageHtml({ canvasNoiseActive: false });

    // 2a. Slow 1750ms cold-boot resolve (would have timed out under old 1500ms budget) now succeeds cleanly
    let slowCalls = 0;
    const slowRes = await runStartPageAudit(html, {
        enumerateDevicesImpl: () => {
            slowCalls += 1;
            return new Promise((resolve) => setTimeout(() => resolve([
                { kind: 'videoinput', label: '' },
                { kind: 'audioinput', label: '' }
            ]), 1750));
        }
    }, { maxWaitMs: 5500 });
    assert.equal(slowCalls, 1, 'Pre-warmed enumerateDevices() must be reused without duplicate calls when it succeeds');
    assert.equal(slowRes.summary.fpSummary.mediaDevicesTimedOut, false);
    const mediaCheckSlow = slowRes.checks.find((c) => c.name.startsWith('15.'));
    assert.ok(mediaCheckSlow?.ok, `1750ms cold-boot enumerateDevices must pass under 3500ms budget, got: ${mediaCheckSlow?.detail}`);

    // 2b. Transient cold-boot rejection triggers 1x retry and succeeds
    let retryCalls = 0;
    const retryRes = await runStartPageAudit(html, {
        enumerateDevicesImpl: async () => {
            retryCalls += 1;
            if (retryCalls === 1) throw new Error('Transient MediaParent IPC init failure');
            return [{ kind: 'videoinput', label: '' }, { kind: 'audioinput', label: '' }];
        }
    });
    assert.equal(retryCalls, 2, 'Transient cold-boot rejection must trigger exactly 1 retry');
    assert.equal(retryRes.summary.fpSummary.mediaDevicesTimedOut, false);
    const mediaCheckRetry = retryRes.checks.find((c) => c.name.startsWith('15.'));
    assert.ok(mediaCheckRetry?.ok, `Transient retry must pass, got: ${mediaCheckRetry?.detail}`);

    // 2c. Explicit small mediaProbeTimeoutMs (220ms) is still honored and bounds true hangs
    const tightHtml = makeStartPageHtml({ canvasNoiseActive: false, mediaProbeTimeoutMs: 220 });
    const hangRes = await runStartPageAudit(tightHtml, {
        enumerateDevicesImpl: () => new Promise(() => {})
    }, { maxWaitMs: 2000 });
    assert.equal(hangRes.summary.fpSummary.mediaDevicesTimedOut, true);
    assert.ok(hangRes.durationMs < 1500, `True hang must be bounded by custom timeout, took ${hangRes.durationMs}ms`);
});

test('Fix 3: WebRTC ICE explicitly pins link_local=false & loopback=false and reports compact non-PII webrtcCandidateBreakdown', async () => {
    const socksPrefs = hooks.buildProxyPrefsObject({ kind: 'socks5', host: '127.0.0.1', port: 1080 }, { ipv4Only: true });
    assert.equal(socksPrefs['media.peerconnection.ice.link_local'], false);
    assert.equal(socksPrefs['media.peerconnection.ice.loopback'], false);
    assert.equal(socksPrefs['media.peerconnection.ice.proxy_only_if_behind_proxy'], true);
    assert.equal(socksPrefs['media.peerconnection.ice.obfuscate_host_addresses'], true);

    const httpPrefs = hooks.buildProxyPrefsObject({ kind: 'http', host: '127.0.0.1', port: 8080 });
    assert.equal(httpPrefs['media.peerconnection.ice.link_local'], false);
    assert.equal(httpPrefs['media.peerconnection.ice.loopback'], false);

    // VAULT_PROXY_HARDENING_PREFS also pins both prefs
    const vaultBlockMatch = serverSource.match(/const VAULT_PROXY_HARDENING_PREFS = Object\.freeze\(\{[\s\S]*?\}\);/);
    assert.ok(vaultBlockMatch, 'VAULT_PROXY_HARDENING_PREFS must exist');
    assert.match(vaultBlockMatch[0], /'media\.peerconnection\.ice\.link_local':\s*false/);
    assert.match(vaultBlockMatch[0], /'media\.peerconnection\.ice\.loopback':\s*false/);

    // Verify start.html emits webrtcCandidateBreakdown and server sanitizer preserves it
    const html = makeStartPageHtml({ canvasNoiseActive: false });
    const rtcRes = await runStartPageAudit(html, {
        rtcCandidates: [
            'candidate:0 1 UDP 2122252543 aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.local 52100 typ host',
            'candidate:1 1 UDP 2122187007 aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.local 52101 typ host',
            'candidate:2 1 TCP 2105524479 aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.local 9 typ host tcptype active'
        ]
    });
    assert.equal(rtcRes.summary.fpSummary.webrtcCandidatesCount, 3);
    assert.equal(rtcRes.summary.fpSummary.webrtcCandidateBreakdown, 'udp:2,tcp:1,mdns:1');
    const rtcCheck = rtcRes.checks.find((c) => c.name.startsWith('13.'));
    assert.ok(rtcCheck?.ok);
    assert.ok(rtcCheck.detail.includes('udp:2,tcp:1,mdns:1'));

    const sanitized = hooks.sanitizeSelfAuditFpSummary(rtcRes.summary.fpSummary);
    assert.equal(sanitized.webrtcCandidateBreakdown, 'udp:2,tcp:1,mdns:1');
    assert.equal(sanitized.canvasWebVerified, false);
});

test('Fix 4: Canvas BFP placeholder cleanup, internal probe URL filtering, route unroute-in-finally, and Check 10 #webCanvas verification', async () => {
    // 4a. BFP canvas placeholder stripping when FPP CanvasRandomization is active
    const camoufoxBfpPrefs = {
        'privacy.baselineFingerprintingProtection.overrides':
            '+CanvasImageExtractionPrompt,+CanvasExtractionBeforeUserInputIsBlocked,+CanvasExtractionFromThirdPartiesIsBlocked',
        'dom.webdriver.enabled': false
    };
    const cleaned = applyDeterministicCanvasNoisePrefs(camoufoxBfpPrefs, true);
    assert.equal(cleaned['privacy.fingerprintingProtection'], true);
    assert.equal(cleaned['privacy.fingerprintingProtection.overrides'], '-AllTargets,+CanvasRandomization');
    assert.equal('privacy.baselineFingerprintingProtection.overrides' in cleaned, false, 'Empty BFP overrides key must be removed');
    assert.equal(cleaned['dom.webdriver.enabled'], false);

    // Preserves unrelated custom BFP tokens while removing superseded canvas placeholder tokens
    const mixedBfp = {
        'privacy.baselineFingerprintingProtection.overrides':
            '+CanvasImageExtractionPrompt,+ReduceTimerPrecision,+CanvasExtractionFromThirdPartiesIsBlocked'
    };
    const cleanedMixed = applyDeterministicCanvasNoisePrefs(mixedBfp, true);
    assert.equal(cleanedMixed['privacy.baselineFingerprintingProtection.overrides'], '+ReduceTimerPrecision');

    // Does NOT strip BFP when canvas_noise is disabled or FPP explicitly disabled
    const disabledNoise = applyDeterministicCanvasNoisePrefs(camoufoxBfpPrefs, false);
    assert.equal(disabledNoise['privacy.baselineFingerprintingProtection.overrides'], camoufoxBfpPrefs['privacy.baselineFingerprintingProtection.overrides']);
    const explicitOff = applyDeterministicCanvasNoisePrefs({ ...camoufoxBfpPrefs, 'privacy.fingerprintingProtection': false }, true);
    assert.equal(explicitOff['privacy.baselineFingerprintingProtection.overrides'], camoufoxBfpPrefs['privacy.baselineFingerprintingProtection.overrides']);

    // 4b. Internal synthetic probe URL is filtered out of passive telemetry
    assert.equal(isInternalTelemetryUrl(hooks.SELF_AUDIT_WEB_CANVAS_PROBE_URL), true);
    assert.equal(isInternalTelemetryUrl('https://canvas-probe.camoufox.invalid/test?x=1'), true);
    assert.equal(isInternalTelemetryUrl('https://example.com/'), false);

    // 4c. runTopLevelWebCanvasProbeOnTab routes, evaluates, and ALWAYS unroutes (success & error)
    let routed = 0, unrouted = 0, fulfilledBody = '';
    const mockPageOk = {
        async route(url, handler) {
            assert.equal(url, hooks.SELF_AUDIT_WEB_CANVAS_PROBE_URL);
            routed += 1;
            this._handler = handler;
        },
        async goto(url) {
            assert.equal(url, hooks.SELF_AUDIT_WEB_CANVAS_PROBE_URL);
            await this._handler({
                fulfill: async ({ status, body }) => {
                    assert.equal(status, 200);
                    fulfilledBody = body;
                }
            });
        },
        async evaluate() {
            return JSON.stringify({ sameTwoReads: true, bgNonZero: 0, pxSum: 123456, hash: 'deadbeef12345678' });
        },
        async unroute(url, handler) {
            assert.equal(url, hooks.SELF_AUDIT_WEB_CANVAS_PROBE_URL);
            assert.equal(handler, this._handler);
            unrouted += 1;
        }
    };
    const probeOk = await hooks.runTopLevelWebCanvasProbeOnTab(mockPageOk);
    assert.deepEqual(probeOk, { hash: 'deadbeef12345678', sameTwoReads: true, bgNonZero: 0, pxSum: 123456 });
    assert.equal(routed, 1);
    assert.equal(unrouted, 1);
    assert.ok(fulfilledBody.includes('Camoufox Studio'), 'Probe HTML must draw identical canvas payload');

    let errUnrouted = 0;
    const mockPageErr = {
        async route() {},
        async goto() { throw new Error('Simulated navigation abort'); },
        async evaluate() { return ''; },
        async unroute() { errUnrouted += 1; }
    };
    assert.equal(await hooks.runTopLevelWebCanvasProbeOnTab(mockPageErr), null);
    assert.equal(errUnrouted, 1, 'Must unroute even when goto() throws');

    // 4d. start.html Check 10 consumes #webCanvas=, detects real FPP randomization, rejects unrandomized/placeholder noise, and cleans hash
    const html = makeStartPageHtml({ canvasNoiseActive: true });

    // Baseline raw file:// hash (without #webCanvas=)
    const baseline = await runStartPageAudit(html);
    const rawFileHash = baseline.summary.fpSummary.canvasHash;
    assert.match(rawFileHash, /^[0-9a-f]{16}$/);
    assert.equal(baseline.summary.fpSummary.canvasWebVerified, false);

    // Valid randomized web hash -> PASSES, replaces canvasHash with web hash, cleans URL hash
    const randomizedHash = rawFileHash === 'aabbccdd11223344' ? '11223344aabbccdd' : 'aabbccdd11223344';
    const goodWeb = await runStartPageAudit(html, {
        locationHash: `#webCanvas=${encodeURIComponent(JSON.stringify({ hash: randomizedHash, sameTwoReads: true, bgNonZero: 0, pxSum: 50000 }))}`
    });
    const c10Good = goodWeb.checks.find((c) => c.name.startsWith('10.'));
    assert.ok(c10Good?.ok, `Valid randomized web canvas probe must pass, got: ${c10Good?.detail}`);
    assert.equal(goodWeb.summary.fpSummary.canvasHash, randomizedHash);
    assert.equal(goodWeb.summary.fpSummary.canvasWebVerified, true);
    assert.equal(goodWeb.summary.fpSummary.canvasWebRandomized, true);
    assert.equal(goodWeb.replacedUrls.length, 1, 'Hash must be scrubbed via history.replaceState');

    // Unrandomized web hash (identical to file://) when canvasNoiseActive=true -> FAILS Check 10
    const unrandWeb = await runStartPageAudit(html, {
        locationHash: `#webCanvas=${encodeURIComponent(JSON.stringify({ hash: rawFileHash, sameTwoReads: true, bgNonZero: 0, pxSum: 50000 }))}`
    });
    const c10Unrand = unrandWeb.checks.find((c) => c.name.startsWith('10.'));
    assert.equal(c10Unrand?.ok, false, 'Unrandomized web canvas must fail Check 10 when canvasNoiseActive=true');
    assert.equal(unrandWeb.summary.fpSummary.canvasWebVerified, true);
    assert.equal(unrandWeb.summary.fpSummary.canvasWebRandomized, false);

    // Tor/BFP placeholder noise (sameTwoReads=false or bgNonZero>0) -> FAILS Check 10
    const noisyWeb = await runStartPageAudit(html, {
        locationHash: `#webCanvas=${encodeURIComponent(JSON.stringify({ hash: randomizedHash, sameTwoReads: false, bgNonZero: 32, pxSum: 999999 }))}`
    });
    const c10Noisy = noisyWeb.checks.find((c) => c.name.startsWith('10.'));
    assert.equal(c10Noisy?.ok, false, 'Per-read Tor/BFP placeholder noise must fail Check 10');

    // Sanitizer preserves canvasWebVerified & canvasWebRandomized
    const sanGood = hooks.sanitizeSelfAuditFpSummary(goodWeb.summary.fpSummary);
    assert.equal(sanGood.canvasWebVerified, true);
    assert.equal(sanGood.canvasWebRandomized, true);
});

test('Fix 4 Live Integration: real headless Camoufox 159 verifies top-level web CanvasRandomization under strict SOCKS5 prefs with zero leftover route hooks', async (t) => {
    // Only execute live browser integration on Linux remote test host (tp5) where Camoufox binary is cached
    if (process.platform !== 'linux') {
        t.skip('Live headless Camoufox integration runs on tp5 Linux host');
        return;
    }
    const candidates = hooks.discoverInstalledCamoufoxCandidates();
    const camoufoxBin = candidates.map((c) => (typeof c === 'string' ? c : c?.executable)).find((p) => typeof p === 'string' && fs.existsSync(p))
        || [
            '/root/.cache/camoufox/camoufox-bin',
            '/opt/camoufox-cloud/browser-home/.cache/camoufox/camoufox-bin'
        ].find((p) => fs.existsSync(p))
        || null;
    if (!camoufoxBin) {
        t.skip(`No Camoufox binary discovered (checked ${candidates.length} candidates)`);
        return;
    }

    const { firefox } = await import('playwright-core');
    const userDataDir = fs.mkdtempSync(path.join(tmpStateDir, 'live-camoufox-profile-'));
    const probeFilePath = path.join(tmpStateDir, 'raw-file-canvas.html');
    fs.writeFileSync(probeFilePath, hooks.buildWebCanvasProbeHtml(), 'utf8');

    const prefs = applyDeterministicCanvasNoisePrefs({
        'privacy.baselineFingerprintingProtection.overrides':
            '+CanvasImageExtractionPrompt,+CanvasExtractionBeforeUserInputIsBlocked,+CanvasExtractionFromThirdPartiesIsBlocked',
        'network.proxy.type': 1,
        'network.proxy.socks': '127.0.0.1',
        'network.proxy.socks_port': 1,
        'network.proxy.socks_version': 5,
        'network.proxy.socks_remote_dns': true,
        'network.proxy.no_proxies_on': '',
        'network.proxy.allow_hijacking_localhost': true,
        'network.proxy.failover_direct': false,
        'media.peerconnection.ice.link_local': false,
        'media.peerconnection.ice.loopback': false
    }, true);
    assert.equal('privacy.baselineFingerprintingProtection.overrides' in prefs, false);

    const ctx = await firefox.launchPersistentContext(userDataDir, {
        executablePath: camoufoxBin,
        headless: true,
        firefoxUserPrefs: prefs
    });
    try {
        const page = ctx.pages()[0] || await ctx.newPage();
        // 1. Run top-level web canvas probe under strict proxy prefs (port 1 unreachable, zero network!)
        const webProbe = await hooks.runTopLevelWebCanvasProbeOnTab(page, { timeoutMs: 5000 });
        assert.ok(webProbe, 'runTopLevelWebCanvasProbeOnTab must succeed on live Camoufox 159');
        assert.equal(webProbe.sameTwoReads, true, 'FPP CanvasRandomization must be deterministic within session');
        assert.equal(webProbe.bgNonZero, 0, 'Transparent background row y=58 must remain clean (no Tor placeholder)');
        assert.ok(webProbe.pxSum > 0, 'Rendered canvas must be non-blank');
        assert.match(webProbe.hash, /^[0-9a-f]{16}$/);

        // 2. Compare against file:// document (FPP-exempt raw hash)
        await page.goto(pathToFileURL(probeFilePath).href, { waitUntil: 'domcontentloaded', timeout: 5000 });
        const fileRes = JSON.parse(await page.evaluate(() => document.getElementById('p')?.dataset?.res || '{}'));
        assert.match(fileRes.hash, /^[0-9a-f]{16}$/);
        assert.notEqual(
            webProbe.hash,
            fileRes.hash,
            `Web-origin CanvasRandomization hash (${webProbe.hash}) must differ from FPP-exempt file:// hash (${fileRes.hash})`
        );

        // 3. Verify zero leftover route hooks on page (navigating to .invalid again must fail since proxy port 1 is unreachable)
        let secondNavFailed = false;
        try {
            await page.goto(hooks.SELF_AUDIT_WEB_CANVAS_PROBE_URL, { waitUntil: 'domcontentloaded', timeout: 2500 });
        } catch {
            secondNavFailed = true;
        }
        assert.equal(secondNavFailed, true, 'Route handler must be fully unrouted after probe completes');
    } finally {
        await ctx.close().catch(() => {});
    }
});
