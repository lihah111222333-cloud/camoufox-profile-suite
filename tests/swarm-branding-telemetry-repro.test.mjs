// SPDX-License-Identifier: AGPL-3.0-or-later
// Isolated Reproduction & Regression Suite for:
//   - (a)#3: Unbounded permissions.query() / navigator.mediaDevices.enumerateDevices() hangs in start.html self-audit
//   - (a)#2: WebRTC STUN srflx probe support & explicit webrtcSrflxStatus reporting
//   - (c)#1: Camera global leaks (__CAMERA_KERNEL__, __CAMERA_GESTURE__, __CAMERA_INJECT, __camoufoxPullCameraFrame__)
//            & own navigator.mozGetUserMedia / getUserMedia detection in self-audit
//   - (c)#4: Compact non-PII fpSummary emission in start.html self-audit JSON
//   - (a)#8: SOCKS5 rep=5 (connection_refused) on literal IPv6 under ipv4Only:true in browser-telemetry.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';

import { writeProfileStartPage } from '../fingerprint/desktop/browser-branding.mjs';
import {
    classifyNetAnomaly,
    createProfileTelemetryObserver
} from '../fingerprint/desktop/browser-telemetry.mjs';

function extractStartPageScript(html) {
    const match = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(match, 'start.html must contain an inline <script> block');
    return match[1];
}

async function runStartPageAudit(html, envOverrides = {}, { maxWaitMs = 2500 } = {}) {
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
                const glSpec = envOverrides.webgl || {};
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
                        if (param === 0x9245 || param === 0x1f00) return glSpec.vendor ?? 'Apple';
                        if (param === 0x9246 || param === 0x1f01) return glSpec.renderer ?? 'Apple M1, or similar';
                        if (param === 0x0d33) return 16384;
                        if (param === 0x851c) return 16384;
                        if (param === 0x84e8) return 16384;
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

    const capturedRtcConfigs = [];

    const enumerateDevices = envOverrides.enumerateDevicesImpl || (async () => [
        { kind: 'videoinput', label: '' },
        { kind: 'audioinput', label: '' }
    ]);
    const getUserMedia = async () => { throw new Error('NotAllowedError'); };

    const permissionsQuery = envOverrides.permissionsQueryImpl || (async ({ name }) => ({
        state: (envOverrides.permissions && envOverrides.permissions[name]) || 'prompt'
    }));

    const navProtoProps = {
        userAgent: envOverrides.userAgent ?? 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0',
        platform: envOverrides.platform ?? 'MacIntel',
        appVersion: envOverrides.appVersion ?? '5.0 (Macintosh)',
        oscpu: envOverrides.oscpu ?? 'Intel Mac OS X 10.15',
        vendor: '',
        hardwareConcurrency: envOverrides.hardwareConcurrency ?? 10,
        maxTouchPoints: envOverrides.maxTouchPoints ?? 0,
        language: envOverrides.language ?? 'en-US',
        languages: envOverrides.languages ?? ['en-US', 'en'],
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
        Object.defineProperty(navProto, prop, {
            get: getter,
            enumerable: true,
            configurable: true
        });
    }
    const nav = Object.create(navProto);
    if (envOverrides.extraNavigator) {
        Object.assign(nav, envOverrides.extraNavigator);
    }

    class MockAudioContext {
        constructor() {
            this.state = 'suspended';
            this.sampleRate = envOverrides.audioSampleRate ?? 48000;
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

    const MockRTC = envOverrides.omitRTCPeerConnection
        ? undefined
        : class MockRTCPeerConnection {
            constructor(config) {
                capturedRtcConfigs.push(config);
                this._config = config;
                this.onicecandidate = null;
                this._closed = false;
            }
            createDataChannel() {}
            async createOffer() { return { sdp: 'v=0' }; }
            async setLocalDescription() {
                if (envOverrides.rtcHang) return;
                const list = typeof envOverrides.rtcCandidates === 'function'
                    ? envOverrides.rtcCandidates(this._config)
                    : (envOverrides.rtcCandidates || []);
                setTimeout(() => {
                    if (this._closed) return;
                    for (const cand of list) {
                        this.onicecandidate?.({ candidate: { candidate: cand } });
                    }
                    this.onicecandidate?.({ candidate: null });
                }, 5);
            }
            close() { this._closed = true; }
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
        navigator: nav,
        screen: envOverrides.screen ?? { width: 1512, height: 982, availWidth: 1512, availHeight: 944, colorDepth: 30, pixelDepth: 30 },
        devicePixelRatio: envOverrides.devicePixelRatio ?? 2,
        outerWidth: 1280,
        outerHeight: 800,
        innerWidth: 1280,
        innerHeight: 714,
        ...(MockRTC ? { RTCPeerConnection: MockRTC } : {}),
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
            addEventListener() {},
            ...(envOverrides.extraDocument || {})
        },
        ...(envOverrides.extraWindow || {})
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
    for (const g of navNativeGetters) {
        ctx.__markNative(g);
    }
    delete ctx.__markNative;

    vm.runInContext(instrumentedScript, ctx);

    const startedAt = Date.now();
    let timer = null;
    try {
        await Promise.race([
            vm.runInContext('runLiveSelfAudit()', ctx),
            new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error(`self-audit hung for > ${maxWaitMs}ms`)), maxWaitMs);
            })
        ]);
    } finally {
        if (timer !== null) clearTimeout(timer);
    }

    const grid = elements.get('audit-checks-grid');
    const auditJson = grid?.dataset?.auditJson ? JSON.parse(grid.dataset.auditJson) : null;
    return {
        durationMs: Date.now() - startedAt,
        checks: ctx.__capturedChecks,
        auditDone: grid?.dataset?.auditDone === '1',
        auditJson,
        capturedRtcConfigs
    };
}

function makeTempStartPage(expectedSpec = {}, extraOpts = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'swarm-branding-repro-'));
    const startPath = writeProfileStartPage(dir, {
        profile: {
            id: 'prof-swarm-repro',
            serial_number: 42,
            name: 'Swarm Repro Profile',
            account_email: 'secret.user+canary@example.com',
            account_password: 'SuperSecretPassword!999',
            account_totp: 'JBSWY3DPEHPK3PXP',
            languages: ['en-US', 'en'],
            timezone: 'America/New_York',
            ...(extraOpts.profile || {})
        },
        preset: {
            os: 'macos',
            deviceModel: 'MacBook Pro 14 (M3 Pro)',
            hardwareConcurrency: 10,
            screen: { width: 1512, height: 982, devicePixelRatio: 2 },
            webgl: { unmaskedVendor: 'Apple', unmaskedRenderer: 'Apple M1, or similar' },
            ...(extraOpts.preset || {})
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
    return { dir, html: fs.readFileSync(startPath, 'utf8') };
}

test('(a)#3: self-audit bounds stalled enumerateDevices() and permissions.query() instead of hanging', async () => {
    const { dir, html } = makeTempStartPage({
        mediaProbeTimeoutMs: 250,
        permProbeTimeoutMs: 250
    });
    try {
        // 1. Stalled enumerateDevices() (macOS AVFoundation hang)
        const mediaHangRun = await runStartPageAudit(
            html,
            { enumerateDevicesImpl: () => new Promise(() => {}) },
            { maxWaitMs: 1800 }
        );
        assert.equal(mediaHangRun.auditDone, true, 'audit must complete despite stalled enumerateDevices()');
        assert.ok(mediaHangRun.durationMs < 1500, `expected bounded completion, took ${mediaHangRun.durationMs}ms`);
        assert.equal(mediaHangRun.auditJson?.mediaDevicesTimedOut, true, 'auditJson.mediaDevicesTimedOut must be true');
        assert.equal(mediaHangRun.auditJson?.fpSummary?.mediaDevicesTimedOut, true, 'fpSummary.mediaDevicesTimedOut must be true');
        const check15 = mediaHangRun.checks.find((c) => c.name.startsWith('15.'));
        assert.equal(check15?.ok, false, 'Check 15 must fail when enumerateDevices() stalls');
        assert.match(check15?.detail || '', /超时|timeout/i);

        // 2. Stalled permissions.query()
        const permHangRun = await runStartPageAudit(
            html,
            { permissionsQueryImpl: () => new Promise(() => {}) },
            { maxWaitMs: 1800 }
        );
        assert.equal(permHangRun.auditDone, true, 'audit must complete despite stalled permissions.query()');
        assert.ok(permHangRun.durationMs < 1500, `expected bounded completion, took ${permHangRun.durationMs}ms`);
        assert.equal(permHangRun.auditJson?.permissionsTimedOut, true, 'auditJson.permissionsTimedOut must be true');
        assert.equal(permHangRun.auditJson?.fpSummary?.permissionsTimedOut, true, 'fpSummary.permissionsTimedOut must be true');
        const check14 = permHangRun.checks.find((c) => c.name.startsWith('14.'));
        assert.match(check14?.detail || '', /timeout/i);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('(a)#2: WebRTC Check 13 supports bounded STUN probe and reports explicit webrtcSrflxStatus', async () => {
    // 1. STUN configured + matching srflx -> verified
    const verifiedPage = makeTempStartPage({
        expectedPublicIp: '203.0.113.45',
        webrtcStunServers: ['stun:stun.l.google.com:19302'],
        webrtcStunTimeoutMs: 400
    });
    // 2. STUN not configured -> skipped
    const skippedPage = makeTempStartPage({
        expectedPublicIp: '203.0.113.45'
    });
    // 3. UDP blocked -> blocked_or_unavailable (must NOT pass STUN servers to RTCPeerConnection)
    const blockedPage = makeTempStartPage({
        expectedPublicIp: '203.0.113.45',
        webrtcStunServers: ['stun:stun.l.google.com:19302'],
        udpMode: 'block-udp',
        udpSupported: false
    });

    try {
        const verifiedRun = await runStartPageAudit(verifiedPage.html, {
            rtcCandidates: [
                'candidate:1 1 udp 2122260223 a1b2c3d4-0000-4000-8000-000000000001.local 54321 typ host',
                'candidate:2 1 udp 1686052607 203.0.113.45 54322 typ srflx raddr 0.0.0.0 rport 0'
            ]
        });
        const stunCfg = verifiedRun.capturedRtcConfigs[0];
        assert.deepEqual(
            Array.from(stunCfg?.iceServers || []).map((s) => s.urls),
            ['stun:stun.l.google.com:19302'],
            'RTCPeerConnection must receive configured STUN iceServers'
        );
        assert.equal(verifiedRun.checks.find((c) => c.name.startsWith('13.'))?.ok, true);
        assert.equal(verifiedRun.auditJson?.webrtcSrflxStatus, 'verified');
        assert.equal(verifiedRun.auditJson?.fpSummary?.webrtcSrflxStatus, 'verified');

        // Matching STUN configured, but mismatched srflx IP -> leaked
        const leakedRun = await runStartPageAudit(verifiedPage.html, {
            rtcCandidates: [
                'candidate:2 1 udp 1686052607 198.51.100.99 54322 typ srflx raddr 0.0.0.0 rport 0'
            ]
        });
        assert.equal(leakedRun.checks.find((c) => c.name.startsWith('13.'))?.ok, false, 'mismatched srflx IP must fail Check 13');
        assert.equal(leakedRun.auditJson?.webrtcSrflxStatus, 'leaked');
        assert.equal(leakedRun.auditJson?.fpSummary?.webrtcSrflxStatus, 'leaked');

        // STUN configured, but offline / timed out (no srflx gathered) -> blocked_or_unavailable without hanging
        const offlineRun = await runStartPageAudit(verifiedPage.html, {
            rtcHang: true
        }, { maxWaitMs: 1800 });
        assert.equal(offlineRun.checks.find((c) => c.name.startsWith('13.'))?.ok, true, 'offline STUN timeout must not false-fail Check 13');
        assert.equal(offlineRun.auditJson?.webrtcSrflxStatus, 'blocked_or_unavailable');

        // No STUN configured -> skipped
        const skippedRun = await runStartPageAudit(skippedPage.html, {
            rtcCandidates: [
                'candidate:1 1 udp 2122260223 a1b2c3d4.local 54321 typ host'
            ]
        });
        assert.deepEqual(Array.from(skippedRun.capturedRtcConfigs[0]?.iceServers || []), []);
        assert.equal(skippedRun.auditJson?.webrtcSrflxStatus, 'skipped');
        assert.equal(skippedRun.auditJson?.fpSummary?.webrtcSrflxStatus, 'skipped');

        // udpMode=block-udp -> blocked_or_unavailable and no STUN contacted
        const blockedRun = await runStartPageAudit(blockedPage.html, {
            rtcCandidates: []
        });
        assert.deepEqual(Array.from(blockedRun.capturedRtcConfigs[0]?.iceServers || []), [], 'block-udp must not pass STUN servers to RTCPeerConnection');
        assert.equal(blockedRun.auditJson?.webrtcSrflxStatus, 'blocked_or_unavailable');
    } finally {
        fs.rmSync(verifiedPage.dir, { recursive: true, force: true });
        fs.rmSync(skippedPage.dir, { recursive: true, force: true });
        fs.rmSync(blockedPage.dir, { recursive: true, force: true });
    }
});

test('(c)#1: self-audit Check 2 detects __CAMERA_* / __camoufoxPullCameraFrame__ globals and own navigator.mozGetUserMedia / getUserMedia', async () => {
    const { dir, html } = makeTempStartPage();
    try {
        // Clean baseline must pass Check 2
        const cleanRun = await runStartPageAudit(html);
        const cleanCheck2 = cleanRun.checks.find((c) => c.name.startsWith('2.'));
        assert.equal(cleanCheck2?.ok, true, `Clean baseline must pass Check 2, got: ${cleanCheck2?.detail}`);

        for (const leakedGlobal of [
            '__CAMERA_KERNEL__',
            '__CAMERA_GESTURE__',
            '__CAMERA_INJECT',
            '__camoufoxPullCameraFrame__'
        ]) {
            const run = await runStartPageAudit(html, {
                extraWindow: { [leakedGlobal]: { active: true } }
            });
            const check2 = run.checks.find((c) => c.name.startsWith('2.'));
            assert.equal(check2?.ok, false, `Check 2 must fail when window.${leakedGlobal} is exposed`);
            assert.ok(
                String(check2?.detail || '').includes(leakedGlobal),
                `Check 2 detail must report ${leakedGlobal}, got: ${check2?.detail}`
            );
        }

        for (const ownNavProp of ['mozGetUserMedia', 'getUserMedia']) {
            const run = await runStartPageAudit(html, {
                extraNavigator: { [ownNavProp]: function () {} }
            });
            const check2 = run.checks.find((c) => c.name.startsWith('2.'));
            assert.equal(check2?.ok, false, `Check 2 must fail when navigator has own ${ownNavProp} property`);
            assert.ok(
                String(check2?.detail || '').includes(ownNavProp),
                `Check 2 detail must report own navigator.${ownNavProp}, got: ${check2?.detail}`
            );
        }
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('(c)#4: self-audit emits compact non-PII fpSummary without secrets or credentials', async () => {
    const { dir, html } = makeTempStartPage();
    try {
        const run = await runStartPageAudit(html, {
            audioSampleRate: 48000,
            rtcCandidates: ['candidate:1 1 udp 2122260223 a1b2c3d4.local 54321 typ host']
        });
        assert.equal(run.auditDone, true);
        const fp = run.auditJson?.fpSummary;
        assert.ok(fp && typeof fp === 'object', 'auditJson.fpSummary must be an object');
        assert.equal(fp.ua, 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0');
        assert.equal(fp.platform, 'MacIntel');
        assert.equal(fp.cores, 10);
        assert.equal(fp.webglVendor, 'Apple');
        assert.equal(fp.webglRenderer, 'Apple M1, or similar');
        assert.match(String(fp.canvasHash || ''), /^[0-9a-f]{16}$/);
        assert.equal(fp.audioSampleRate, 48000);
        assert.equal(fp.screen, '1512x982');
        assert.equal(fp.dpr, 2);
        assert.equal(fp.timezone, Intl.DateTimeFormat().resolvedOptions().timeZone);
        assert.equal(fp.language, 'en-US');
        assert.equal(fp.voicesCount, 1);
        assert.equal(fp.webrtcSrflxStatus, 'skipped');
        assert.equal(fp.webrtcCandidatesCount, 1);
        assert.equal(fp.mediaDevicesTimedOut, false);
        assert.equal(fp.permissionsTimedOut, false);

        const serialized = JSON.stringify(fp);
        assert.equal(serialized.includes('secret.user'), false, 'fpSummary must never contain email');
        assert.equal(serialized.includes('SuperSecretPassword'), false, 'fpSummary must never contain password');
        assert.equal(serialized.includes('JBSWY3DPEHPK3PXP'), false, 'fpSummary must never contain TOTP secret');
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('(a)#8: classifyNetAnomaly & telemetry observer treat SOCKS5 rep=5 on literal IPv6 under ipv4Only:true as expected_ipv6_probe noise', () => {
    // 1. Direct classifyNetAnomaly with literal IPv6 + rep=5 under ipv4Only:true
    const litRep5 = classifyNetAnomaly({
        targetHost: '2606:4700::6812:1192',
        targetPort: 443,
        reason: 'socks5_rep',
        repCode: 5,
        stage: 'connect',
        proxyKind: 'socks5',
        ipv4Only: true
    });
    assert.equal(litRep5.expectedIpv6Probe, true);
    assert.equal(litRep5.severity, 'noise');
    assert.equal(litRep5.classification, 'expected_ipv6_probe');
    assert.equal(litRep5.suppressAlert, true);

    // 2. Observer with ipv4Only:true proxy suppresses rep=5 on literal IPv6 without emitting alert
    const emitted = [];
    const observer = createProfileTelemetryObserver({
        profileId: 'prof-ipv6-rep5',
        profileName: 'IPv6 Rep5 Test',
        proxySummary: { kind: 'socks5', host: '198.51.100.10', port: 1080, ipv4Only: true },
        emit: (evt) => emitted.push(evt)
    });
    const obsRes = observer.recordNetAnomaly({
        source: 'netd',
        stage: 'connect',
        reason: 'socks5_rep',
        targetHost: '2606:4700::6812:1192',
        targetPort: 443,
        repCode: 5
    });
    assert.equal(obsRes.emitted, false);
    assert.equal(obsRes.suppressed, true);
    assert.equal(obsRes.suppressReason, 'expected_ipv6_probe');
    assert.equal(emitted.length, 0);

    // 3. Negative guard: rep=5 on critical non-IPv6 domain stays error and is NOT suppressed
    const realRefused = classifyNetAnomaly({
        targetHost: 'claude.ai',
        targetPort: 443,
        reason: 'socks5_rep',
        repCode: 5,
        stage: 'connect',
        proxyKind: 'socks5',
        ipv4Only: true
    });
    assert.equal(realRefused.expectedIpv6Probe, false);
    assert.equal(realRefused.severity, 'error');
    assert.equal(realRefused.suppressAlert, false);
    assert.equal(realRefused.classification, 'socks5_connection_refused');

    // 4. Negative guard: rep=5 on literal IPv6 over an IPv6-capable dual-stack proxy is NOT suppressed
    const dualStackRefused = classifyNetAnomaly({
        targetHost: '2606:4700::6812:1192',
        targetPort: 443,
        reason: 'socks5_rep',
        repCode: 5,
        stage: 'connect',
        proxyKind: 'dual',
        ipv4Only: false
    });
    assert.equal(dualStackRefused.expectedIpv6Probe, false);
    assert.equal(dualStackRefused.suppressAlert, false);
});
