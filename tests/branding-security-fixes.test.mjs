import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import {
    writeProfileStartPage,
    purgeStaleHudPayloads,
    resolvePyObjcPythonSync,
    spawnBrowserAccountHud
} from '../desktop/browser-branding.mjs';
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
    const makeEl = (id = '') => ({
        id,
        textContent: '',
        innerHTML: '',
        style: {},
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
                    getImageData() { return { data: new Uint8ClampedArray(240 * 60 * 4) }; },
                    measureText(txt) {
                        if (typeof envOverrides.measureText === 'function') {
                            return { width: envOverrides.measureText(currentFont, txt) };
                        }
                        return { width: 500 };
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
        ...(envOverrides.extraNavigator || {})
    };

    const audioState = envOverrides.audioState ?? 'suspended';
    const audioOutputLatency = envOverrides.audioOutputLatency ?? 0;
    const audioSampleRate = envOverrides.audioSampleRate ?? 44100;

    class MockAudioContext {
        constructor() {
            this.state = audioState;
            this.sampleRate = audioSampleRate;
            this.outputLatency = audioOutputLatency;
        }
        async close() {}
    }

    const sandbox = {
        console,
        setTimeout,
        clearTimeout,
        setInterval,
        clearInterval,
        Promise,
        Math,
        Date,
        Number,
        String,
        Boolean,
        Array,
        Object,
        Uint8Array,
        ArrayBuffer,
        DataView,
        RegExp,
        TypeError,
        Intl,
        Blob: undefined,
        URL: undefined,
        Worker: undefined,
        navigator: nav,
        screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 },
        devicePixelRatio: 1,
        outerWidth: 1280,
        outerHeight: 800,
        ReportingObserver: function ReportingObserver() {},
        AudioContext: MockAudioContext,
        speechSynthesis: {
            getVoices: () => [{ name: 'Microsoft David', voiceURI: 'urn:moz-tts:sapi:Microsoft David', lang: 'en-US', default: true }]
        },
        matchMedia: () => ({ matches: true }),
        document: {
            readyState: 'complete',
            body: { appendChild() {}, removeChild() {} },
            createElement: () => makeEl(),
            getElementById: (id) => elements.get(id) || null,
            addEventListener() {}
        }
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
      Function.prototype.toString = function () {
        if (__nativeMark.has(this)) return 'function ' + (this.name || '') + '() { [native code] }';
        return __origToString.call(this);
      };
      __nativeMark.add(Function.prototype.toString);
      __nativeMark.add(navigator.mediaDevices.enumerateDevices);
      __nativeMark.add(navigator.mediaDevices.getUserMedia);
    `, ctx);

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
