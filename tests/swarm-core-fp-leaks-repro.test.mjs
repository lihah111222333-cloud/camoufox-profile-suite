// SPDX-License-Identifier: AGPL-3.0-or-later
// Isolated reproduction & regression test suite for core Camoufox fingerprint leaks:
//   (a)#1: Missing MO (Macau) geo/locale + metro coordinates catalog
//   (a)#4: Same-host Apple Silicon resolveDefaultCanvasNoise() returning false
//   (a)#5: Null geoCoords buildSpoofedGeolocationProviderPrefs(null) + client.js 127.0.0.1 LeakWarning
//   (a)#8: ziniao-security.js missing IPv4 multicast 224.0.0.0/4 & reserved 240.0.0.0/4
//   (c)#1: coherence-auditor.js missing __CAMERA_* / __camoufoxPullCameraFrame__ detection
//   (c)#2: launch-profile-builder.js shouldBlockWebgpu missing Apple Silicon gen/tier mismatch check
//   (c)#3: traffic-recorder.js buildBrowserEnvironment() stripping FONTCONFIG_* & leaking LANGUAGE/LC_TIME/LC_NUMERIC

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-swarm-core-repro-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedProfilesDir;

import {
    COUNTRY_GEO_PROFILE_CATALOG,
    USABLE_DEVICE_PRESET_CATALOG,
    expandCompatibleLanguages,
    resolveCountryGeoProfile,
    resolveDeterministicDeviceProfile
} from '../fingerprint/src/camoufox/device-presets.js';
import {
    buildCoherentLaunchSpec,
    buildSpoofedGeolocationProviderPrefs,
    resolveDefaultCanvasNoise
} from '../fingerprint/src/camoufox/launch-profile-builder.js';
import {
    COUNTRY_METRO_COORDINATES_CATALOG,
    buildZiniaoWebRtcSecurityInitScript,
    isLocalOrPrivateTarget,
    resolveGeoCoordinatesWithDeterministicJitter
} from '../fingerprint/src/camoufox/ziniao-security.js';
import {
    CAMOUFOX_COHERENCE_CONSTANTS,
    collectBrowserFingerprint,
    evaluatePlatformCoherence
} from '../fingerprint/src/camoufox/coherence-auditor.js';
import { buildBrowserEnvironment } from '../fingerprint/src/camoufox/traffic-recorder.js';
import client from '../fingerprint/src/camoufox/client.js';

test.after(async () => {
    try {
        await client.stopAllActiveProfiles('swarm-core-repro-cleanup');
    } catch {}
    try {
        await client.closeSharedBrowser();
    } catch {}
    try {
        client.setCamoufoxModule(null);
    } catch {}
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {}
});

test('(a)#1: resolveCountryGeoProfile("MO") resolves Macau (Asia/Macau, zh-MO) and metro coordinates instead of falling back to en-US', () => {
    assert.ok(COUNTRY_GEO_PROFILE_CATALOG.MO, 'COUNTRY_GEO_PROFILE_CATALOG must contain MO');
    assert.ok(COUNTRY_METRO_COORDINATES_CATALOG.MO, 'COUNTRY_METRO_COORDINATES_CATALOG must contain MO');

    const mo = resolveCountryGeoProfile('MO');
    assert.equal(mo.country, 'MO');
    assert.equal(mo.timeZone, 'Asia/Macau');
    assert.equal(mo.primaryLang, 'zh-MO');
    assert.equal(mo.languages[0], 'zh-MO');
    assert.ok(mo.languages.includes('zh-HK'), `Expected zh-HK fallback in MO languages: ${JSON.stringify(mo.languages)}`);
    assert.ok(mo.languages.includes('zh-TW'), `Expected zh-TW fallback in MO languages: ${JSON.stringify(mo.languages)}`);
    assert.ok(mo.acceptLanguage.startsWith('zh-MO,'), `Expected Accept-Language starting with zh-MO, got ${mo.acceptLanguage}`);

    const moWithPreferredTz = resolveCountryGeoProfile('MO', 'Asia/Macau');
    assert.equal(moWithPreferredTz.timeZone, 'Asia/Macau');
    assert.equal(moWithPreferredTz.primaryLang, 'zh-MO');

    const expandedMo = expandCompatibleLanguages('zh-MO');
    assert.equal(expandedMo[0], 'zh-MO');
    assert.ok(expandedMo.includes('zh-HK'));

    const coords = resolveGeoCoordinatesWithDeterministicJitter('profile-mo-1', 'MO');
    assert.equal(coords.country, 'MO');
    assert.equal(coords.city, 'Macau');
    assert.ok(Math.abs(coords.latitude - 22.1987) < 0.1, `Unexpected MO latitude: ${coords.latitude}`);
    assert.ok(Math.abs(coords.longitude - 113.5439) < 0.1, `Unexpected MO longitude: ${coords.longitude}`);
});

test('(a)#4: same-host Apple Silicon resolveDefaultCanvasNoise() defaults to true across distinct profiles while honoring explicit opt-out', () => {
    const decisionM4ToM1 = resolveDefaultCanvasNoise({
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M4 Max',
        headless: false,
        cloudMode: false,
        webglDonor: ['Apple', 'Apple M1, or similar']
    });
    assert.equal(
        decisionM4ToM1,
        true,
        'Same-host Apple Silicon must enable deterministic CanvasRandomization by default to prevent cross-profile Canvas 2D hash linkability'
    );

    const decisionM5ToM5 = resolveDefaultCanvasNoise({
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M5 Pro',
        headless: false,
        cloudMode: false,
        webglDonor: ['Apple', 'Apple M1, or similar']
    });
    assert.equal(decisionM5ToM5, true);

    // Explicit opt-out ('real' / false) must remain respected
    assert.equal(
        resolveDefaultCanvasNoise({
            targetOs: 'macos',
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M5 Pro',
            headless: false,
            cloudMode: false,
            webglDonor: ['Apple', 'Apple M1, or similar'],
            explicitCanvasMode: 'real'
        }),
        false
    );
    assert.equal(
        resolveDefaultCanvasNoise({
            targetOs: 'macos',
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M5 Pro',
            headless: false,
            cloudMode: false,
            webglDonor: ['Apple', 'Apple M1, or similar'],
            explicitCanvasMode: false
        }),
        false
    );

    const m2Preset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp14-m2-pro-10c-16g');
    const m4Preset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp16-m4-max-16c-128g');
    assert.ok(m2Preset && m4Preset);
    for (const preset of [m2Preset, m4Preset]) {
        const spec = buildCoherentLaunchSpec({
            preset,
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M5 Pro',
            headless: false,
            cloudMode: false
        });
        assert.equal(spec.canvas_noise, true, `${preset.presetId}: expected canvas_noise=true by default on Apple Silicon`);
        assert.equal(spec.firefox_user_prefs['privacy.fingerprintingProtection'], true);
        assert.equal(
            spec.firefox_user_prefs['privacy.fingerprintingProtection.overrides'],
            '-AllTargets,+CanvasRandomization'
        );
    }
});

test('(a)#5: buildSpoofedGeolocationProviderPrefs(null) pins inert data:application/json,{} and client.js suppresses LeakWarning for 127.0.0.1 loopback proxy', async (t) => {
    const nullPrefs = buildSpoofedGeolocationProviderPrefs(null);
    assert.equal(nullPrefs['geo.enabled'], true);
    assert.equal(nullPrefs['geo.provider.use_corelocation'], false);
    assert.equal(nullPrefs['geo.provider.ms-windows-location'], false);
    assert.equal(nullPrefs['geo.provider.use_gpsd'], false);
    assert.equal(nullPrefs['geo.provider.use_geoclue'], false);
    assert.equal(
        nullPrefs['geo.provider.network.url'],
        'data:application/json,{}',
        'Null coords must pin geo.provider.network.url to inert data:application/json,{} so Firefox never falls back to default network geo'
    );

    // Verify client.js startProfile with 127.0.0.1 loopback proxy, geoip=false, and null geolocation
    // suppresses Camoufox LeakWarning("proxy_without_geoip") AND pins geo.provider.network.url
    const warningsMod = await import('camoufox/dist/warnings.js');
    const emittedWarnings = [];
    const onWarning = (w) => emittedWarnings.push({ name: w.name, message: w.message });
    process.on('warning', onWarning);

    const launches = [];
    const makePage = () => ({ isClosed: () => false, close: async () => {}, goto: async () => null });
    const makeContext = () => {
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
    client.setCamoufoxModule({
        AsyncCamoufox: async (launchOpts) => {
            launches.push(structuredClone(launchOpts));
            // Simulate camoufox/dist/utils.js:1584-1591 emitting LeakWarning for 127.0.0.1 proxy without geolocation:* config
            const hasGeoDomain = Object.keys(launchOpts.config || {}).some((k) => k.startsWith('geolocation:'));
            if (launchOpts.proxy && !String(launchOpts.proxy.server || '').includes('localhost') && !hasGeoDomain) {
                warningsMod.warn(
                    'When using a proxy, it is heavily recommended that you pass `geoip=True`.',
                    'LeakWarning'
                );
            }
            let connected = true;
            const disconnectListeners = [];
            return {
                isConnected: () => connected,
                newContext: async () => makeContext(),
                contexts: () => [],
                on: (ev, fn) => {
                    if (ev === 'disconnected') disconnectListeners.push(fn);
                },
                close: async () => {
                    connected = false;
                    for (const fn of disconnectListeners) fn();
                }
            };
        }
    });

    t.after(async () => {
        process.off('warning', onWarning);
        await client.stopAllActiveProfiles('repro-a5-cleanup');
        client.setCamoufoxModule(null);
    });

    // Case 1: ad-hoc startProfile with 127.0.0.1 loopback proxy, geoip=false, and null geolocation/resolvedGeolocation
    await client.startProfile('repro-loopback-null-geo', {
        os: 'linux',
        profilesDir: isolatedProfilesDir,
        useSharedBrowser: false,
        headless: true,
        geoip: false,
        geolocation: null,
        resolvedGeolocation: null,
        recordTraffic: false,
        proxy: 'socks5://127.0.0.1:18083'
    });
    const launchedNullGeo = launches[launches.length - 1];
    assert.equal(
        launchedNullGeo.firefox_user_prefs?.['geo.provider.network.url'],
        'data:application/json,{}',
        'Dedicated startProfile with null geolocation must pin geo.provider.network.url'
    );
    await client.stopProfile('repro-loopback-null-geo', { profilesDir: isolatedProfilesDir });

    // Case 2: caller explicitly passes geo.enabled=false on 127.0.0.1 loopback proxy
    await client.startProfile('repro-loopback-geo-disabled', {
        os: 'linux',
        profilesDir: isolatedProfilesDir,
        useSharedBrowser: false,
        headless: true,
        geoip: false,
        recordTraffic: false,
        proxy: 'socks5://127.0.0.1:18083',
        firefox_user_prefs: {
            'geo.enabled': false,
            'geo.provider.network.url': ''
        }
    });
    await client.stopProfile('repro-loopback-geo-disabled', { profilesDir: isolatedProfilesDir });

    // Allow any pending warning event-loop tick to settle
    await new Promise((r) => setImmediate(r));
    const leakWarnings = emittedWarnings.filter(
        (w) => w.name === 'LeakWarning' && w.message.includes('geoip=True')
    );
    assert.equal(
        leakWarnings.length,
        0,
        `Expected 0 proxy_without_geoip LeakWarnings for 127.0.0.1 loopback proxy with pinned geo, got: ${JSON.stringify(leakWarnings)}`
    );
});

test('(a)#8: ziniao-security.js blocks IPv4 multicast 224.0.0.0/4 and reserved 240.0.0.0/4 in both URL target check and WebRTC ICE init script', () => {
    const blockedHosts = [
        { host: '224.32.32.162', expectedScope: 'multicast' },
        { host: '224.0.0.1', expectedScope: 'multicast' },
        { host: '239.255.255.250', expectedScope: 'multicast' },
        { host: '240.0.0.1', expectedScope: 'reserved' },
        { host: '255.255.255.255', expectedScope: 'reserved' },
        { host: 'http://224.32.32.162:443/probe', expectedScope: 'multicast' },
        { host: 'http://[::ffff:224.32.32.162]:80/', expectedScope: 'multicast' },
        { host: 'http://[::ffff:240.0.0.1]:80/', expectedScope: 'reserved' }
    ];
    for (const tc of blockedHosts) {
        const res = isLocalOrPrivateTarget(tc.host);
        assert.equal(
            res.isLocalOrPrivate,
            true,
            `Expected isLocalOrPrivateTarget(${JSON.stringify(tc.host)}) to block, got ${JSON.stringify(res)}`
        );
        assert.equal(res.scope, tc.expectedScope, `Unexpected scope for ${tc.host}`);
    }

    // Public IPs adjacent to 224.0.0.0/4 must stay allowed
    assert.equal(isLocalOrPrivateTarget('223.255.255.254').isLocalOrPrivate, false);
    assert.equal(isLocalOrPrivateTarget('8.8.8.8').isLocalOrPrivate, false);

    // Execute buildZiniaoWebRtcSecurityInitScript inside node:vm and verify RTCPeerConnection filters multicast/reserved ICE servers
    const initScript = buildZiniaoWebRtcSecurityInitScript({ enabled: true });
    let capturedConfig = null;
    class FakeRTCPeerConnection {
        constructor(config) {
            capturedConfig = config;
        }
        setConfiguration(config) {
            capturedConfig = config;
        }
    }
    const sandbox = {
        URL,
        RTCPeerConnection: FakeRTCPeerConnection,
        location: { hostname: 'example.com', port: '', protocol: 'https:' }
    };
    sandbox.window = sandbox;
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vm.runInContext(initScript, ctx);
    vm.runInContext(
        `new RTCPeerConnection({
            iceServers: [
                { urls: ['stun:224.32.32.162:3478', 'stun:240.0.0.1:3478', 'stun:255.255.255.255:3478', 'stun:[::ffff:224.32.32.162]:3478', 'stun:8.8.8.8:3478'] }
            ]
        })`,
        ctx
    );
    assert.ok(capturedConfig && Array.isArray(capturedConfig.iceServers), 'Expected captured RTCPeerConnection config');
    const keptUrls = Array.from(
        capturedConfig.iceServers.flatMap((s) => (Array.isArray(s.urls) ? [...s.urls] : [s.urls]))
    );
    assert.deepEqual(keptUrls, ['stun:8.8.8.8:3478'], `Expected multicast/reserved STUN URLs stripped, got ${JSON.stringify(keptUrls)}`);
});

test('(c)#1: coherence-auditor.js flags __CAMERA_KERNEL__, __CAMERA_GESTURE__, __CAMERA_INJECT, and __camoufoxPullCameraFrame__ in both collector and evaluator', async () => {
    const cameraLeaks = [
        '__CAMERA_KERNEL__',
        '__CAMERA_GESTURE__',
        '__CAMERA_INJECT',
        '__CAMERA_INJECTED__',
        '__camoufoxPullCameraFrame__'
    ];

    // 1. Evaluator Check 8 (automation-globals-absence)
    const baseProfile = resolveDeterministicDeviceProfile('repro-cam-audit-1', {
        os: 'macos',
        presetId: 'mac-mbp14-m3-pro-12c-18g',
        language: 'en-US',
        timeZone: 'America/New_York'
    });
    for (const leakedGlobal of cameraLeaks) {
        const tel = structuredClone(baseProfile.telemetry);
        tel.automationGlobals = [leakedGlobal];
        const report = evaluatePlatformCoherence(tel, { expectedOs: 'macos' });
        const check8 = report.checks.find((c) => c.name === 'automation-globals-absence');
        assert.ok(check8, 'Expected automation-globals-absence check');
        assert.equal(
            check8.passed,
            false,
            `Expected automation-globals-absence to FAIL when ${leakedGlobal} is present, got details="${check8.details}"`
        );
        assert.ok(
            check8.details.includes(leakedGlobal),
            `Expected failure details to name ${leakedGlobal}, got "${check8.details}"`
        );
    }

    assert.ok(
        CAMOUFOX_COHERENCE_CONSTANTS.forbiddenAutomationGlobals.includes('__CAMERA_KERNEL__'),
        'forbiddenAutomationGlobals should include __CAMERA_KERNEL__'
    );
    assert.ok(
        CAMOUFOX_COHERENCE_CONSTANTS.forbiddenAutomationGlobals.includes('__CAMERA_GESTURE__'),
        'forbiddenAutomationGlobals should include __CAMERA_GESTURE__'
    );
    assert.ok(
        CAMOUFOX_COHERENCE_CONSTANTS.forbiddenAutomationGlobals.includes('__camoufoxPullCameraFrame__'),
        'forbiddenAutomationGlobals should include __camoufoxPullCameraFrame__'
    );

    // 2. Collector inside collectBrowserFingerprint VM realm must actually discover window.__CAMERA_* globals
    const mockPage = {
        async evaluate(fn, ...args) {
            const sandbox = {
                console,
                setTimeout,
                clearTimeout,
                Promise,
                Math,
                Date,
                Intl,
                JSON,
                navigator: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0', languages: ['en-US'], language: 'en-US' },
                screen: { width: 1512, height: 982, availWidth: 1512, availHeight: 906, colorDepth: 30, pixelDepth: 30 },
                document: { createElement: () => ({ style: {}, remove() {} }), body: null, documentElement: null },
                __CAMERA_KERNEL__: { ok: true },
                __CAMERA_GESTURE__: () => true,
                __CAMERA_INJECT: true,
                __camoufoxPullCameraFrame__: () => null
            };
            sandbox.window = sandbox;
            sandbox.self = sandbox;
            const ctx = vm.createContext(sandbox);
            const compiled = vm.runInContext(`(${fn.toString()})`, ctx);
            return await compiled(...args);
        }
    };
    const collected = await collectBrowserFingerprint(mockPage);
    for (const leakedGlobal of ['__CAMERA_KERNEL__', '__CAMERA_GESTURE__', '__CAMERA_INJECT', '__camoufoxPullCameraFrame__']) {
        assert.ok(
            collected.automationGlobals.includes(leakedGlobal),
            `collectBrowserFingerprint must detect window.${leakedGlobal}, got ${JSON.stringify(collected.automationGlobals)}`
        );
    }
});

test('(c)#2: buildCoherentLaunchSpec() blocks WebGPU when local Apple Silicon host gen/tier mismatches donor Apple Silicon preset (even with canvas_noise=false)', () => {
    const m1AirPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mba13-m1-8c-16g');
    const m2ProPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp14-m2-pro-10c-16g');
    const m5BasePreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp14-m5-10c-24g');
    const m5ProPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp16-m5-pro-18c-64g');
    assert.ok(m1AirPreset && m2ProPreset && m5BasePreset && m5ProPreset);

    // M4 Max host spoofing M1 Air with explicit canvas_noise: false MUST still block WebGPU
    const m4HostM1Spec = buildCoherentLaunchSpec({
        preset: m1AirPreset,
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M4 Max',
        headless: false,
        cloudMode: false,
        canvas_noise: false
    });
    assert.equal(m4HostM1Spec.firefox_user_prefs['dom.webgpu.enabled'], false, 'M4 Max host spoofing M1 must disable dom.webgpu.enabled');
    assert.equal(m4HostM1Spec.firefox_user_prefs['gfx.blacklist.webgpu'], 4, 'M4 Max host spoofing M1 must set gfx.blacklist.webgpu=4');

    // M5 Pro host spoofing M2 Pro with explicit canvas_noise: false MUST block WebGPU
    const m5HostM2Spec = buildCoherentLaunchSpec({
        preset: m2ProPreset,
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M5 Pro',
        headless: false,
        cloudMode: false,
        canvas_noise: false
    });
    assert.equal(m5HostM2Spec.firefox_user_prefs['dom.webgpu.enabled'], false);
    assert.equal(m5HostM2Spec.firefox_user_prefs['gfx.blacklist.webgpu'], 4);

    // M5 Pro host spoofing M5 base (same gen 5, mismatched tier pro vs base) MUST block WebGPU
    const m5ProHostM5BaseSpec = buildCoherentLaunchSpec({
        preset: m5BasePreset,
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M5 Pro',
        headless: false,
        cloudMode: false,
        canvas_noise: false
    });
    assert.equal(m5ProHostM5BaseSpec.firefox_user_prefs['dom.webgpu.enabled'], false);
    assert.equal(m5ProHostM5BaseSpec.firefox_user_prefs['gfx.blacklist.webgpu'], 4);

    // M5 Pro host spoofing exact M5 Pro SKU with explicit canvas_noise: false MAY keep WebGPU unblocked
    const exactMatchSpec = buildCoherentLaunchSpec({
        preset: m5ProPreset,
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M5 Pro',
        headless: false,
        cloudMode: false,
        canvas_noise: false
    });
    assert.notEqual(exactMatchSpec.firefox_user_prefs['dom.webgpu.enabled'], false);
    assert.notEqual(exactMatchSpec.firefox_user_prefs['gfx.blacklist.webgpu'], 4);
});

test('(c)#3: buildBrowserEnvironment() preserves FONTCONFIG_FILE/FONTCONFIG_PATH and strips host LANGUAGE/LC_TIME/LC_NUMERIC', () => {
    const hostDefaults = {
        PATH: '/usr/local/bin:/usr/bin',
        HOME: '/home/host',
        TZ: 'Asia/Shanghai',
        LANG: 'zh_CN.UTF-8',
        LANGUAGE: 'zh_CN:zh',
        LC_ALL: 'zh_CN.UTF-8',
        LC_CTYPE: 'zh_CN.UTF-8',
        LC_TIME: 'zh_CN.UTF-8',
        LC_NUMERIC: 'de_DE.UTF-8',
        LC_MONETARY: 'zh_CN.UTF-8',
        LC_COLLATE: 'zh_CN.UTF-8',
        LC_MESSAGES: 'zh_CN.UTF-8'
    };

    // Case 1: Farm-style explicit FONTCONFIG_FILE/FONTCONFIG_PATH with host defaults
    const farmEnv = buildBrowserEnvironment(
        {
            FONTCONFIG_FILE: '/tmp/profile-win-fonts.conf',
            FONTCONFIG_PATH: '/tmp/profile-win-fontconfig'
        },
        hostDefaults
    );
    assert.equal(farmEnv.FONTCONFIG_FILE, '/tmp/profile-win-fonts.conf');
    assert.equal(farmEnv.FONTCONFIG_PATH, '/tmp/profile-win-fontconfig');
    assert.equal(farmEnv.PATH, '/usr/local/bin:/usr/bin');
    for (const leakedKey of ['LANGUAGE', 'LC_TIME', 'LC_NUMERIC', 'LC_MONETARY', 'LC_COLLATE', 'LC_MESSAGES', 'TZ', 'LANG', 'LC_ALL', 'LC_CTYPE']) {
        assert.equal(
            Object.hasOwn(farmEnv, leakedKey),
            false,
            `Host default ${leakedKey} must NOT leak into browser env when unset by profile`
        );
    }

    // Case 2: Vault-style env spreading process.env + setting profile TZ/LANG/LC_ALL/LC_CTYPE/FONTCONFIG_*
    const vaultEnv = buildBrowserEnvironment(
        {
            ...hostDefaults,
            TZ: 'Asia/Tokyo',
            LANG: 'ja_JP.UTF-8',
            LC_ALL: 'ja_JP.UTF-8',
            LC_CTYPE: 'ja_JP.UTF-8',
            FONTCONFIG_FILE: '/tmp/vault-fonts.conf',
            FONTCONFIG_PATH: '/tmp/vault-fc'
        },
        hostDefaults
    );
    assert.equal(vaultEnv.FONTCONFIG_FILE, '/tmp/vault-fonts.conf');
    assert.equal(vaultEnv.FONTCONFIG_PATH, '/tmp/vault-fc');
    assert.equal(vaultEnv.TZ, 'Asia/Tokyo');
    assert.equal(vaultEnv.LANG, 'ja_JP.UTF-8');
    assert.equal(vaultEnv.LC_ALL, 'ja_JP.UTF-8');
    assert.equal(vaultEnv.LC_CTYPE, 'ja_JP.UTF-8');
    for (const leakedKey of ['LANGUAGE', 'LC_TIME', 'LC_NUMERIC', 'LC_MONETARY', 'LC_COLLATE', 'LC_MESSAGES']) {
        assert.equal(
            Object.hasOwn(vaultEnv, leakedKey),
            false,
            `Host ${leakedKey} must be stripped even when caller spreads process.env`
        );
    }
});
