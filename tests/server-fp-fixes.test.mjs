import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';

const tmpStateDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-server-fp-fixes-')));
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

const { getStateDirectory, getDefaultProfilesDirectory } = await import('../src/utils/state-paths.js');
const resolvedStateDir = fs.realpathSync(getStateDirectory());
const resolvedStorageDir = fs.realpathSync(getDefaultProfilesDirectory());
const resolvedProfilesDir = fs.realpathSync(
    getDefaultProfilesDirectory({ ...process.env, CAMOUFOX_STORAGE_DIR: '' })
);
const assertInsideTmpRoot = (label, targetPath) => {
    const rel = path.relative(tmpStateDir, targetPath);
    assert.ok(
        rel && !rel.startsWith('..') && !path.isAbsolute(rel),
        `${label} (${targetPath}) must stay strictly inside isolated tmpStateDir (${tmpStateDir})`
    );
};
assertInsideTmpRoot('resolvedStateDir', resolvedStateDir);
assertInsideTmpRoot('resolvedStorageDir', resolvedStorageDir);
assertInsideTmpRoot('resolvedProfilesDir', resolvedProfilesDir);

const serverMod = await import('../desktop/server.mjs');
const {
    attachStandardStudioContextHooks,
    resolveEffectiveNetworkConfigForProxy,
    __serverTestHooks: hooks
} = serverMod;

const serverSource = fs.readFileSync(new URL('../desktop/server.mjs', import.meta.url), 'utf8');

test.after(() => {
    try {
        hooks.flushPendingStateSync();
    } catch {}
    try {
        fs.rmSync(tmpStateDir, { recursive: true, force: true });
    } catch {}
});

test('P0 #1: proxied sessions force localhost through proxy and disable pwContext.route by default; direct sessions keep route guard active', async () => {
    // Proxied profiles have transport-layer loopback/RFC1918 blocking in proxy-relay/netd,
    // so pwContext.route is disabled by default to preserve Firefox HTTP caching.
    assert.equal(hooks.resolveRouteInterceptionEnabled({ blocklists: [], qrHelperEnabled: false, hasProxyRelay: true }), false);
    assert.equal(hooks.resolveRouteInterceptionEnabled({ blocklists: ['tracker.example'], qrHelperEnabled: false, hasProxyRelay: true }), true);
    assert.equal(hooks.resolveRouteInterceptionEnabled({ blocklists: [], qrHelperEnabled: true, hasProxyRelay: true }), true);
    assert.equal(
        hooks.resolveRouteInterceptionEnabled({
            blocklists: [],
            qrHelperEnabled: false,
            hasProxyRelay: true,
            envCfgValues: { CAMOUFOX_ROUTE_INTERCEPTION: 'true' }
        }),
        true
    );
    // Direct (no-proxy) profiles have NO transport-layer relay, so route guard MUST stay enabled by default!
    assert.equal(hooks.resolveRouteInterceptionEnabled({ blocklists: [], qrHelperEnabled: false, hasProxyRelay: false }), true);
    assert.equal(hooks.resolveRouteInterceptionEnabled({ blocklists: [], qrHelperEnabled: false }), true);

    // Proxied prefs force localhost / 127.0.0.0/8 / [::1] through local proxy relay instead of bypassing via no_proxies_on
    const proxyPrefs = hooks.buildProxyPrefsObject({ kind: 'socks5', host: '127.0.0.1', port: 1080 }, { ipv4Only: true });
    assert.equal(proxyPrefs['network.proxy.no_proxies_on'], '');
    assert.equal(proxyPrefs['network.proxy.allow_hijacking_localhost'], true);

    let routeCalls = 0;
    const mockContext = {
        pages: () => [],
        on: () => {},
        route: async () => { routeCalls += 1; }
    };
    const res = await attachStandardStudioContextHooks(mockContext, {
        profileId: 'cache-test',
        enableRouteInterception: false
    });
    assert.equal(routeCalls, 0, 'Must not register pwContext.route when enableRouteInterception is false');
    assert.equal(res.routeInterceptionEnabled, false);
});

test('Studio allows virtual display modes only for CAMOUFOX_HEADLESS', () => {
    const normalize = (value) => hooks.normalizeEditableEnvValue('CAMOUFOX_HEADLESS', value);
    assert.equal(normalize(''), '');
    assert.equal(normalize(' No '), 'false');
    assert.equal(normalize('1'), 'true');
    assert.equal(normalize(' VIRTUAL '), 'virtual');
    assert.equal(normalize('virtual-gpu'), 'virtual-gpu');
    assert.throws(() => normalize('typo'), /CAMOUFOX_HEADLESS/);
    assert.throws(() => hooks.normalizeEditableEnvValue('CAMOUFOX_RECORD_HAR', 'virtual'), /CAMOUFOX_RECORD_HAR/);
});

test('Studio reserves window space on virtual displays and keeps probes separate', async () => {
    const preset = hooks.findPreset('mac-mba13-m1-8c-16g');
    const profile = { id: 'display-modes', persona_id: preset.presetId, fp_seed: 12345 };
    const geoLocale = hooks.resolveProfileGeoAndLocale(profile, preset, null);
    const build = (headless) => hooks.buildCamoufoxLaunchBundle({
        profile, preset, geoLocale, headless, cloudMode: false,
        proxy: null, relay: null, executablePath: '/nonexistent/firefox',
        browserMajor: '159', browserKind: 'firefox', homepageUrl: 'about:blank'
    });
    const desktop = await build(false);
    const probe = await build(true);
    assert.equal(probe.firefoxUserPrefs['browser.startup.homepage'], undefined);
    for (const mode of ['virtual', 'virtual-gpu']) {
        const bundle = await build(mode);
        const { screen, window } = bundle.geometry;
        assert.equal(window.outerHeight, desktop.geometry.window.outerHeight);
        assert.ok(window.outerHeight <= screen.availHeight - 48);
        assert.equal(bundle.firefoxUserPrefs['browser.startup.homepage'], 'about:blank');
        assert.equal(bundle.firefoxUserPrefs['places.history.enabled'], true);
        assert.equal(bundle.firefoxUserPrefs['browser.formfill.enable'], true);
    }
});

test('P0 #2 & #3 & #9 & #17 & #18: Firefox user prefs omit fake streams, non-stock WebIDL/speculative disables, and set Windows scrollbars on macOS', async () => {
    const winPreset = hooks.findPreset('win-dell-xps16-9640-rtx4070-32g');
    const profile = { id: 'pref-check-win', name: 'WinPref', persona_id: winPreset.presetId, fp_seed: 12345 };
    const geoLocale = hooks.resolveProfileGeoAndLocale(profile, winPreset, null);
    const bundle = await hooks.buildCamoufoxLaunchBundle({
        profile,
        preset: winPreset,
        proxy: null,
        relay: null,
        executablePath: '/nonexistent/firefox',
        browserMajor: '159',
        browserKind: 'firefox',
        geoLocale,
        headless: true
    });
    const prefs = bundle.firefoxUserPrefs;

    // P0 #3: media.navigator.streams.fake must not be forced true
    assert.notEqual(prefs['media.navigator.streams.fake'], true);
    // P0 #9: stock Firefox 159 WebIDL surfaces must not be half-disabled
    assert.equal('dom.gamepad.enabled' in prefs, false);
    assert.equal('device.sensors.enabled' in prefs, false);
    assert.equal('dom.webmidi.enabled' in prefs, false);
    // P1 #17: speculative loading prefs must not be forced off
    assert.equal('network.prefetch-next' in prefs, false);
    assert.equal('network.http.speculative-parallel-limit' in prefs, false);
    // P1 #18 / P1-9: Win11 presets must NOT force Win10 classic scrollbars on macOS
    // (Camoufox matches Win11 overlay scrollbars to Win11 marker fonts consistently across hosts)
    assert.notEqual(prefs['ui.useOverlayScrollbars'], 0);
    assert.notEqual(prefs['widget.non-native-theme.scrollbar.style'], 4);
    assert.equal('dom.push.enabled' in prefs, false, 'Must not strip window.PushManager via dom.push.enabled=false');
    assert.notEqual(prefs['network.http.referer.XOriginTrimmingPolicy'], 2, 'Must preserve stock Firefox XOriginTrimmingPolicy');

    // P0 #2: Playwright context launch guards geolocation behind permissions.default.geo !== 0
    assert.ok(serverSource.includes('const shouldPassPlaywrightGeo = geoPermissionPref !== 0;'));
    assert.ok(serverSource.includes('...(shouldPassPlaywrightGeo ? { geolocation: geoLocale.geolocation } : {})'));
    assert.ok(serverSource.includes('const shouldPassProbeGeo = probeGeoPermPref !== 0;'));
});

test('P0 #4 / P0-NEW-4: Option A canvas_noise defaults to true for cross-OS/headless/cloudMode and false only for headed same-OS compatible GPU', () => {
    assert.ok(
        serverSource.includes('resolveStudioCanvasNoise('),
        'server.mjs must compute canvas_noise via resolveStudioCanvasNoise (Option A)'
    );
    assert.ok(
        serverSource.includes("process.env.CAMOUFOX_CANVAS_NOISE === 'true'"),
        'CAMOUFOX_CANVAS_NOISE=true must remain explicit opt-in'
    );
});

test('P0 #5: extraUrls tab restore keeps single window via local start.html anchor without legacy data-open-tab DOM anchors', () => {
    assert.equal(serverSource.includes("setAttribute('data-open-tab'"), false, 'Must not inject legacy data-open-tab DOM anchors into startTab');
    assert.equal(serverSource.includes('a[data-open-tab="1"]'), false, 'Must not query/click legacy data-open-tab anchors in startTab');
    const launchFn = serverSource.slice(
        serverSource.indexOf('async function launchLocalBrowserWindowImpl'),
        serverSource.indexOf('async function stopLocalBrowserWindow')
    );
    assert.ok(
        launchFn.includes('const restoredPage = await pwContext.newPage();') ||
        launchFn.includes("document.getElementById('cfx-restore-tab-anchor')")
    );
});

test('P0 #6: SMS_CAPTURE_INIT_SCRIPT preserves non-sms navigation and helper RPCs reset setExtraHTTPHeaders in finally', () => {
    const script = hooks.SMS_CAPTURE_INIT_SCRIPT;
    assert.ok(script.includes('return realOpen.apply(this, arguments);'), 'window.open must delegate non-sms URLs');
    assert.ok(script.includes('return realAssign.apply(this, arguments);'), 'Location.prototype.assign must delegate non-sms URLs');
    assert.ok(script.includes('return realReplace.apply(this, arguments);'), 'Location.prototype.replace must delegate non-sms URLs');

    // Interactive helper RPCs reset headers in finally and isolate temporary flows
    const uaProbeBlock = serverSource.slice(
        serverSource.indexOf("case 'profile.uaProbe':"),
        serverSource.indexOf("case 'profile.pageAction':")
    );
    assert.ok(uaProbeBlock.includes('target.pwContext.newPage()'));
    assert.ok(uaProbeBlock.includes('setExtraHTTPHeaders?.({})'));

    const pageActionBlock = serverSource.slice(
        serverSource.indexOf("case 'profile.pageAction':"),
        serverSource.indexOf("case 'profile.verifyAccount':")
    );
    assert.ok(pageActionBlock.includes('finally {') && pageActionBlock.includes('setExtraHTTPHeaders?.({})'));

    const deviceVerifyBlock = serverSource.slice(
        serverSource.indexOf("case 'profile.openDeviceVerifySms':"),
        serverSource.indexOf("case 'edge.status':")
    );
    assert.ok(deviceVerifyBlock.includes('target.pwContext.newPage()'));
    assert.ok(deviceVerifyBlock.includes('setExtraHTTPHeaders?.({})'));
    assert.ok(deviceVerifyBlock.includes('page.close?.()'));

    // MAJOR 1: named removable framenavigated listeners for Fallback 1 and dedicatedConsentPage
    const downgradeBlock = serverSource.slice(
        serverSource.indexOf('async function downgradeGoogleQrForProfile'),
        serverSource.indexOf('export async function attachStandardStudioContextHooks')
    );
    assert.ok(downgradeBlock.includes("page.off?.('framenavigated', onIapFrameNav)"));
    assert.ok(downgradeBlock.includes("consentPageRef.off?.('framenavigated', onConsentFrameNav)"));
});

test('P0 #7: purgeLegacyAppGlobalExtensions removes stale app-global and distribution XPIs', () => {
    const fakeApp = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-app-xpi-'));
    try {
        const macOsDir = path.join(fakeApp, 'Camoufox.app', 'Contents', 'MacOS');
        const browserExtDir = path.join(fakeApp, 'Camoufox.app', 'Contents', 'Resources', 'browser', 'extensions');
        const distExtDir = path.join(fakeApp, 'Camoufox.app', 'Contents', 'Resources', 'distribution', 'extensions');
        fs.mkdirSync(macOsDir, { recursive: true });
        fs.mkdirSync(browserExtDir, { recursive: true });
        fs.mkdirSync(distExtDir, { recursive: true });
        const exePath = path.join(macOsDir, 'camoufox');
        const xpi1 = path.join(browserExtDir, 'google-qr-sms-helper@camoufox.local.xpi');
        const xpi2 = path.join(distExtDir, 'google-qr-sms-helper@camoufox.local.xpi');
        fs.writeFileSync(exePath, '');
        fs.writeFileSync(xpi1, 'stale');
        fs.writeFileSync(xpi2, 'stale');

        hooks.purgeLegacyAppGlobalExtensions(exePath);
        assert.equal(fs.existsSync(xpi1), false);
        assert.equal(fs.existsSync(xpi2), false);
    } finally {
        fs.rmSync(fakeApp, { recursive: true, force: true });
    }
    assert.ok(serverSource.includes('purgeLegacyAppGlobalExtensions(browser.executable);'));
});

test('P0 #10: protectedPorts contract (including dynamic getProtectedPorts), tightened isAllowedInteractiveLoopbackRequest, and fail-closed Playwright fallback', async () => {
    assert.ok(
        serverSource.includes("typeof relay?.getProtectedPorts === 'function'"),
        'internalProtectedPorts must consume relay.getProtectedPorts() dynamically when provided'
    );
    assert.ok(
        serverSource.includes('...(Array.isArray(dynamicRelayPorts) ? dynamicRelayPorts : [])'),
        'internalProtectedPorts must include relay.protectedPorts defensively'
    );
    assert.ok(
        serverSource.includes("code === 'playwright_launch_failed_closed'") ||
        serverSource.includes("'playwright_launch_failed_closed'"),
        'Proxied profiles must fail closed instead of direct spawn downgrade'
    );

    // Dynamic getProtectedPorts() picks up newly added late ports (e.g. H1 fallback tunnel port)
    const dynPorts = [41111];
    let capturedRouteHandler = null;
    const mockCtx = {
        pages: () => [],
        on: () => {},
        route: async (_pat, handler) => { capturedRouteHandler = handler; }
    };
    await attachStandardStudioContextHooks(mockCtx, {
        profileId: 'dyn-port-test',
        protectedPorts: [5274],
        getProtectedPorts: () => dynPorts,
        allowInteractiveLoopbackNavigation: true,
        enableRouteInterception: true
    });
    dynPorts.push(42222);
    let abortedReason = null;
    await capturedRouteHandler({
        request: () => ({
            url: () => 'http://127.0.0.1:42222/oauth2/callback?code=abc&state=xyz',
            method: () => 'GET',
            resourceType: () => 'document',
            isNavigationRequest: () => true,
            headers: () => ({ 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }),
            frame: () => ({ url: () => 'https://accounts.google.com/', page: () => null, parentFrame: () => null })
        }),
        abort: async (reason) => { abortedReason = reason; },
        continue: async () => {}
    });
    assert.equal(abortedReason, 'connectionrefused', 'Late dynamic protectedPort must be blocked even for OAuth callback shape');

    const makeNavReq = (url, headers = {}) => ({
        url: () => url,
        method: () => 'GET',
        resourceType: () => 'document',
        isNavigationRequest: () => true,
        headers: () => ({ 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', ...headers }),
        frame: () => ({ page: () => null, parentFrame: () => null })
    });

    // External click with Sec-Fetch-User: ?1 to arbitrary local daemon MUST be blocked
    assert.equal(
        hooks.isAllowedInteractiveLoopbackRequest(
            makeNavReq('http://127.0.0.1:8765/admin', { 'sec-fetch-user': '?1' }),
            'http://127.0.0.1:8765/admin',
            { initiatorUrl: 'https://evil.example/' }
        ),
        false
    );
    // Generic /login or ?token=1 without both OAuth path + OAuth query param MUST be blocked
    assert.equal(
        hooks.isAllowedInteractiveLoopbackRequest(
            makeNavReq('http://127.0.0.1:8765/login'),
            'http://127.0.0.1:8765/login',
            { initiatorUrl: 'https://evil.example/' }
        ),
        false
    );
    assert.equal(
        hooks.isAllowedInteractiveLoopbackRequest(
            makeNavReq('http://127.0.0.1:8765/api?token=1'),
            'http://127.0.0.1:8765/api?token=1',
            { initiatorUrl: 'https://evil.example/' }
        ),
        false
    );
    // Protected internal ports are always blocked even for OAuth callback shape
    assert.equal(
        hooks.isAllowedInteractiveLoopbackRequest(
            makeNavReq('http://127.0.0.1:43210/oauth/callback?code=abc&state=xyz'),
            'http://127.0.0.1:43210/oauth/callback?code=abc&state=xyz',
            { initiatorUrl: 'https://accounts.google.com/', protectedPorts: new Set([43210]) }
        ),
        false
    );
    // Genuine RFC 8252 OAuth callback on unprivileged non-protected port is allowed
    assert.equal(
        hooks.isAllowedInteractiveLoopbackRequest(
            makeNavReq('http://127.0.0.1:54321/oauth2/callback?code=abc&state=xyz'),
            'http://127.0.0.1:54321/oauth2/callback?code=abc&state=xyz',
            { initiatorUrl: 'https://accounts.google.com/' }
        ),
        true
    );
});

test('P1 #11: AudioContext:outputLatency is omitted cleanly without tautological condition', () => {
    assert.equal(
        serverSource.includes("parsedCfg['AudioContext:outputLatency'] ="),
        false,
        'Static AudioContext:outputLatency assignment must be removed so suspended AudioContext reports 0'
    );
    assert.equal(
        serverSource.includes('isNativeOsAudio || !isNativeOsAudio'),
        false,
        'Tautological isNativeOsAudio check must be removed'
    );
});

test('P1 #12: CAMOUFOX_PINNED_RELAY avoids leaking networkTask, respects blockUdp, evicts dead entries, and closes on shutdown', () => {
    const launchFn = serverSource.slice(
        serverSource.indexOf('async function launchLocalBrowserWindowImpl'),
        serverSource.indexOf('async function stopLocalBrowserWindow')
    );
    assert.ok(launchFn.includes('if (usePinnedRelayForProfile) {'));
    assert.ok(launchFn.includes('const shouldBlockUdp = normalizedNetCfg.udp_mode === \'block-udp\';'));
    assert.ok(launchFn.includes('startLocalProxyRelay(px, {'));
    assert.ok(launchFn.includes('blockUdp: shouldBlockUdp'));
    assert.ok(launchFn.includes('udpMode: normalizedNetCfg.udp_mode'));
    assert.ok(launchFn.includes('pinnedRelays.delete(profile.id);'));
    const shutdownFn = serverSource.slice(
        serverSource.indexOf('const closeAllBridgeResources = async'),
        serverSource.indexOf('const gracefulBridgeShutdown =')
    );
    assert.ok(shutdownFn.includes('const remainingPinned = [...pinnedRelays.entries()];'));
    assert.ok(shutdownFn.includes('pinnedRelays.clear();'));
});

test('P1 #13: purge_profile cleans launchBundleCache + pinnedRelays + runtime dirs and TMPDIR is isolated per profile', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-profile-tmp-'));
    try {
        const env = hooks.buildSanitizedDesktopBrowserEnv({}, {
            timezone: 'UTC',
            posixLocale: 'en_US.UTF-8',
            profileTmpDir: tmpDir
        });
        assert.equal(env.TMPDIR, tmpDir);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    const purgeId = `purge-test-${Date.now()}`;
    const state = hooks.loadState();
    state.trash.push({ id: purgeId, name: 'PurgeTarget', deleted_at: new Date().toISOString() });
    hooks.saveState(state);

    const fakeCacheKey = JSON.stringify(['v13', purgeId, '/bin/camoufox']);
    hooks.launchBundleCache.set(fakeCacheKey, { dummy: true });
    let pinnedClosed = false;
    hooks.pinnedRelays.set(purgeId, { close: async () => { pinnedClosed = true; } });

    const res = await hooks.handleRpc('purge_profile', { id: purgeId });
    assert.equal(res.ok, true);
    assert.equal(hooks.launchBundleCache.has(fakeCacheKey), false);
    assert.equal(hooks.pinnedRelays.has(purgeId), false);
    assert.equal(pinnedClosed, true);
    assert.ok(
        serverSource.includes("safePurgedId && safePurgedId !== '.'"),
        'purge_profile must reject "." to avoid deleting parent profiles cache dir'
    );
});

test('P1 #14: launchLocalBrowserWindow wires AbortController cancellation, bounded 40s launch timeout, and session.closeAsync on cancel', () => {
    const wrapperFn = serverSource.slice(
        serverSource.indexOf('async function launchLocalBrowserWindow('),
        serverSource.indexOf('async function launchLocalBrowserWindowImpl(')
    );
    assert.ok(wrapperFn.includes('new AbortController()'));
    assert.ok(wrapperFn.includes('abortController.abort()'));
    assert.ok(wrapperFn.includes('abortSignal: abortController.signal'));
    const implFn = serverSource.slice(
        serverSource.indexOf('async function launchLocalBrowserWindowImpl('),
        serverSource.indexOf('async function stopLocalBrowserWindow(')
    );
    assert.ok(implFn.includes('if (isLaunchCancelled())'));
    assert.ok(implFn.includes('timeout: 40_000'));
    assert.ok(implFn.includes("abortSignal.addEventListener('abort'"));
    const catchBlock = implFn.slice(implFn.indexOf('} catch (pwErr) {'), implFn.indexOf('if (requiresProxyIsolation)'));
    assert.ok(catchBlock.includes('await session.closeAsync('), 'Cancelled Playwright catch path must close session before rethrowing');
});

test('P1 #15 & #16 / P0-1: STUDIO_WIN_ARM_REMAPPED_PRESET_ID maps to Windows Lunar Lake, Qualcomm fails closed, and Apple Silicon aligns strictly with SDK cores (no 9 or 18)', () => {
    assert.equal(hooks.STUDIO_WIN_ARM_REMAPPED_PRESET_ID, 'win-lunar-lake-ultra7-258v-32g');
    const remapped = hooks.findPreset('win-snapdragon-x-elite-12c-32g');
    assert.equal(remapped.presetId, 'win-lunar-lake-ultra7-258v-32g');
    assert.equal(remapped.os, 'windows');
    assert.ok(
        serverSource.includes("'unsupported_windows_arm_gpu'"),
        'server.mjs must fail closed on unsupported Qualcomm/Adreno Windows ARM GPU overrides'
    );

    assert.equal(hooks.APPLE_SILICON_VALID_CORES.includes(9), false, '9 cores is invalid in Camoufox launcher-constants.json');
    assert.equal(hooks.APPLE_SILICON_VALID_CORES.includes(18), false, '18 cores is invalid in Camoufox launcher-constants.json');
    assert.deepEqual(
        [...hooks.APPLE_SILICON_VALID_CORES],
        [8, 10, 11, 12, 14, 16, 20, 24, 28, 32]
    );
    assert.ok(hooks.APPLE_SILICON_VALID_CORES.includes(hooks.clampAppleSiliconCores(9)));
    assert.ok(hooks.APPLE_SILICON_VALID_CORES.includes(hooks.clampAppleSiliconCores(18)));

    const m5Preset = hooks.findPreset('mac-mbp16-m5-pro-18c-64g');
    if (m5Preset && m5Preset.presetId === 'mac-mbp16-m5-pro-18c-64g') {
        const geo = hooks.resolveProfileGeoAndLocale({ id: 'm5-test', persona_id: m5Preset.presetId }, m5Preset, null);
        assert.equal(geo.effectiveCores, 16);
    }
});

test('P1 #19 / P1-NEW-7: speechSynthesis preserves macOS Samantha fallback, normalizes diacritics, and keeps 0 default voices on Windows/Linux', () => {
    // macOS km-KH fallback picks Samantha rather than index 0 ("Albert")
    const macVoices = [
        { name: 'Albert', lang: 'en-US', voiceUri: 'com.apple.speech.synthesis.voice.Albert', isDefault: false },
        { name: 'Amélie', lang: 'fr-CA', voiceUri: 'com.apple.voice.compact.fr-CA.Amelie', isDefault: false },
        { name: 'Mónica', lang: 'es-ES', voiceUri: 'com.apple.voice.compact.es-ES.Monica', isDefault: false },
        { name: 'Maged', lang: 'ar-SA', voiceUri: 'com.apple.voice.compact.ar-SA.Maged', isDefault: false },
        { name: 'Samantha', lang: 'en-US', voiceUri: 'com.apple.voice.compact.en-US.Samantha', isDefault: false }
    ];
    const kmResult = hooks.sanitizeMacOsSpeechVoices(macVoices, { primaryLang: 'km-KH' });
    const kmDefaults = kmResult.filter((v) => v.isDefault);
    assert.equal(kmDefaults.length, 1);
    assert.equal(kmDefaults[0].name, 'Samantha');

    const frCaResult = hooks.sanitizeMacOsSpeechVoices(macVoices, { primaryLang: 'fr-CA' });
    assert.equal(frCaResult.find((v) => v.isDefault)?.name, 'Amélie');

    const esEsResult = hooks.sanitizeMacOsSpeechVoices(macVoices, { primaryLang: 'es-ES' });
    assert.equal(esEsResult.find((v) => v.isDefault)?.name, 'Mónica');

    const arSaResult = hooks.sanitizeMacOsSpeechVoices(macVoices, { primaryLang: 'ar-SA' });
    assert.equal(arSaResult.find((v) => v.isDefault)?.name, 'Maged');

    // Stock Windows/Linux Firefox has 0 default voices (isDefault: false on all voices)
    const winVoices = [
        { name: 'Microsoft David', lang: 'en-US', voiceUri: 'urn:moz-tts:sapi:Microsoft David', isDefault: true },
        { name: 'Microsoft Zira', lang: 'en-US', voiceUri: 'urn:moz-tts:sapi:Microsoft Zira', isDefault: false }
    ];
    const winResult = hooks.ensureSingleDefaultSpeechVoice(winVoices, { primaryLang: 'en-US' });
    assert.equal(winResult.filter((v) => v.isDefault).length, 0);
    assert.equal(winResult[0].isDefault, false);

    assert.ok(serverSource.includes("preset.os === 'windows'"));
});

test('P1 #20 & #21: window clamping avoids host maxWidth, WebGPU checks host Apple Silicon generation, and POSIX locale falls back on macOS', () => {
    assert.ok(serverSource.includes('const realisticMaxW = Math.max(960, screenCons.maxWidth - 80);'));
    assert.ok(serverSource.includes('getHostAppleSiliconGeneration()'));
    assert.ok(serverSource.includes("const preservedRequestedLocale = cachedCore.builtPrefs?.['intl.locale.requested'];"));

    if (process.platform === 'darwin') {
        const kmPosix = hooks.toPosixUtf8Locale('km-KH', 'KH');
        assert.ok(
            kmPosix === 'en_US.UTF-8' || kmPosix === 'C.UTF-8' || fs.existsSync(path.join('/usr/share/locale', kmPosix)),
            `Expected installed macOS POSIX locale fallback for km-KH, got ${kmPosix}`
        );
    }
});

test('P1 #22: socks5h accepted in resolveEffectiveNetworkConfigForProxy and proxied profiles default disableIPv6=true', async () => {
    const proxyPrefs = hooks.buildProxyPrefsObject(
        { kind: 'socks5', host: '127.0.0.1', port: 1080 },
        { ipv4Only: true }
    );
    assert.equal(proxyPrefs['network.dns.disableIPv6'], true);
    assert.ok(serverSource.includes("(proxyKind === 'socks5' || proxyKind === 'socks5h')"));
    assert.ok(serverSource.includes('const ipv4OnlyProxy = Boolean(hasActiveProxy && !hasVerifiedExitIpv6);'));

    // Ensure resolveEffectiveNetworkConfigForProxy returns cleanly for socks5h when no IPv4 exit is verified
    const res = await resolveEffectiveNetworkConfigForProxy(
        { kind: 'socks5h', host: '127.0.0.1', port: 1 },
        { udp_mode: 'socks5-udp' }
    );
    assert.equal(res.udp_mode, 'socks5-udp');
});

test('P1 #24: handleSanitizedTelemetryRoute strips stale content-length when POST body mutates', async () => {
    let continuedOverrides = null;
    const rawBody = Buffer.from('f.req=%5B%22zh-CN%22%2C%22Asia%2FSeoul%22%5D', 'utf8');
    const mockReq = {
        method: () => 'POST',
        url: () => 'https://accounts.google.com/_/AccountsSignInUi/data/batchexecute?rpcids=test',
        headers: () => ({
            'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0',
            'content-type': 'application/x-www-form-urlencoded',
            'content-length': String(rawBody.length)
        }),
        postDataBuffer: () => rawBody
    };
    const mockRoute = {
        continue: async (overrides = {}) => { continuedOverrides = overrides; }
    };
    await hooks.handleSanitizedTelemetryRoute(mockRoute, mockReq, 'google-playlog', {
        profileId: 'cl-test',
        geoLocale: { primaryLang: 'en-US', languages: ['en-US', 'en'], timezone: 'America/New_York', country: 'US' },
        initiatorUrl: 'https://accounts.google.com/v3/signin/challenge/iap?idv_xdevice=1',
        allowGoogleUaSpoof: true
    });
    assert.ok(continuedOverrides, 'route.continue must be called');
    if (continuedOverrides.postData && continuedOverrides.headers) {
        assert.equal(
            'content-length' in continuedOverrides.headers,
            false,
            'Stale content-length must be deleted when POST body is mutated alongside header overrides'
        );
    }
    // Verify downgradeGoogleQrForProfile wires downgradedPages.add()
    assert.ok(serverSource.includes('session.downgradedPages?.add?.(page)'));
});

test('P2 #25 & #26: writeFirefoxUserJs omits global warn-external.sms=false, stalePrefRegex expanded, and bundleCoreCacheKey includes executablePath & overrides', () => {
    const tmpProf = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-userjs-'));
    try {
        hooks.writeFirefoxUserJs(tmpProf, { 'geo.enabled': true });
        const content = fs.readFileSync(path.join(tmpProf, 'user.js'), 'utf8');
        assert.equal(content.includes('network.protocol-handler.warn-external.sms'), false);
        assert.equal(content.includes('network.protocol-handler.external.sms'), false);
    } finally {
        fs.rmSync(tmpProf, { recursive: true, force: true });
    }

    assert.ok(serverSource.includes('privacy\\.(?:resistFingerprinting|reduceTimerPrecision|'));
    assert.ok(serverSource.includes('webgl\\.(?:force-enabled|forbid-software|enable-webgl2|disabled)'));
    assert.ok(serverSource.includes('font\\.system\\.whitelist'));
    assert.ok(serverSource.includes('geo\\.(?:enabled|provider\\.)'));
    assert.ok(serverSource.includes('network\\.(?:sslkeylog_warning|protocol-handler\\.|'));
    assert.ok(serverSource.includes("String(executablePath || '')"));
    assert.ok(serverSource.includes('overridesCacheDigest'));
});

test('Telemetry audit fix (server.mjs): bundle & Vault launch configs enforce intl.regional_prefs.use_os_locales=true and spoofed geo.provider.* while keeping permissions.default.geo=0', async () => {
    const macPreset = hooks.findPreset('mac-mbp14-m4max-16c-64g') || hooks.findPreset('mac-mba13-m3-8c-16g');
    const profile = {
        id: 'telemetry-laos-check',
        name: '万象Max',
        persona_id: macPreset.presetId,
        fp_seed: 20261220
    };
    const geoLocale = hooks.resolveProfileGeoAndLocale(profile, macPreset, {
        kind: 'socks5',
        host: '202.137.137.172',
        port: 1080,
        last_country: 'LA',
        last_timezone: 'Asia/Vientiane',
        last_ip: '202.137.137.172'
    });
    const candidates = hooks.discoverInstalledCamoufoxCandidates?.() || [];
    const camouExecutable = candidates.find((c) => c?.executable && fs.existsSync(c.executable))?.executable || null;
    const bundle = await hooks.buildCamoufoxLaunchBundle({
        profile,
        preset: macPreset,
        proxy: null,
        relay: null,
        executablePath: camouExecutable,
        browserMajor: '159',
        browserKind: camouExecutable ? 'camoufox' : 'firefox',
        geoLocale,
        headless: true
    });
    assert.equal(bundle.firefoxUserPrefs['intl.regional_prefs.use_os_locales'], true);
    assert.equal(bundle.firefoxUserPrefs['permissions.default.geo'], 0);
    assert.equal(bundle.firefoxUserPrefs['geo.provider.use_corelocation'], false);
    assert.ok(String(bundle.firefoxUserPrefs['geo.provider.network.url'] || '').startsWith('data:application/json,'));
    if (camouExecutable) {
        const prefEnvJson = Object.keys(bundle.env)
            .filter((k) => k.startsWith('CAMOU_PREFS_'))
            .sort((a, b) => Number(a.split('_').pop()) - Number(b.split('_').pop()))
            .map((k) => bundle.env[k])
            .join('');
        const parsedEnvPrefs = JSON.parse(prefEnvJson);
        assert.equal(parsedEnvPrefs['intl.regional_prefs.use_os_locales'], true);
        assert.equal(parsedEnvPrefs['permissions.default.geo'], 0);
    }

    const vaultCfg = hooks.buildVaultEphemeralProfileLaunchConfig({
        deviceId: 'vault-laos-test',
        accountId: 'acc-1',
        email: 'laos@example.com',
        profileSpec: { os: 'macos', presetId: macPreset.presetId, country: 'LA', timezoneId: 'Asia/Vientiane' },
        proxy: 'socks5://127.0.0.1:1080',
        proxyGeo: { country: 'LA', timezone: 'Asia/Vientiane', ip: '202.137.137.172' },
        profilesDir: '/tmp/vault-profiles',
        profileDir: '/tmp/vault-profiles/vault-laos-test',
        storageStatePath: '/tmp/vault-profiles/vault-laos-test/storage-state.json'
    });
    const vPrefs = vaultCfg.launchOptions.firefox_user_prefs;
    assert.equal(vPrefs['intl.regional_prefs.use_os_locales'], true);
    assert.equal(vPrefs['permissions.default.geo'], 0);
    assert.equal(vPrefs['geo.provider.use_corelocation'], false);
    assert.equal(vPrefs['geo.provider.ms-windows-location'], false);
    assert.equal(vPrefs['geo.provider.use_gpsd'], false);
    assert.equal(vPrefs['geo.provider.use_geoclue'], false);
    assert.ok(
        typeof vPrefs['geo.provider.network.url'] === 'string' &&
            vPrefs['geo.provider.network.url'].startsWith('data:application/json,'),
        'Vault profile prefs must include spoofed data:application/json geo.provider.network.url'
    );
});
