import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_TEST_MODE = '1';

const { __serverTestHooks } = await import('../fingerprint/desktop/server.mjs');
const {
    createProfile,
    setCamoufoxModule,
    startProfile,
    stopAllActiveProfiles,
    stopProfile,
    unregisterProcessCleanupHooks
} = await import('../fingerprint/src/camoufox/client.js');

const {
    ANTIFRAUD_FINGERPRINTING_SKIP_URLS,
    buildCoherentLaunchSpec
} = await import('../fingerprint/src/camoufox/launch-profile-builder.js');
const {
    USABLE_DEVICE_PRESET_CATALOG
} = await import('../fingerprint/src/camoufox/device-presets.js');
const {
    buildTelemetryProxySummary,
    clampVaultPersistentWindowBounds,
    resolveVaultTargetOuterWindowBounds,
    scrubStaleManagedFirefoxPrefsInDir,
    buildVaultEphemeralProfileLaunchConfig,
    parseVaultProxyForNetd,
    resolveVaultEffectiveExitGeo,
    recoverDeadVaultProfileLease,
    handleVaultSessionRpc,
    stopAllEphemeralVaultSessions,
    setVaultProfileFactoryForTests,
    setVaultNetworkEngineFactoryForTests,
    setAdminTelemetryForTests
} = __serverTestHooks;

test('Vault proxy override follows exit IP timezone/country/locale/WebRTC while keeping geoip: false', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-vault-ip-follow-'));
    try {
        const vietnamSignupSpec = {
            id: 'acct-ec9db017ab7a',
            profileId: 'acct-ec9db017ab7a',
            os: 'windows',
            presetId: 'win-lunar-lake-ultra7-258v-32g',
            timezoneId: 'Asia/Ho_Chi_Minh',
            resolvedTimezoneId: 'Asia/Ho_Chi_Minh',
            locale: ['vi-VN', 'vi'],
            resolvedLocale: 'vi-VN',
            resolvedLanguages: ['vi-VN', 'vi'],
            country: 'VN',
            webrtc_ip: '171.225.193.140',
            resolvedGeolocation: {
                country: 'VN',
                city: 'Ho Chi Minh City',
                latitude: 10.8231,
                longitude: 106.6297,
                accuracy: 35
            },
            proxy: {
                server: 'socks5://relay.cnetios.cc:11001',
                username: 'scanner+F2LSD9YZHFXY',
                password: 'secret'
            }
        };

        const usProxyOverride = {
            server: 'socks5://128.241.28.197:35701',
            username: 'FRjTbtkD',
            password: 'pw'
        };
        const usExitGeo = await resolveVaultEffectiveExitGeo({
            effectiveProxy: usProxyOverride,
            proxyGeoHint: {
                ip: '128.241.28.197',
                country: 'US',
                timezone: 'America/Los_Angeles',
                city: 'Los Angeles',
                region: 'California'
            },
            skipNetworkProbe: true
        });

        const { profileData, launchOptions } = buildVaultEphemeralProfileLaunchConfig({
            deviceId: 'acct-ec9db017ab7a',
            accountId: '3c06003f-7c6e-44e7-aedf-fbfed8d717fa',
            email: 'hhwa743483@gmail.com',
            profileSpec: vietnamSignupSpec,
            proxy: usProxyOverride,
            proxyGeo: usExitGeo,
            profilesDir: path.join(tmpDir, 'profiles'),
            profileDir: path.join(tmpDir, 'profiles', 'acct-ec9db017ab7a'),
            storageStatePath: path.join(tmpDir, 'profiles', 'acct-ec9db017ab7a', 'storage-state.json')
        });

        assert.equal(launchOptions.geoip, false, 'geoip auto-probe must stay false');
        assert.equal(profileData.timezoneId, 'America/Los_Angeles', 'timezoneId must follow US proxy exit IP');
        assert.equal(profileData.resolvedTimezoneId, 'America/Los_Angeles');
        assert.equal(launchOptions.timezoneId, 'America/Los_Angeles');
        assert.equal(launchOptions.env.TZ, 'America/Los_Angeles');
        assert.equal(profileData.country, 'US');
        assert.deepEqual(profileData.locale, ['en-US', 'en'], 'locale must switch from vi-VN to US English');
        assert.equal(profileData.webrtc_ip, '128.241.28.197');
        assert.equal(profileData.config?.['webrtc:ipv4'], '128.241.28.197');
        assert.equal(profileData.config?.['network:ipv4Only'], true);
        assert.equal(profileData.config?.timezone, 'America/Los_Angeles');
        assert.equal(profileData.resolvedGeolocation?.country, 'US');
        assert.ok(
            Math.abs(profileData.resolvedGeolocation.latitude - 34.0522) < 5,
            `resolvedGeolocation latitude should move from Vietnam to Los Angeles area, got ${profileData.resolvedGeolocation.latitude}`
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('Vault session routes traffic through local netd (handling UDP + IPv6) and attaches passive browser telemetry', async () => {
    const tmpStateHome = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-vault-netd-tel-'));
    const prevXdg = process.env.XDG_STATE_HOME;
    process.env.XDG_STATE_HOME = tmpStateHome;

    const netdCalls = [];
    let netdClosed = 0;
    const capturedTelemetry = [];
    const createdProfiles = [];

    const prevTelemetry = setAdminTelemetryForTests({
        capture(ev) {
            capturedTelemetry.push(ev);
        }
    });
    const prevNetdFactory = setVaultNetworkEngineFactoryForTests(async (profileId, proxy, netCfg, opts) => {
        netdCalls.push({ profileId, proxy, netCfg, opts });
        return {
            engine: 'xfrpc-netd',
            kind: 'socks5',
            host: '127.0.0.1',
            port: 54321,
            udpMode: netCfg.udp_mode,
            dnsMode: 'xfrpc-private-doh+dot-local',
            async close() {
                netdClosed += 1;
            }
        };
    });

    let mockContext = null;
    let mockPage = null;
    const prevProfileFactory = setVaultProfileFactoryForTests((deviceId, launchOptions, meta) => {
        mockPage = new EventEmitter();
        mockPage.url = () => 'https://claude.ai/login';
        mockPage.isClosed = () => false;
        mockContext = Object.assign(new EventEmitter(), {
            pages: () => [mockPage],
            isClosed: () => false,
            cookies: async () => [{ name: 'SID', value: 'cookie1', domain: '.google.com', path: '/' }]
        });
        const inst = {
            deviceId,
            launchOptions,
            meta,
            context: mockContext,
            storageStatePath: meta.storageStatePath,
            isRunning: () => true,
            async start() {},
            async saveStorageState() {},
            async stop() {}
        };
        createdProfiles.push(inst);
        return inst;
    });

    try {
        const parsed = parseVaultProxyForNetd({
            server: 'socks5h://149.119.186.184:46184',
            username: 't6Y8Vqxi',
            password: 'secret'
        });
        assert.equal(parsed.kind, 'socks5');
        assert.equal(parsed.host, '149.119.186.184');
        assert.equal(parsed.port, 46184);
        assert.equal(parseVaultProxyForNetd('socks5://127.0.0.1:1080'), null, 'Loopback proxy must not wrap in netd');

        const launchRes = await handleVaultSessionRpc('vault_session_launch', {
            sessionId: 'vs-netd-claude-1',
            accountId: '662565f1-15c7-4196-8889-0ae2083c31cd',
            deviceId: 'acct-c6649525b98c',
            email: 'bzkx291798@gmail.com',
            display: ':61',
            profileSpec: {
                id: 'acct-c6649525b98c',
                os: 'windows',
                timezoneId: 'Asia/Ho_Chi_Minh'
            },
            storageState: { cookies: [{ name: 'SID', value: 'v1', domain: '.google.com', path: '/' }], origins: [] },
            proxy: {
                type: 'socks5',
                host: '149.119.186.184',
                port: 46184,
                username: 't6Y8Vqxi',
                password: 'secret'
            },
            proxyGeo: {
                ip: '149.119.186.184',
                country: 'US',
                timezone: 'America/Chicago',
                city: 'Houston'
            }
        });

        assert.equal(launchRes.ok, true);
        assert.equal(netdCalls.length, 1, 'Vault session MUST start local netd engine');
        assert.equal(netdCalls[0].netCfg.engine, 'xfrpc-netd');
        assert.equal(netdCalls[0].netCfg.egress, 'v4', 'netd MUST enforce IPv4-only egress');
        assert.equal(netdCalls[0].netCfg.ipv4_only, true);
        assert.equal(netdCalls[0].netCfg.udp_mode, 'socks5-udp', 'netd MUST handle SOCKS5 UDP');
        assert.equal(
            createdProfiles[0].launchOptions.proxy.server,
            'socks5://127.0.0.1:54321',
            'Browser MUST connect exclusively to local netd loopback endpoint'
        );
        assert.equal(
            createdProfiles[0].launchOptions.enablePortScanProtection,
            false,
            'Local netd bridge must omit redundant Juggler context.route("**/*") guard'
        );
        assert.equal(createdProfiles[0].launchOptions.portScanProtection, false);
        assert.equal(createdProfiles[0].launchOptions.timezoneId, 'America/Chicago');
        const vaultPrefs = createdProfiles[0].launchOptions.firefox_user_prefs || {};
        assert.ok(
            String(vaultPrefs['urlclassifier.features.fingerprinting.skipURLs'] || '').includes('*.stripe.network')
            && String(vaultPrefs['urlclassifier.features.fingerprinting.skipURLs'] || '').includes('*.withpersona.com'),
            'Vault launch prefs MUST exempt Stripe Radar & Persona KYC anti-fraud frames from Firefox ETP fingerprinting block'
        );
        assert.equal(
            vaultPrefs['urlclassifier.features.fingerprinting.annotate.skipURLs'],
            vaultPrefs['urlclassifier.features.fingerprinting.skipURLs']
        );

        const launchedPrefs = createdProfiles[0].launchOptions.firefox_user_prefs || {};
        assert.equal(
            launchedPrefs['urlclassifier.features.fingerprinting.skipURLs'],
            ANTIFRAUD_FINGERPRINTING_SKIP_URLS,
            'Vault launch must exempt Stripe Radar & Persona KYC from Shavar fingerprinting ETP'
        );
        assert.equal(
            launchedPrefs['urlclassifier.features.fingerprinting.annotate.skipURLs'],
            ANTIFRAUD_FINGERPRINTING_SKIP_URLS
        );
        assert.equal(launchedPrefs['ui.systemUsesDarkTheme'], 0);
        assert.equal(launchedPrefs['layout.css.prefers-color-scheme.content-override'], 1);
        assert.equal(launchedPrefs['dom.webgpu.enabled'], false);
        assert.equal(launchedPrefs['gfx.blacklist.webgpu'], 4);
        assert.equal(launchedPrefs['network.dns.disableIPv6'], true);
        assert.equal(launchedPrefs['network.http.http3.enable'], false);
        assert.equal(launchedPrefs['network.http.connection-retry-timeout'], 3000);
        assert.equal(launchedPrefs['network.proxy.no_proxies_on'], '');
        assert.equal(launchedPrefs['network.proxy.allow_hijacking_localhost'], true);

        // Emit passive HTTP 403 on claude.ai page and netd anomaly -> verify telemetry observer captures both
        mockPage.emit('response', {
            url: () => 'https://claude.ai/login?secret=should_strip',
            status: () => 403,
            statusText: () => 'Forbidden',
            request: () => ({
                method: () => 'GET',
                resourceType: () => 'document'
            })
        });
        netdCalls[0].opts.onNetAnomaly({
            source: 'netd',
            stage: 'socks5',
            reason: 'udp_associate_rejected',
            message: 'SOCKS5 UDP associate rejected'
        });

        const claude403Event = capturedTelemetry.find(
            (e) => e.category === 'browser-net-error' && e.message.includes('403') && e.message.includes('claude.ai/login')
        );
        assert.ok(
            claude403Event,
            'Passive telemetry observer must report claude.ai HTTP 403 without query secrets'
        );
        assert.equal(
            claude403Event.context?.proxy?.ipv4Only,
            true,
            'Telemetry proxy summary must report ipv4Only: true when netd enforces ipv4_only: true / egress: v4'
        );
        assert.ok(
            capturedTelemetry.some((e) => e.category === 'net-anomaly'),
            'netd anomalies must forward to telemetry observer'
        );

        await handleVaultSessionRpc('vault_session_stop', { sessionId: 'vs-netd-claude-1' });
        assert.equal(netdClosed, 1, 'Stopping vault session MUST close local netd engine');
    } finally {
        await stopAllEphemeralVaultSessions();
        setVaultProfileFactoryForTests(prevProfileFactory);
        setVaultNetworkEngineFactoryForTests(prevNetdFactory);
        if (typeof prevTelemetry === 'function') prevTelemetry();
        else setAdminTelemetryForTests(prevTelemetry);
        if (prevXdg === undefined) delete process.env.XDG_STATE_HOME;
        else process.env.XDG_STATE_HOME = prevXdg;
        fs.rmSync(tmpStateHome, { recursive: true, force: true });
    }
});

test('Interactive window close with allowUserWindowClose: true releases lease cleanly & dead PID lease auto-recovers', async (t) => {
    const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'cfx-vault-close-lease-'));
    const profilesDir = path.join(tmpDir, 'profiles');
    fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });

    const browsers = [];
    setCamoufoxModule({
        async Camoufox() {
            let connected = true;
            let ctx = null;
            const browser = Object.assign(new EventEmitter(), {
                isConnected: () => connected,
                simulateUserWindowClose() {
                    connected = false;
                    browser.emit('disconnected');
                },
                async close() {
                    connected = false;
                    await ctx?.close();
                    browser.emit('disconnected');
                },
                async newContext() {
                    let closed = false;
                    const page = Object.assign(new EventEmitter(), {
                        context: () => ctx,
                        isClosed: () => closed,
                        url: () => 'about:blank'
                    });
                    ctx = Object.assign(new EventEmitter(), {
                        browser: () => browser,
                        pages: () => [page],
                        isClosed: () => closed,
                        storageState: async () => ({ cookies: [], origins: [] }),
                        async close() {
                            if (closed) return;
                            closed = true;
                            ctx.emit('close');
                        }
                    });
                    return ctx;
                }
            });
            browsers.push(browser);
            return browser;
        }
    });

    t.after(async () => {
        await stopAllActiveProfiles();
        unregisterProcessCleanupHooks();
        setCamoufoxModule();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    const profileId = 'acct-close-reopen-01';
    await createProfile('fixture', null, {
        profilesDir,
        profileId,
        enablePortScanProtection: false
    });

    const opts = {
        profilesDir,
        enablePortScanProtection: false,
        useSharedBrowser: false,
        recordTraffic: false,
        recordHar: false,
        sslKeyLog: false,
        neckoMozLog: false,
        allowUserWindowClose: true
    };

    // 1. Launch, simulate OS window close (disconnect before stop), stop, and immediately relaunch in same process
    await startProfile(profileId, opts);
    browsers[0].simulateUserWindowClose();
    await stopProfile(profileId, opts);
    assert.equal(
        fs.existsSync(path.join(profilesDir, '.camoufox-leases~', profileId)),
        false,
        'Interactive window close without native log capture must release profile lease cleanly'
    );

    // Immediate relaunch in the same long-lived Studio daemon process MUST NOT throw ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED
    const relaunched = await startProfile(profileId, opts);
    assert.ok(relaunched?.context, 'Immediate relaunch must succeed without ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED');
    assert.equal(await stopProfile(profileId, opts), true);

    // 2. Dead PID lease directory with ~native-exit-unconfirmed is recovered safely, while live PID is preserved
    const exited = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
    const deadPid = Number(exited.stdout.trim());
    const leaseDir = path.join(profilesDir, '.camoufox-leases~', profileId);
    fs.mkdirSync(leaseDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(leaseDir, `${deadPid}-11111111-1111-1111-1111-111111111111`), 'dead\n', { mode: 0o600 });
    fs.writeFileSync(path.join(leaseDir, '~native-exit-unconfirmed'), '', { mode: 0o600 });

    const deadRecovery = recoverDeadVaultProfileLease(profileId, profilesDir);
    assert.equal(deadRecovery.recovered, true);
    assert.equal(fs.existsSync(leaseDir), false);

    // Live PID must never be forcibly removed
    fs.mkdirSync(leaseDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(leaseDir, `${process.pid}-22222222-2222-2222-2222-222222222222`), 'live\n', { mode: 0o600 });
    const liveCheck = recoverDeadVaultProfileLease(profileId, profilesDir);
    assert.equal(liveCheck.recovered, false);
    assert.equal(liveCheck.reason, 'active_owner');
    assert.equal(fs.existsSync(leaseDir), true);
    fs.rmSync(leaseDir, { recursive: true, force: true });
});

test('Vault persistent window xulstore.json bounds clamp oversized/maximized frame & ipv4Only summary resolves netConfig', () => {
    const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'cfx-vault-xul-clamp-'));
    try {
        const browserDataDir = path.join(tmpDir, 'browser-data');
        fs.mkdirSync(browserDataDir, { recursive: true, mode: 0o700 });
        const xulPath = path.join(browserDataDir, 'xulstore.json');
        fs.writeFileSync(xulPath, JSON.stringify({
            'chrome://browser/content/browser.xhtml': {
                'main-window': {
                    screenX: '0',
                    screenY: '25',
                    width: '1800',
                    height: '1200',
                    sizemode: 'maximized'
                }
            }
        }), { mode: 0o600 });

        const profileData = {
            id: 'acct-c6649525b98c',
            os: 'windows',
            presetId: 'win-desktop-r7-7800x3d-rtx4080-32g',
            window: [1360, 900]
        };
        const bounds = resolveVaultTargetOuterWindowBounds(profileData);
        assert.deepEqual(bounds, { outerWidth: 1360, outerHeight: 900 });

        const changed = clampVaultPersistentWindowBounds(browserDataDir, profileData);
        assert.equal(changed, true);
        const clamped = JSON.parse(fs.readFileSync(xulPath, 'utf8'));
        const mainWin = clamped['chrome://browser/content/browser.xhtml']['main-window'];
        assert.equal(mainWin.width, '1360');
        assert.equal(mainWin.height, '900');
        assert.equal(mainWin.sizemode, 'normal');

        const summaryFromSnake = buildTelemetryProxySummary({
            proxy: { kind: 'socks5', host: '149.119.186.184', port: 46184, last_country: 'US', last_ip: '149.119.186.184' },
            relay: { engine: 'xfrpc-netd', udpMode: 'socks5-udp', dnsMode: 'xfrpc-private-doh+dot-local' },
            effectiveNetworkConfig: { engine: 'xfrpc-netd', egress: 'v4', ipv4_only: true }
        });
        assert.equal(summaryFromSnake.ipv4Only, true);

        const summaryExplicitFalse = buildTelemetryProxySummary({
            proxy: { kind: 'socks5', host: '149.119.186.184', port: 46184 },
            effectiveNetworkConfig: { engine: 'xfrpc-netd', ipv4_only: true },
            ipv4Only: false
        });
        assert.equal(summaryExplicitFalse.ipv4Only, false);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('Anti-fraud ETP skipURLs, cross-OS dark-mode/WebGPU/peripheral isolation & stale prefs.js scrubbing hold across buildCoherentLaunchSpec and Vault', async (t) => {
    const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'cfx-vault-antifraud-parity-'));
    t.after(() => {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    // 1. Shared buildCoherentLaunchSpec (used by CamoufoxProfile / Farm / Vault preset profiles)
    const winPreset = USABLE_DEVICE_PRESET_CATALOG.find(
        (p) => p.presetId === 'win-desktop-r7-7800x3d-rtx4080-32g'
    ) || USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows');
    assert.ok(winPreset, 'Expected a Windows preset in USABLE_DEVICE_PRESET_CATALOG');

    const spec = buildCoherentLaunchSpec({
        preset: winPreset,
        targetOs: 'windows',
        hostPlatform: 'darwin',
        locale: ['en-US', 'en'],
        timezoneId: 'America/Chicago'
    });
    assert.equal(
        spec.firefox_user_prefs['urlclassifier.features.fingerprinting.skipURLs'],
        ANTIFRAUD_FINGERPRINTING_SKIP_URLS
    );
    assert.equal(
        spec.firefox_user_prefs['urlclassifier.features.fingerprinting.annotate.skipURLs'],
        ANTIFRAUD_FINGERPRINTING_SKIP_URLS
    );
    assert.equal(spec.firefox_user_prefs['ui.systemUsesDarkTheme'], 0);
    assert.equal(spec.firefox_user_prefs['layout.css.prefers-color-scheme.content-override'], 1);
    assert.equal(spec.firefox_user_prefs['dom.webgpu.enabled'], false);
    assert.equal(spec.firefox_user_prefs['gfx.blacklist.webgpu'], 4);
    assert.equal(spec.firefox_user_prefs['dom.webserial.enabled'], false);
    assert.equal(spec.firefox_user_prefs['dom.battery.enabled'], false);

    // 2. Legacy/stale profileSpec with empty skipURLs cannot clobber anti-fraud exemptions in Vault launch
    const { profileData, launchOptions } = buildVaultEphemeralProfileLaunchConfig({
        deviceId: 'acct-c6649525b98c',
        accountId: '662565f1-15c7-4196-8889-0ae2083c31cd',
        email: 'bzkx291798@gmail.com',
        profileSpec: {
            id: 'acct-c6649525b98c',
            os: 'windows',
            presetId: winPreset.presetId,
            firefox_user_prefs: {
                'urlclassifier.features.fingerprinting.skipURLs': ''
            }
        },
        proxy: 'socks5://198.51.100.25:1080',
        proxyGeo: { ip: '198.51.100.25', country: 'US', timezone: 'America/Chicago' },
        profilesDir: path.join(tmpDir, 'profiles'),
        profileDir: path.join(tmpDir, 'profiles', 'acct-c6649525b98c'),
        storageStatePath: path.join(tmpDir, 'profiles', 'acct-c6649525b98c', 'storage-state.json')
    });
    assert.equal(
        launchOptions.firefox_user_prefs['urlclassifier.features.fingerprinting.skipURLs'],
        ANTIFRAUD_FINGERPRINTING_SKIP_URLS
    );
    assert.equal(
        profileData.firefox_user_prefs['urlclassifier.features.fingerprinting.skipURLs'],
        ANTIFRAUD_FINGERPRINTING_SKIP_URLS
    );

    // 3. Existing vault-local browser-data/prefs.js scrubs stale managed prefs while keeping user site state
    const browserDataDir = path.join(tmpDir, 'browser-data');
    fs.mkdirSync(browserDataDir, { recursive: true, mode: 0o700 });
    const prefsJsPath = path.join(browserDataDir, 'prefs.js');
    fs.writeFileSync(
        prefsJsPath,
        [
            '// Mozilla User Preferences',
            'user_pref("urlclassifier.features.fingerprinting.skipURLs", "");',
            'user_pref("ui.systemUsesDarkTheme", 1);',
            'user_pref("network.dns.disableIPv6", false);',
            'user_pref("dom.webgpu.enabled", true);',
            'user_pref("custom.site.zoom.level", "110");',
            ''
        ].join('\n'),
        { mode: 0o600 }
    );
    const scrubbed = scrubStaleManagedFirefoxPrefsInDir(browserDataDir, { requireOwner: false });
    assert.equal(scrubbed, true);
    const afterText = fs.readFileSync(prefsJsPath, 'utf8');
    assert.doesNotMatch(afterText, /urlclassifier\.features\.fingerprinting\.skipURLs/);
    assert.doesNotMatch(afterText, /ui\.systemUsesDarkTheme/);
    assert.doesNotMatch(afterText, /network\.dns\.disableIPv6/);
    assert.doesNotMatch(afterText, /dom\.webgpu\.enabled/);
    assert.match(afterText, /custom\.site\.zoom\.level/);

    // 4. Stale signup geo.provider.network.url / permissions.default.geo / config geolocation:* & locale:*
    //    cannot override grant_override exit coordinates or re-trigger Camoufox proxy_without_geoip LeakWarning
    for (const staleGeoUrl of [
        '',
        `data:application/json,${encodeURIComponent(JSON.stringify({ status: 'OK', location: { lat: 10.8231, lng: 106.6297 }, accuracy: 35 }))}`
    ]) {
        const rebound = buildVaultEphemeralProfileLaunchConfig({
            deviceId: 'acct-b7b025fab0cb',
            accountId: '9f8e7d6c-5b4a-4321-8765-1029384756ab',
            email: 'rebound.gb@gmail.com',
            profileSpec: {
                id: 'acct-b7b025fab0cb',
                os: 'windows',
                presetId: winPreset.presetId,
                country: 'VN',
                timezoneId: 'Asia/Ho_Chi_Minh',
                locale: ['vi-VN', 'vi'],
                config: {
                    timezone: 'Asia/Ho_Chi_Minh',
                    'geolocation:latitude': 10.8231,
                    'geolocation:longitude': 106.6297,
                    'geolocation:accuracy': 35,
                    'locale:language': 'vi',
                    'locale:region': 'VN',
                    'locale:script': 'Latn',
                    'locale:all': 'vi-VN, vi'
                },
                firefox_user_prefs: {
                    'permissions.default.geo': 1,
                    'geo.provider.use_corelocation': true,
                    'geo.provider.network.url': staleGeoUrl,
                    'ui.systemUsesDarkTheme': 1,
                    'layout.css.prefers-color-scheme.content-override': 0
                }
            },
            proxy: 'socks5://82.110.42.91:7286',
            proxyGeo: { ip: '82.110.42.91', country: 'GB', timezone: 'Europe/London' },
            profilesDir: path.join(tmpDir, 'profiles'),
            profileDir: path.join(tmpDir, 'profiles', 'acct-b7b025fab0cb'),
            storageStatePath: path.join(tmpDir, 'profiles', 'acct-b7b025fab0cb', 'storage-state.json')
        });

        const prefs = rebound.launchOptions.firefox_user_prefs;
        assert.equal(prefs['permissions.default.geo'], 0);
        assert.equal(prefs['geo.provider.use_corelocation'], false);
        assert.equal(prefs['ui.systemUsesDarkTheme'], 1, 'per-profile theme pref from spec should still be preserved');
        assert.ok(
            typeof prefs['geo.provider.network.url'] === 'string' &&
                prefs['geo.provider.network.url'].startsWith('data:application/json,'),
            'Expected spoofed data:application/json geo.provider.network.url'
        );
        const decodedGeo = JSON.parse(
            decodeURIComponent(prefs['geo.provider.network.url'].slice('data:application/json,'.length))
        );
        assert.ok(
            Math.abs(decodedGeo.location.lat - 51.5074) < 3 && Math.abs(decodedGeo.location.lng - -0.1278) < 3,
            `Expected London GB coordinates in geo.provider.network.url, got ${JSON.stringify(decodedGeo.location)}`
        );
        assert.equal(Object.hasOwn(rebound.launchOptions.config || {}, 'geolocation:latitude'), false);
        assert.equal(Object.hasOwn(rebound.launchOptions.config || {}, 'geolocation:longitude'), false);
        assert.equal(Object.hasOwn(rebound.launchOptions.config || {}, 'locale:region'), false);
        assert.equal(Object.hasOwn(rebound.launchOptions.config || {}, 'locale:script'), false);
    }
});
