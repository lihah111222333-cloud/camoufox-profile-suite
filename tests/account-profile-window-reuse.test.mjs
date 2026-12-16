// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression & Parity Test Suite for Profile Creation/Reuse Window Geometry,
// Legacy Profile Fallback (1728px Mac Monitor), Frozen Identity Non-Drift,
// and Local/Cloud Launcher Parity.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 0. Isolate Environment Before Importing Production Modules
// ---------------------------------------------------------------------------
const ENV_KEYS = [
    'NODE_ENV',
    'PING0_GATE',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_STORAGE_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'CAMOUFOX_STATE_DIR',
    'FARM_HEADLESS',
    'CAMOUFOX_HEADLESS',
    'FARM_OS',
    'FARM_NETD_ENCRYPTED_DNS',
    'CAMERA_INJECT_URL',
    'CAMOUFOX_TEST_HOOKS'
];
const savedEnv = new Map(
    ENV_KEYS.map((k) => [k, Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined])
);

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'acct-window-reuse-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_STATE_DIR = isolatedStateDir;
process.env.FARM_NETD_ENCRYPTED_DNS = '0';
process.env.CAMOUFOX_TEST_HOOKS = '1';
delete process.env.CAMERA_INJECT_URL;
delete process.env.FARM_HEADLESS;
delete process.env.CAMOUFOX_HEADLESS;

const client = await import('../fingerprint/src/camoufox/client.js');
const accountProfileMod = await import('../farm/core/account-profile.mjs');
const profileSpecV2Mod = await import('../farm/core/profile-spec-v2.mjs');
const vaultStreamRunnerMod = await import('../ops/cloud-server/vault-stream-runner.mjs');
const desktopServerMod = await import('../fingerprint/desktop/server.mjs');

const {
    DEFAULT_LEGACY_ACCOUNT_WINDOW,
    extractPersistedWindowSpec,
    resolveAccountReuseWindow,
    profileIdForAccount,
    openAccountProfile,
    openAccountBrowser
} = accountProfileMod;
const {
    buildProfileSpecV2,
    computeIdentitySha256,
    validateSpecBeforeLaunch
} = profileSpecV2Mod;
const { resolveLockedViewportFromSpec } = vaultStreamRunnerMod;
const serverHooks = desktopServerMod.__serverTestHooks || desktopServerMod.default?.__serverTestHooks;

test.after(async () => {
    try { await client.stopAllActiveProfiles('window-reuse-test-cleanup'); } catch { /* ignore */ }
    try { await client.closeSharedBrowser(); } catch { /* ignore */ }
    try {
        client.setCamoufoxModule(null);
        client.unregisterProcessCleanupHooks?.();
    } catch { /* ignore */ }
    for (const [k, v] of savedEnv.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
    }
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }
});

/**
 * In-memory mock Camoufox module that records launch options and optionally
 * enforces the EXACT monitor width/height check from `node_modules/camoufox/dist/utils.js:1765-1777`.
 */
function installMockCamoufox({ monitorMaxWidth = null, monitorMaxHeight = null } = {}) {
    const launches = [];
    client.setCamoufoxModule({
        AsyncCamoufox: async (launchOpts) => {
            const cfg = launchOpts?.config || {};
            const prefs = launchOpts?.firefox_user_prefs || {};
            launches.push(structuredClone({
                os: launchOpts.os,
                headless: launchOpts.headless,
                window: launchOpts.window ?? null,
                screen: launchOpts.screen ?? null,
                config: cfg,
                firefox_user_prefs: prefs
            }));

            // Mirror Camoufox SDK headed monitor check (utils.js:1765-1777)
            if (launchOpts.headless === false && (monitorMaxWidth || monitorMaxHeight)) {
                const rawFit = Number(prefs['layout.css.devPixelsPerPx'] ?? cfg['window.devicePixelRatio'] ?? 1);
                const fit = Number.isFinite(rawFit) && rawFit > 0 ? rawFit : 1;
                const checks = [
                    ['Width', monitorMaxWidth],
                    ['Height', monitorMaxHeight]
                ];
                for (const [axis, cap] of checks) {
                    const size = Number(cfg[`window.outer${axis}`]);
                    if (cap && Number.isFinite(size) && size * fit > cap) {
                        throw new Error(
                            `window.outer${axis} ${size} at display scale ${fit} needs ${size * fit} pixels, ` +
                            `but this monitor has ${cap}. Pass a smaller screen and window, or run headless.`
                        );
                    }
                }
            }

            return {
                isConnected: () => true,
                on: () => {},
                close: async () => {},
                newContext: async () => ({
                    route: async () => {},
                    unroute: async () => {},
                    on: () => {},
                    once: () => {},
                    isClosed: () => false,
                    pages: () => [],
                    newPage: async () => ({
                        url: () => 'about:blank',
                        isClosed: () => false,
                        on: () => {},
                        evaluate: async () => [],
                        close: async () => {}
                    }),
                    cookies: async () => [],
                    storageState: async () => ({ cookies: [], origins: [] }),
                    close: async () => {}
                })
            };
        }
    });
    return { launches };
}

function makeSubProfilesDir(prefix) {
    const dir = path.join(isolatedProfilesDir, `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    return dir;
}

// ---------------------------------------------------------------------------
// 1. New Profile Creation Persists Window & Reuse Matches Signup Identically
// ---------------------------------------------------------------------------
test('New profile created with window [1360, 900] persists window in profile.json/ProfileSpecV2 and reuses identically without caller window or under conflicting caller override', async () => {
    const { launches } = installMockCamoufox({ monitorMaxWidth: 1728, monitorMaxHeight: 1117 });
    const dir = makeSubProfilesDir('new-create-reuse');
    const email = 'new-signup-window@example.test';

    // 1) Signup creates profile with window: [1360, 900] and a 1920x1200 Windows preset
    const created = await openAccountBrowser({
        email,
        profilesDir: dir,
        skipProbe: true,
        options: {
            os: 'windows',
            presetId: 'win-dell-xps16-9640-rtx4070-32g',
            geoip: false,
            headless: false,
            locale: 'en-US',
            timezoneId: 'Asia/Ho_Chi_Minh',
            window: [1360, 900]
        }
    });
    assert.equal(created.reused, false);
    const metaPath = path.join(dir, created.nativeProfileId, 'profile.json');
    const diskSpec = JSON.parse(fs.readFileSync(metaPath, 'utf8'));

    assert.deepEqual(diskSpec.window, [1360, 900], 'createProfileAt must persist signup window [1360, 900] into profile.json');
    assert.equal(diskSpec.screen, undefined, 'createProfileAt should not inject synthetic screen when caller did not pass one');

    const v2 = buildProfileSpecV2(diskSpec);
    assert.deepEqual(v2.immutable.window, [1360, 900], 'ProfileSpecV2 immutable identity must capture persisted window');
    const expectedIdentitySha = computeIdentitySha256(diskSpec);
    assert.equal(v2.hashes.identitySha256, expectedIdentitySha);

    const launch1 = launches[launches.length - 1];
    assert.equal(launch1.config['screen.width'], 1920);
    assert.equal(launch1.config['screen.height'], 1200);
    assert.equal(launch1.config['window.outerWidth'], 1360);
    assert.equal(launch1.config['window.outerHeight'], 900);
    assert.equal(launch1.config['window.innerWidth'], 1360);
    assert.equal(launch1.config['window.innerHeight'], 812);

    await created.session.stop();

    // 2) Reuse via open-account style (NO window passed at all!) on 1728px monitor
    const reusedNoWindow = await openAccountBrowser({
        email,
        profilesDir: dir,
        skipProbe: true,
        options: {
            headless: false,
            expectedIdentitySha256: expectedIdentitySha
        }
    });
    assert.equal(reusedNoWindow.reused, true);
    const launch2 = launches[launches.length - 1];
    assert.equal(launch2.config['screen.width'], 1920, 'screen.width must stay 1920 (preset) on reuse');
    assert.equal(launch2.config['screen.height'], 1200, 'screen.height must stay 1200 (preset) on reuse');
    assert.equal(launch2.config['window.outerWidth'], 1360, 'reused window.outerWidth must match signup 1360');
    assert.equal(launch2.config['window.outerHeight'], 900, 'reused window.outerHeight must match signup 900');
    assert.equal(launch2.config['window.innerWidth'], 1360);
    assert.equal(launch2.config['window.innerHeight'], 812);

    await reusedNoWindow.session.stop();

    // 3) Reuse with a conflicting caller window override [1920, 1080] MUST be ignored (frozen identity wins)
    const reusedConflicting = await openAccountBrowser({
        email,
        profilesDir: dir,
        skipProbe: true,
        options: {
            headless: false,
            window: [1920, 1080],
            expectedIdentitySha256: expectedIdentitySha
        }
    });
    assert.equal(reusedConflicting.reused, true);
    const launch3 = launches[launches.length - 1];
    assert.equal(launch3.config['window.outerWidth'], 1360, 'conflicting caller window override must be ignored');
    assert.equal(launch3.config['window.outerHeight'], 900);
    assert.equal(computeIdentitySha256(JSON.parse(fs.readFileSync(metaPath, 'utf8'))), expectedIdentitySha);

    await reusedConflicting.session.stop();
});

// ---------------------------------------------------------------------------
// 2. Legacy Profile Fallback (Exact acct-8fe6c939ad4d Fixture on 1728px Monitor)
// ---------------------------------------------------------------------------
test('Legacy acct-* profile missing window/screen launches cleanly on 1728px monitor at 1360x900 without mutating profile.json or drifting Vault identitySha256', async () => {
    const { launches } = installMockCamoufox({ monitorMaxWidth: 1728, monitorMaxHeight: 1117 });
    const dir = makeSubProfilesDir('legacy-acct-8fe6');
    const email = 'ngxn514397@gmail.com';
    const profileId = profileIdForAccount(email);
    const profDir = path.join(dir, profileId);
    fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });

    // Faithful replica of legacy acct-8fe6c939ad4d/profile.json (no window, no screen, Dell XPS 16 1920x1200)
    const legacySpec = {
        id: profileId,
        profileId,
        title: `acct_${email}`,
        os: 'windows',
        browserFamily: 'firefox',
        geoip: false,
        humanize: false,
        headless: false,
        locale: 'en-US',
        timezoneId: 'Asia/Ho_Chi_Minh',
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        deviceModel: 'Dell XPS 16 9640',
        resolvedLocale: 'en-US',
        resolvedLanguages: ['en-US', 'en'],
        resolvedTimezoneId: 'Asia/Ho_Chi_Minh',
        hardwareProfile: {
            deviceModel: 'Dell XPS 16 9640',
            cpuModel: 'Intel Core Ultra 9 185H',
            hardwareConcurrency: 22,
            gpuModel: 'NVIDIA GeForce RTX 4070 Laptop GPU'
        },
        seeds: { canvasSeed: 1234, audioFpSeed: 42, clientRectFpSeed: 99 }
    };
    const metaPath = path.join(profDir, 'profile.json');
    const rawBefore = `${JSON.stringify(legacySpec, null, 2)}\n`;
    fs.writeFileSync(metaPath, rawBefore, { mode: 0o600 });
    fs.writeFileSync(path.join(profDir, 'storage-state.json'), JSON.stringify({ cookies: [], origins: [] }));

    // Pre-fix Vault PG identitySha256 (computed while window === null, screen === null)
    const preFixIdentitySha = computeIdentitySha256(legacySpec);

    const logs = [];
    const opened = await openAccountBrowser({
        email,
        profilesDir: dir,
        skipProbe: true,
        log: (m) => logs.push(String(m)),
        options: {
            headless: false,
            expectedIdentitySha256: preFixIdentitySha
        }
    });

    assert.equal(opened.reused, true);
    const launch = launches[launches.length - 1];
    assert.equal(launch.config['screen.width'], 1920, 'preset screen.width MUST remain 1920 (never shrunk)');
    assert.equal(launch.config['screen.height'], 1200, 'preset screen.height MUST remain 1200 (never shrunk)');
    assert.equal(launch.config['window.outerWidth'], 1360, 'legacy acct profile must fall back to signup window width 1360');
    assert.equal(launch.config['window.outerHeight'], 900, 'legacy acct profile must fall back to signup window height 900');
    assert.ok(
        logs.some((l) => l.includes('1360x900') && l.includes('不改写 profile.json')),
        'reuse log should document non-mutating runtime window fallback'
    );

    // Crucial: profile.json on disk must NOT be mutated (only _storageGeneration may be stamped by client.js on first start)
    const diskAfter = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    assert.equal(diskAfter.window, undefined, 'legacy profile.json must NOT have window injected on disk');
    assert.equal(diskAfter.screen, undefined, 'legacy profile.json must NOT have screen injected on disk');
    assert.equal(
        computeIdentitySha256(diskAfter),
        preFixIdentitySha,
        'Vault identitySha256 of legacy profile must remain 100% identical after reuse'
    );

    await opened.session.stop();
});

// ---------------------------------------------------------------------------
// 3. Do Not Mis-Override Other Profiles (Explicit Screen / Custom Persisted Window / Adopted Native)
// ---------------------------------------------------------------------------
test('Legacy fallback respects explicit persisted screen, non-account custom persisted window, and adopted native legacy profiles', () => {
    // (a) Legacy acct-* with no window/screen -> [1360, 900]
    const rAcct = resolveAccountReuseWindow({
        profileId: 'acct-8fe6c939ad4d',
        persistedSpec: { id: 'acct-8fe6c939ad4d', os: 'windows', presetId: 'win-dell-xps16-9640-rtx4070-32g' }
    });
    assert.deepEqual(rAcct.window, [...DEFAULT_LEGACY_ACCOUNT_WINDOW]);
    assert.equal(rAcct.source, 'legacy-account-default');

    // (b) Adopted legacy native profile (profile-<uuid>, title acct_foo, no window/screen) -> [1360, 900]
    const rAdopted = resolveAccountReuseWindow({
        profileId: 'profile-11111111-2222-3333-4444-555555555555',
        persistedSpec: {
            id: 'profile-11111111-2222-3333-4444-555555555555',
            title: 'acct_legacy@gmail.com',
            os: 'windows',
            presetId: 'win-dell-xps16-9640-rtx4070-32g'
        }
    });
    assert.deepEqual(rAdopted.window, [1360, 900]);
    assert.equal(rAdopted.source, 'legacy-account-default');

    // (c) Profile with explicit persisted window [1440, 900] -> strictly preserves [1440, 900], ignores caller [1920, 1080]
    const rCustomWin = resolveAccountReuseWindow({
        profileId: 'custom-profile-1',
        persistedSpec: { id: 'custom-profile-1', os: 'windows', window: [1440, 900] },
        callerWindow: [1920, 1080]
    });
    assert.deepEqual(rCustomWin.window, [1440, 900]);
    assert.equal(rCustomWin.source, 'persisted');
    assert.equal(rCustomWin.persisted, true);

    // (d) Profile with explicit persisted screen { width: 1280, height: 800 } and NO window -> does NOT force 1360x900
    const rSmallScreen = resolveAccountReuseWindow({
        profileId: 'custom-small-screen',
        persistedSpec: {
            id: 'custom-small-screen',
            os: 'windows',
            screen: { width: 1280, height: 800, devicePixelRatio: 1 }
        }
    });
    assert.equal(rSmallScreen.window, null, 'profile with explicit smaller screen must NOT be forced to 1360x900');
    assert.equal(rSmallScreen.source, 'none');

    // (e) Legacy profile missing window when caller explicitly passes its creation window (e.g. farm.mjs 1360x768)
    const rCallerLegacy = resolveAccountReuseWindow({
        profileId: 'acct-farm768',
        persistedSpec: { id: 'acct-farm768', os: 'windows', presetId: 'win-dell-xps16-9640-rtx4070-32g' },
        callerWindow: [1360, 768]
    });
    assert.deepEqual(rCallerLegacy.window, [1360, 768]);
    assert.equal(rCallerLegacy.source, 'legacy-caller-window');
});

// ---------------------------------------------------------------------------
// 4. Monitor Constraint Fail-Closed (Never Silently Shrink Screen/Window Fingerprint)
// ---------------------------------------------------------------------------
test('Explicitly frozen window wider than 1728px monitor fails closed with ERR_CAMOUFOX_MONITOR_TOO_SMALL without silently shrinking screen or window', async () => {
    const { launches } = installMockCamoufox({ monitorMaxWidth: 1728, monitorMaxHeight: 1117 });
    const dir = makeSubProfilesDir('monitor-fail-closed');
    const profileId = 'acct-frozen1920';
    const profDir = path.join(dir, profileId);
    fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });

    const frozenWideSpec = {
        id: profileId,
        profileId,
        title: 'acct_wide@example.test',
        os: 'windows',
        geoip: false,
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        window: [1920, 1080],
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'America/New_York'
    };
    fs.writeFileSync(path.join(profDir, 'profile.json'), JSON.stringify(frozenWideSpec, null, 2));
    fs.writeFileSync(path.join(profDir, 'storage-state.json'), JSON.stringify({ cookies: [], origins: [] }));

    await assert.rejects(
        () => openAccountProfile({
            key: 'wide@example.test',
            skipProbe: true,
            options: {
                profileId,
                profilesDir: dir,
                headless: false
            }
        }),
        (err) => {
            assert.equal(err?.code, 'ERR_CAMOUFOX_MONITOR_TOO_SMALL');
            assert.equal(err?.monitorConstraint?.axis, 'Width');
            assert.equal(err?.monitorConstraint?.requiredWindowSize, 1920);
            assert.equal(err?.monitorConstraint?.monitorPixels, 1728);
            assert.match(String(err?.message || ''), /Refusing to silently shrink/i);
            return true;
        }
    );

    // Must have attempted ONLY once with exact frozen 1920x1080 (no silent retry with shrunk screen/window)
    assert.equal(launches.length, 1, 'must NOT silently retry with shrunk fingerprint');
    assert.equal(launches[0].config['screen.width'], 1920);
    assert.equal(launches[0].config['window.outerWidth'], 1920);
});

// ---------------------------------------------------------------------------
// 5. Frozen ProfileSpecV2 Identity Drift Detection & Nested immutable.window Support
// ---------------------------------------------------------------------------
test('ProfileSpecV2 rejects tampered persisted window with 409 vault_identity_drift and honors nested immutable.window on launch', async () => {
    const { launches } = installMockCamoufox({ monitorMaxWidth: 1728, monitorMaxHeight: 1117 });
    const dir = makeSubProfilesDir('v2-nested-window');
    const profileId = 'acct-v2nested01';
    const profDir = path.join(dir, profileId);
    fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });

    const baseV1 = {
        id: profileId,
        profileId,
        title: 'acct_v2nested@example.test',
        os: 'windows',
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        window: [1360, 900],
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'Asia/Ho_Chi_Minh',
        firefox_user_prefs: {
            'privacy.purge_trackers.enabled': false,
            'privacy.bounceTrackingProtection.mode': 0,
            'network.proxy.socks_remote_dns': true,
            'network.proxy.failover_direct': false,
            'network.trr.mode': 5
        }
    };
    const v2 = buildProfileSpecV2(baseV1);
    const expectedSha = v2.hashes.identitySha256;

    // Strip top-level `window` to test nested `immutable.window` resolution in client.js & account-profile.mjs
    const nestedOnlyV2 = structuredClone(v2);
    delete nestedOnlyV2.window;
    assert.deepEqual(extractPersistedWindowSpec(nestedOnlyV2), [1360, 900]);
    assert.equal(computeIdentitySha256(nestedOnlyV2), expectedSha);

    fs.writeFileSync(path.join(profDir, 'profile.json'), JSON.stringify(nestedOnlyV2, null, 2));
    fs.writeFileSync(path.join(profDir, 'storage-state.json'), JSON.stringify({ cookies: [], origins: [] }));

    const opened = await openAccountProfile({
        key: 'v2nested@example.test',
        skipProbe: true,
        options: {
            profileId,
            profilesDir: dir,
            headless: false,
            expectedIdentitySha256: expectedSha,
            enforceCamoufoxVersion: false
        }
    });
    assert.equal(opened.reused, true);
    assert.equal(launches[launches.length - 1].config['window.outerWidth'], 1360);
    assert.equal(launches[launches.length - 1].config['window.outerHeight'], 900);
    await opened.session.stop();

    // Now tamper immutable.window on disk -> validateSpecBeforeLaunch must reject with 409 vault_identity_drift
    const tampered = structuredClone(nestedOnlyV2);
    tampered.immutable.window = [1440, 900];
    fs.writeFileSync(path.join(profDir, 'profile.json'), JSON.stringify(tampered, null, 2));

    assert.throws(
        () => validateSpecBeforeLaunch({
            profileSpec: tampered,
            expectedIdentitySha256: expectedSha,
            enforceCamoufoxVersion: false,
            throwOnError: true
        }),
        (err) => err?.status === 409 && err?.code === 'vault_identity_drift'
    );
});

// ---------------------------------------------------------------------------
// 6. Cloud Stream Runner & Desktop Server Ephemeral Vault Launcher Parity
// ---------------------------------------------------------------------------
test('Cloud stream viewport resolver and buildVaultEphemeralProfileLaunchConfig preserve parity for both new persisted window and legacy acct-* profiles', () => {
    // (a) New profile with persisted window [1360, 900] (no explicit screen)
    const newSpec = buildProfileSpecV2({
        id: 'acct-cloudnew01',
        os: 'windows',
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        window: [1360, 900],
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'Asia/Ho_Chi_Minh'
    });
    assert.deepEqual(
        resolveLockedViewportFromSpec(newSpec, { deviceId: 'acct-cloudnew01' }),
        { width: 1360, height: 900 }
    );

    // (b) Legacy acct-* profile with NO window/screen -> matches Mac/tp5 1360x900 fallback
    const legacySpec = {
        id: 'acct-8fe6c939ad4d',
        title: 'acct_ngxn514397@gmail.com',
        os: 'windows',
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'Asia/Ho_Chi_Minh'
    };
    assert.deepEqual(
        resolveLockedViewportFromSpec(legacySpec, { deviceId: 'acct-8fe6c939ad4d' }),
        { width: 1360, height: 900 }
    );

    // (c) Non-account empty spec keeps 1440x900 default (no regression)
    assert.deepEqual(resolveLockedViewportFromSpec({}), { width: 1440, height: 900 });

    // (d) Explicit screen spec still takes priority (no regression)
    assert.deepEqual(
        resolveLockedViewportFromSpec({ immutable: { screen: { width: 1512, height: 982 } } }),
        { width: 1512, height: 982 }
    );

    // (e) Desktop server buildVaultEphemeralProfileLaunchConfig parity (both new & legacy)
    assert.equal(typeof serverHooks?.buildVaultEphemeralProfileLaunchConfig, 'function');
    const builtNew = serverHooks.buildVaultEphemeralProfileLaunchConfig({
        deviceId: 'acct-cloudnew01',
        profileSpec: newSpec,
        profilesDir: isolatedProfilesDir,
        profileDir: path.join(isolatedProfilesDir, 'acct-cloudnew01'),
        storageStatePath: path.join(isolatedProfilesDir, 'acct-cloudnew01', 'storage-state.json')
    });
    assert.deepEqual(builtNew.profileData.window, [1360, 900]);

    const builtLegacy = serverHooks.buildVaultEphemeralProfileLaunchConfig({
        deviceId: 'acct-8fe6c939ad4d',
        profileSpec: legacySpec,
        profilesDir: isolatedProfilesDir,
        profileDir: path.join(isolatedProfilesDir, 'acct-8fe6c939ad4d'),
        storageStatePath: path.join(isolatedProfilesDir, 'acct-8fe6c939ad4d', 'storage-state.json')
    });
    assert.deepEqual(builtLegacy.profileData.window, [1360, 900]);
});
