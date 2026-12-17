import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import {
    QUOTA_FIXED_LIMIT_PREF,
    computeSpoofedQuotaFixedLimitKb,
    buildCoherentLaunchSpec
} from '../fingerprint/src/camoufox/launch-profile-builder.js';
import {
    USABLE_DEVICE_PRESET_CATALOG,
    resolveDeterministicDeviceProfile
} from '../fingerprint/src/camoufox/device-presets.js';
import {
    locateProfile,
    readProfileMetadata,
    writeProfileMetadata
} from '../fingerprint/src/camoufox/profile-storage.js';
import { ensureProfileStorage } from '../fingerprint/src/camoufox/client.js';

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-hw-coherence-audit-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_TEST_MODE = '1';
process.env.CAMOUFOX_DISABLE_TELEMETRY = '1';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const serverMod = await import('../fingerprint/desktop/server.mjs');
const { __serverTestHooks: hooks } = serverMod;

test.after(() => {
    try {
        hooks.flushPendingStateSync?.();
    } catch {}
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {}
});

test('computeSpoofedQuotaFixedLimitKb & buildCoherentLaunchSpec pin storage quota to spoofed storageGb instead of host disk', () => {
    assert.equal(computeSpoofedQuotaFixedLimitKb(64), 33_554_432);
    assert.equal(computeSpoofedQuotaFixedLimitKb(256), 134_217_728);
    assert.equal(computeSpoofedQuotaFixedLimitKb(512), 268_435_456);
    assert.equal(computeSpoofedQuotaFixedLimitKb(1024), 536_870_912);
    assert.equal(computeSpoofedQuotaFixedLimitKb(2048), 1_073_741_824);
    assert.equal(computeSpoofedQuotaFixedLimitKb(4096), 2_147_483_647);

    const mbp14M2Pro = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp14-m2-pro-10c-16g');
    const mbp16M4Max = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp16-m4-max-16c-128g');
    assert.ok(mbp14M2Pro && mbp16M4Max);

    const spec512 = buildCoherentLaunchSpec({
        preset: mbp14M2Pro,
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M5 Pro',
        headless: false,
        cloudMode: false
    });
    assert.equal(spec512.resolvedHardware.storageGb, 512);
    assert.equal(spec512.firefox_user_prefs[QUOTA_FIXED_LIMIT_PREF], 268_435_456);
    assert.notEqual(spec512.firefox_user_prefs[QUOTA_FIXED_LIMIT_PREF], 976_654_872);

    const spec4096 = buildCoherentLaunchSpec({
        preset: mbp16M4Max,
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M5 Pro',
        headless: false,
        cloudMode: false
    });
    assert.equal(spec4096.resolvedHardware.storageGb, 4096);
    assert.equal(spec4096.firefox_user_prefs[QUOTA_FIXED_LIMIT_PREF], 2_147_483_647);

    const specOverride = buildCoherentLaunchSpec({
        preset: mbp14M2Pro,
        overrides: { storage_gb: 1024 },
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M5 Pro',
        headless: false,
        cloudMode: false
    });
    assert.equal(specOverride.resolvedHardware.storageGb, 1024);
    assert.equal(specOverride.firefox_user_prefs[QUOTA_FIXED_LIMIT_PREF], 536_870_912);
});

test('buildCamoufoxLaunchBundle injects spoofed storageGb fixedLimit into mergedPrefs (both camoufox and fallback paths)', async () => {
    const preset512 = hooks.findPreset('mac-mbp14-m2-pro-10c-16g');
    const preset2048 = hooks.findPreset('mac-mbp16-m3-max-16c-64g');
    assert.ok(preset512 && preset2048);

    const profile512 = {
        id: 'camoufox-quota-512',
        persona_id: preset512.presetId,
        timezone: 'Asia/Tokyo',
        languages: ['en-US', 'en', 'ja'],
        overrides: {}
    };
    const geo512 = hooks.resolveProfileGeoAndLocale(profile512, preset512, null, { allowUnverifiedProxyGeo: true });
    const fallbackBundle512 = await hooks.buildCamoufoxLaunchBundle({
        profile: profile512,
        preset: preset512,
        proxy: null,
        relay: null,
        executablePath: null,
        browserMajor: '159',
        browserKind: 'firefox',
        geoLocale: geo512,
        headless: true,
        cloudMode: false
    });
    assert.equal(fallbackBundle512.firefoxUserPrefs[QUOTA_FIXED_LIMIT_PREF], 268_435_456);

    const profile2048 = {
        id: 'camoufox-quota-2048',
        persona_id: preset2048.presetId,
        timezone: 'Asia/Tokyo',
        languages: ['en-US', 'en', 'ja'],
        overrides: {}
    };
    const geo2048 = hooks.resolveProfileGeoAndLocale(profile2048, preset2048, null, { allowUnverifiedProxyGeo: true });
    const fallbackBundle2048 = await hooks.buildCamoufoxLaunchBundle({
        profile: profile2048,
        preset: preset2048,
        proxy: null,
        relay: null,
        executablePath: null,
        browserMajor: '159',
        browserKind: 'firefox',
        geoLocale: geo2048,
        headless: true,
        cloudMode: false
    });
    assert.equal(fallbackBundle2048.firefoxUserPrefs[QUOTA_FIXED_LIMIT_PREF], 1_073_741_824);

    // Also test the real Camoufox SDK launchOptions() + CAMOU_PREFS_* env pipeline when Camoufox binary is installed
    const candidates = hooks.discoverInstalledCamoufoxCandidates?.() || [];
    const camouExecutable = candidates.find((c) => c?.executable && fs.existsSync(c.executable))?.executable || null;
    if (camouExecutable) {
        const realBundle512 = await hooks.buildCamoufoxLaunchBundle({
            profile: profile512,
            preset: preset512,
            proxy: null,
            relay: null,
            executablePath: camouExecutable,
            browserMajor: '159',
            browserKind: 'camoufox',
            geoLocale: geo512,
            headless: true,
            cloudMode: false
        });
        assert.equal(realBundle512.firefoxUserPrefs[QUOTA_FIXED_LIMIT_PREF], 268_435_456);
        const prefEnvJson512 = Object.keys(realBundle512.env)
            .filter((k) => k.startsWith('CAMOU_PREFS_'))
            .sort((a, b) => Number(a.split('_').pop()) - Number(b.split('_').pop()))
            .map((k) => realBundle512.env[k])
            .join('');
        const parsedEnvPrefs512 = JSON.parse(prefEnvJson512);
        assert.equal(parsedEnvPrefs512[QUOTA_FIXED_LIMIT_PREF], 268_435_456);

        // Verify taller-screen preset (2560x1440 Mac Studio) on a 1728x1117 macOS host monitor does NOT leak outerHeight=993 (1117-124) or 1117
        const desktopReq = createRequire(new URL('../fingerprint/desktop/server.mjs', import.meta.url));
        const utilsMod = await import(pathToFileURL(desktopReq.resolve('camoufox/dist/utils.js')).href);
        const origGetScreenCons = utilsMod.utilsDeps.getScreenCons;
        const origLargestDisplay = utilsMod.utilsDeps.largestDisplay;
        const origOsName = utilsMod.utilsDeps.osName;
        utilsMod.utilsDeps.osName = () => 'mac';
        utilsMod.utilsDeps.largestDisplay = () => ({ width: 1728, height: 1117 });
        utilsMod.utilsDeps.getScreenCons = () => ({ maxWidth: 1728, maxHeight: 1117 });
        try {
            const studioPreset = hooks.findPreset('mac-studio-m2-ultra-24c-128g');
            const studioProf = {
                id: 'camoufox-studio-2560x1440',
                persona_id: studioPreset.presetId,
                timezone: 'Asia/Tokyo',
                languages: ['en-US', 'en', 'ja'],
                overrides: {}
            };
            const studioGeo = hooks.resolveProfileGeoAndLocale(studioProf, studioPreset, null, { allowUnverifiedProxyGeo: true });
            const headedStudioBundle = await hooks.buildCamoufoxLaunchBundle({
                profile: studioProf,
                preset: studioPreset,
                proxy: null,
                relay: null,
                executablePath: camouExecutable,
                browserMajor: '159',
                browserKind: 'camoufox',
                geoLocale: studioGeo,
                headless: false,
                cloudMode: false
            });
            assert.equal(headedStudioBundle.geometry.screen.width, 2560);
            assert.equal(headedStudioBundle.geometry.screen.height, 1440);
            assert.equal(headedStudioBundle.geometry.window.outerWidth, 1440);
            assert.equal(headedStudioBundle.geometry.window.outerHeight, 900);
            assert.notEqual(headedStudioBundle.geometry.window.outerHeight, 993);
        } finally {
            utilsMod.utilsDeps.getScreenCons = origGetScreenCons;
            utilsMod.utilsDeps.largestDisplay = origLargestDisplay;
            utilsMod.utilsDeps.osName = origOsName;
        }
    }
});

test('syncDiskProfileMetadata & healDriftedLocalProfilesMetadata heal stale host hardwareProfile while respecting immutable lock', () => {
    const m5ProPreset = hooks.findPreset('mac-mbp16-m5-pro-18c-64g') || USABLE_DEVICE_PRESET_CATALOG.find((p) => /M5 Pro/i.test(p.cpuModel));
    const m3MaxPreset = hooks.findPreset('mac-mbp16-m3-max-16c-64g');
    const winPreset = hooks.findPreset('win-thinkpad-x1-gen11-i7-32g') || USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows');
    assert.ok(m5ProPreset && m3MaxPreset && winPreset);

    const driftedId = 'camoufox-drifted-m5-to-m3';
    ensureProfileStorage(driftedId, isolatedProfilesDir);
    const loc = locateProfile(driftedId, isolatedProfilesDir, true);
    const seedMeta = resolveDeterministicDeviceProfile(driftedId, {
        os: 'macos',
        presetId: m5ProPreset.presetId,
        country: 'JP',
        language: ['en-US', 'en', 'ja'],
        timeZone: 'Asia/Tokyo'
    });
    // Simulate historical partial update where presetId changed to M3 Max but hardwareProfile stayed on M5 Pro
    writeProfileMetadata(path.join(loc.profileDir, 'profile.json'), {
        id: driftedId,
        profileId: driftedId,
        title: 'old_account@example.com',
        os: 'macos',
        presetId: m3MaxPreset.presetId,
        deviceModel: m5ProPreset.deviceModel,
        deviceName: seedMeta.deviceName,
        macAddress: seedMeta.macAddress,
        hardwareProfile: { ...seedMeta.hardwareProfile },
        locale: 'en-US',
        timezoneId: 'Asia/Tokyo'
    });

    // Also create an immutable V2 profile that MUST NOT be mutated
    const immId = 'camoufox-immutable-v2';
    ensureProfileStorage(immId, isolatedProfilesDir);
    const immLoc = locateProfile(immId, isolatedProfilesDir, true);
    writeProfileMetadata(path.join(immLoc.profileDir, 'profile.json'), {
        schemaVersion: 2,
        vaultManaged: true,
        id: immId,
        profileId: immId,
        os: 'macos',
        presetId: m5ProPreset.presetId,
        deviceModel: m5ProPreset.deviceModel,
        hardwareProfile: { ...seedMeta.hardwareProfile }
    });

    const mockState = {
        profiles: [
            {
                id: driftedId,
                name: 'updated_label',
                persona_id: m3MaxPreset.presetId,
                timezone: 'Asia/Tokyo',
                languages: ['en-US', 'en', 'ja'],
                overrides: {}
            },
            {
                id: immId,
                name: 'immutable_label',
                persona_id: m3MaxPreset.presetId,
                timezone: 'Asia/Tokyo',
                languages: ['en-US', 'en', 'ja'],
                overrides: {}
            }
        ],
        proxies: []
    };

    const healedIds = hooks.healDriftedLocalProfilesMetadata(mockState, isolatedProfilesDir);
    assert.deepEqual(healedIds, [driftedId]);

    const healedDisk = readProfileMetadata(loc);
    assert.equal(healedDisk.presetId, m3MaxPreset.presetId);
    assert.equal(healedDisk.deviceModel, m3MaxPreset.deviceModel);
    assert.equal(healedDisk.hardwareProfile.deviceModel, m3MaxPreset.deviceModel);
    assert.equal(healedDisk.hardwareProfile.cpuModel, m3MaxPreset.cpuModel);
    assert.equal(healedDisk.hardwareProfile.gpuModel, m3MaxPreset.gpuModel);
    assert.equal(healedDisk.hardwareProfile.osVersion, m3MaxPreset.osVersion);
    assert.equal(healedDisk.hardwareProfile.storageGb, m3MaxPreset.storageGb);
    assert.equal(healedDisk.deviceName, seedMeta.deviceName, 'same-OS preset switch preserves deterministic Mac hostname');
    assert.equal(healedDisk.macAddress, seedMeta.macAddress, 'same-OS preset switch preserves deterministic Mac OUI');

    // Cross-OS switch (macOS -> Windows) must regenerate Windows hostname & NIC MAC OUI
    const winProfile = {
        id: driftedId,
        name: 'win_switched',
        persona_id: winPreset.presetId,
        timezone: 'Asia/Tokyo',
        languages: ['en-US', 'en', 'ja'],
        overrides: {}
    };
    const winGeo = hooks.resolveProfileGeoAndLocale(winProfile, winPreset, null, { allowUnverifiedProxyGeo: true });
    hooks.syncDiskProfileMetadata(isolatedProfilesDir, winProfile, winPreset, winGeo, null);
    const winDisk = readProfileMetadata(loc);
    assert.equal(winDisk.os, 'windows');
    assert.equal(winDisk.deviceModel, winPreset.deviceModel);
    assert.equal(winDisk.hardwareProfile.cpuModel, winPreset.cpuModel);
    assert.notEqual(winDisk.deviceName, seedMeta.deviceName, 'cross-OS switch must not keep MacBook hostname on Windows');

    // Verify immutable V2 profile remained untouched
    const immDisk = readProfileMetadata(immLoc);
    assert.equal(immDisk.presetId, m5ProPreset.presetId);
    assert.equal(immDisk.hardwareProfile.cpuModel, m5ProPreset.cpuModel);
});

test('WebGPU blacklist policy blocks mismatched Apple Silicon tiers/gens, upstream Windows GPU mismatch, and heterogeneous canvasNoise', () => {
    const m2ProPreset = hooks.findPreset('mac-mbp14-m2-pro-10c-16g');
    const m5BasePreset = hooks.findPreset('mac-mbp14-m5-10c-24g');
    const m5ProPreset = hooks.findPreset('mac-mbp16-m5-pro-18c-64g');
    const winRtxPreset = hooks.findPreset('win-desktop-i9-14900k-rtx4090-64g') || USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'windows');
    const intelMacPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'macos' && p.architecture === 'x86');
    assert.ok(m2ProPreset && m5BasePreset && m5ProPreset && winRtxPreset);

    const hostM5Pro = { gen: 5, tier: 'pro', brand: 'Apple M5 Pro' };
    assert.equal(
        hooks.resolveHostWebgpuBlacklistPolicy({
            preset: m2ProPreset,
            hostPlatform: 'darwin',
            hostAppleInfo: hostM5Pro
        }).webgpuBlacklistCode,
        4,
        'M5 Pro host must block WebGPU (4) when spoofing M2 Pro'
    );
    assert.equal(
        hooks.resolveHostWebgpuBlacklistPolicy({
            preset: m5BasePreset,
            hostPlatform: 'darwin',
            hostAppleInfo: hostM5Pro
        }).webgpuBlacklistCode,
        4,
        'M5 Pro host must block WebGPU (4) when spoofing base M5'
    );
    assert.equal(
        hooks.resolveHostWebgpuBlacklistPolicy({
            preset: m5ProPreset,
            hostPlatform: 'darwin',
            hostAppleInfo: hostM5Pro
        }).webgpuBlacklistCode,
        1,
        'M5 Pro host allows WebGPU (1) only on exact M5 Pro SKU match'
    );
    assert.equal(
        hooks.resolveHostWebgpuBlacklistPolicy({
            preset: winRtxPreset,
            hostPlatform: 'win32',
            upstreamBlacklistCode: 4
        }).webgpuBlacklistCode,
        4,
        'win32 host must preserve upstream Camoufox GPU mismatch block (4)'
    );

    if (intelMacPreset) {
        const intelOnArmSpec = buildCoherentLaunchSpec({
            preset: intelMacPreset,
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M5 Pro',
            headless: false,
            cloudMode: false
        });
        assert.equal(intelOnArmSpec.canvas_noise, true);
        assert.equal(intelOnArmSpec.firefox_user_prefs['gfx.blacklist.webgpu'], 4);
    }
});

test('appendStudioRuntimeLog & persistProfileSelfAuditSnapshot write 0600 files with PII and host hardware redacted', () => {
    const auditProfId = 'camoufox-audit-persist';
    ensureProfileStorage(auditProfId, isolatedProfilesDir);

    const logPath = hooks.appendStudioRuntimeLog(
        'info',
        'self-audit',
        '[camoufox-audit-persist] Self-audit 18/18 PASS',
        {
            profileId: auditProfId,
            presetId: 'mac-mbp14-m2-pro-10c-16g',
            accountEmail: 'secret_user@example.com',
            password: 'super_secret_password',
            totp: 'JBSWY3DPEHPK3PXP',
            hostCpuModel: 'Apple M5 Pro',
            quotaFixedLimitKb: 268_435_456,
            allPassed: true
        },
        { forceInTest: true }
    );
    assert.ok(logPath && fs.existsSync(logPath));
    const logContent = fs.readFileSync(logPath, 'utf8');
    assert.ok(logContent.includes('268435456'));
    assert.ok(!logContent.includes('secret_user@example.com'));
    assert.ok(!logContent.includes('super_secret_password'));
    assert.ok(!logContent.includes('JBSWY3DPEHPK3PXP'));
    assert.ok(!logContent.includes('Apple M5 Pro'));

    const snapPath = hooks.persistProfileSelfAuditSnapshot(isolatedProfilesDir, auditProfId, {
        profileId: auditProfId,
        presetId: 'mac-mbp14-m2-pro-10c-16g',
        status: 'ok',
        passedCount: 18,
        totalCount: 18,
        allPassed: true,
        account_email: 'secret_user@example.com',
        proxyPassword: 'proxy_secret_password'
    });
    assert.ok(snapPath && fs.existsSync(snapPath));
    const snapJson = JSON.parse(fs.readFileSync(snapPath, 'utf8'));
    assert.equal(snapJson.allPassed, true);
    assert.equal(snapJson.account_email, '[Redacted]');
    assert.equal(snapJson.proxyPassword, '[Redacted]');
});
