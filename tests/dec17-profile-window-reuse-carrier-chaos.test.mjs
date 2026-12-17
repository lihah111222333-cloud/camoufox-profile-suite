// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-Seeded Chaos & Specification Oracle Suite for Dec 16-17 Fixes
// (Commits 285cae8 v1.0.141 & 3158b38 v1.0.136 + AGENTS.md §5, §7, §9, §10):
//   1. Creation window geometry persistence (windowWidth/windowHeight/viewport/screen/DPR)
//      vs legacy 1360x900 profile reuse parity, non-mutating frozen identitySha256,
//      corrupted/partial metadata recovery, headed monitor fail-closed guard,
//      and local open-account.mjs / cloud vault-stream-runner / desktop server parity.
//   2. Same-city carrier drift & exit rebind invariants (AGENTS.md §7 & §9 & §10):
//      same country + same city allowed across carrier drift, cross-city/cross-country/SN
//      drift blocked, max 1 exit-rebind preserving prevExit/prevIp/prevOrg/prevCity,
//      rolling 7-day <= 2 final accounts per actual exitIp strictly enforced across SNs
//      and ALLOW_USED_EXIT=1, and exclusive tunnel + exit-ip atomic resource lease locks.
//   3. Account creation timestamps (createdAt fallback/normalization), full credential
//      export (email----password----totp_secret----refresh_token / bundle resilience /
//      zero PII & secret leakage), and used/unused/has_rt_unused filter state transitions
//      under randomized concurrent/interleaved store mutations.
//
// 100% isolated on 127.0.0.1 loopback + os.tmpdir() (0 external network calls,
// 0 real browser launches, 0 real farm/state or ops/cloud-server/data touches).

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = fs.realpathSync(path.resolve(__dirname, '..'));
const CRED_MOD_REALPATH = fs.realpathSync(path.join(REPO_ROOT, 'farm', 'core', 'credentials.mjs'));
const CLIENT_JS_REALPATH = fs.realpathSync(path.join(REPO_ROOT, 'fingerprint', 'src', 'camoufox', 'client.js'));
const OPEN_ACCOUNT_REALPATH = fs.realpathSync(path.join(REPO_ROOT, 'ops', 'scripts', 'open-account.mjs'));
const REBIND_EXIT_REALPATH = fs.realpathSync(path.join(REPO_ROOT, 'ops', 'scripts', 'rebind-exit.mjs'));

// Snapshot pre-test existence of repo runtime directories to prove zero touches at teardown.
const REPO_FARM_STATE_PATH = path.join(REPO_ROOT, 'farm', 'state');
const REPO_CLOUD_DATA_PATH = path.join(REPO_ROOT, 'ops', 'cloud-server', 'data');
const repoFarmStateExistedBefore = fs.existsSync(REPO_FARM_STATE_PATH);
const repoCloudDataExistedBefore = fs.existsSync(REPO_CLOUD_DATA_PATH);

// ---------------------------------------------------------------------------
// 0. Strict Environment Snapshot & Isolation BEFORE Importing Production Code
// ---------------------------------------------------------------------------
const ENV_KEYS = [
    'NODE_ENV',
    'PING0_GATE',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_VAULT_STATE_DIR',
    'CAMOUFOX_STORAGE_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'CAMOUFOX_STATE_DIR',
    'CAMOUFOX_FARM_STATE_DIR',
    'CAMOUFOX_FARM_ROOT',
    'CAMOUFOX_TUNNELS_JSON',
    'CAMOUFOX_LOCK_DIR',
    'CAMOUFOX_LOCK_BACKEND',
    'CAMOUFOX_ACCOUNT_STORE_MODE',
    'FARM_HEADLESS',
    'CAMOUFOX_HEADLESS',
    'FARM_OS',
    'FARM_NETD_ENCRYPTED_DNS',
    'CAMERA_INJECT_URL',
    'CAMOUFOX_TEST_HOOKS',
    'PHONE_EDGE_BASE',
    'V_EMAIL',
    'V_SN',
    'V_ALLOW_IP_CHANGE',
    'V_SWITCH_SAME_CITY_TUNNEL'
];
const savedEnv = new Map(
    ENV_KEYS.map((k) => [k, Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined])
);

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dec17-win-carrier-chaos-')));
const isolatedStateDir = path.join(tmpRoot, 'app-state');
const isolatedFarmRoot = path.join(tmpRoot, 'farm');
const isolatedFarmStateDir = path.join(isolatedFarmRoot, 'state');
const isolatedFarmCoreDir = path.join(isolatedFarmRoot, 'core');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
const isolatedLockDir = path.join(tmpRoot, 'locks');

for (const dir of [isolatedStateDir, isolatedFarmStateDir, isolatedFarmCoreDir, isolatedProfilesDir, isolatedLockDir]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}
fs.symlinkSync(CRED_MOD_REALPATH, path.join(isolatedFarmCoreDir, 'credentials.mjs'));

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_VAULT_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_FARM_STATE_DIR = isolatedFarmStateDir;
process.env.CAMOUFOX_FARM_ROOT = isolatedFarmRoot;
process.env.CAMOUFOX_TUNNELS_JSON = path.join(isolatedFarmStateDir, 'tunnels.json');
process.env.CAMOUFOX_LOCK_DIR = isolatedLockDir;
process.env.CAMOUFOX_LOCK_BACKEND = 'file';
process.env.CAMOUFOX_ACCOUNT_STORE_MODE = 'local';
process.env.FARM_NETD_ENCRYPTED_DNS = '0';
process.env.CAMOUFOX_TEST_HOOKS = '1';
delete process.env.CAMERA_INJECT_URL;
delete process.env.FARM_HEADLESS;
delete process.env.CAMOUFOX_HEADLESS;
delete process.env.FARM_OS;
delete process.env.V_EMAIL;
delete process.env.V_SN;
delete process.env.V_ALLOW_IP_CHANGE;
delete process.env.V_SWITCH_SAME_CITY_TUNNEL;

// Import real production modules AFTER environment isolation
const client = await import('../fingerprint/src/camoufox/client.js');
const launchBuilderMod = await import('../fingerprint/src/camoufox/launch-profile-builder.js');
const accountProfileMod = await import('../farm/core/account-profile.mjs');
const profileSpecV2Mod = await import('../farm/core/profile-spec-v2.mjs');
const resourceLockMod = await import('../farm/core/resource-lock.mjs');
const credentialsMod = await import('../farm/core/credentials.mjs');
const vaultStreamRunnerMod = await import('../ops/cloud-server/vault-stream-runner.mjs');
const accountManagerStoreMod = await import('../fingerprint/desktop/account-manager-store.mjs');
const desktopServerMod = await import('../fingerprint/desktop/server.mjs');

const { validateFinalCamouConfig } = launchBuilderMod;
const {
    DEFAULT_LEGACY_ACCOUNT_WINDOW,
    extractPersistedWindowSpec,
    extractPersistedScreenSpec,
    resolveAccountReuseWindow,
    hasFrozenProfileIdentity,
    profileIdForAccount,
    listNativeProfiles,
    openAccountProfile,
    openAccountBrowser,
    inspectProfileLease,
    judgeExit
} = accountProfileMod;
const {
    buildProfileSpecV2,
    computeIdentitySha256,
    validateSpecBeforeLaunch,
    assertNoIdentityDrift
} = profileSpecV2Mod;
const {
    acquireResource,
    acquireResources,
    releaseResources,
    lockKeys
} = resourceLockMod;
const {
    persistCredentials,
    loadCredentials,
    hasFullCredentials
} = credentialsMod;
const { resolveLockedViewportFromSpec } = vaultStreamRunnerMod;
const {
    createAccountManagerStore,
    stripLedgerSecrets,
    normalizeEmail
} = accountManagerStoreMod;
const serverHooks = desktopServerMod.__serverTestHooks || desktopServerMod.default?.__serverTestHooks;

// ---------------------------------------------------------------------------
// 1. Deterministic Seeded PRNG & Resource / Rejection Hygiene Tracking
// ---------------------------------------------------------------------------
const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261217;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261217;
})();

function createRng(seed) {
    let a = (seed >>> 0) || 1;
    return () => {
        a = (a + 0x6D2B79F5) >>> 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function randInt(rng, min, max) {
    return min + Math.floor(rng() * (max - min + 1));
}

function pick(rng, list) {
    return list[Math.floor(rng() * list.length)];
}

function shuffleInPlace(rng, arr) {
    for (let i = arr.length - 1; i > 0; i -= 1) {
        const j = Math.floor(rng() * (i + 1));
        const tmp = arr[i];
        arr[i] = arr[j];
        arr[j] = tmp;
    }
    return arr;
}

const cleanups = new Set();
function trackCleanup(fn) {
    cleanups.add(fn);
    return fn;
}

const unhandledRejections = [];
const onUnhandledRejection = (err) => unhandledRejections.push(err);
process.on('unhandledRejection', onUnhandledRejection);

let subdirCounter = 0;
function makeIsolatedSubdir(prefix) {
    subdirCounter += 1;
    const dir = path.join(tmpRoot, `${prefix}-${CHAOS_SEED}-${subdirCounter}`);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    return dir;
}

test.after(async () => {
    process.off('unhandledRejection', onUnhandledRejection);
    for (const fn of [...cleanups]) {
        cleanups.delete(fn);
        try { await fn(); } catch { /* ignore */ }
    }
    try { await client.stopAllActiveProfiles('dec17-chaos-cleanup'); } catch { /* ignore */ }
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

    assert.equal(
        fs.existsSync(REPO_FARM_STATE_PATH),
        repoFarmStateExistedBefore,
        'Chaos test must NEVER create or mutate repo farm/state directory'
    );
    assert.equal(
        fs.existsSync(REPO_CLOUD_DATA_PATH),
        repoCloudDataExistedBefore,
        'Chaos test must NEVER create or mutate repo ops/cloud-server/data directory'
    );
    assert.equal(
        unhandledRejections.length,
        0,
        `Unhandled rejections detected: ${unhandledRejections.map((e) => e?.message || String(e)).join('; ')}`
    );
});

/**
 * Install an in-memory mock Camoufox engine into `fingerprint/src/camoufox/client.js`
 * that records every launch configuration and enforces the exact headed monitor fit
 * formula from `camoufox/dist/utils.js:1765-1777`.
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

// ===========================================================================
// PILLAR 1: Creation Window Geometry Persistence vs Legacy 1360x900 Parity
// ===========================================================================

test(`Chaos 1A (seed=${CHAOS_SEED}) [285cae8]: Creation window geometry persistence (tuple/object/float/DPR/screen), non-drifting reuse under conflicting caller overrides, and headed monitor fail-closed guard`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1A110001);
    const dir = makeIsolatedSubdir('p1a-profiles');

    const presets = [
        { presetId: 'win-dell-xps16-9640-rtx4070-32g', os: 'windows', shortOs: 'win', screenW: 1920, screenH: 1200 },
        { presetId: 'win-thinkpad-x1-gen11-i7-32g', os: 'windows', shortOs: 'win', screenW: 1920, screenH: 1200 },
        { presetId: 'win-desktop-i7-13700k-rtx4070-32g', os: 'windows', shortOs: 'win', screenW: 2560, screenH: 1440 },
        { presetId: 'lin-thinkpad-t14-gen4-amd-32g', os: 'linux', shortOs: 'lin', screenW: 1920, screenH: 1200 }
    ];
    const locales = ['en-US', 'vi-VN', 'ja-JP', 'de-DE'];
    const timezones = ['Asia/Ho_Chi_Minh', 'America/New_York', 'Asia/Tokyo', 'Europe/Berlin'];

    // 1) 24 full-lifecycle create -> reuse (no window) -> reuse (conflicting override) -> optional migration trials
    for (let i = 0; i < 24; i += 1) {
        const preset = pick(rng, presets);
        const maxOuterH = preset.screenH - 120; // stays cleanly within OS availHeight so outer dimensions are unclamped
        const w = randInt(rng, 1024, Math.min(1680, preset.screenW - 82));
        const h = randInt(rng, 680, Math.min(1020, maxOuterH - 2));
        const fracModes = [
            { useObjectForm: false, dx: 0, dy: 0 },
            { useObjectForm: false, dx: 0.4, dy: 0.25 },
            { useObjectForm: false, dx: 0.5, dy: 0.7 },
            { useObjectForm: false, dx: 0.7, dy: 0.5 },
            { useObjectForm: true, dx: 0.35, dy: 0.25 },
            { useObjectForm: true, dx: 0.5, dy: 0.7 }
        ];
        const fracMode = fracModes[i % fracModes.length];
        const useObjectForm = fracMode.useObjectForm;
        const rawOuterW = w + fracMode.dx;
        const rawOuterH = h + fracMode.dy;
        const expectedW = Math.round(rawOuterW);
        const expectedH = Math.round(rawOuterH);
        const withExplicitScreen = rng() < 0.3;
        const explicitDpr = withExplicitScreen ? pick(rng, [1, 1.25, 1.5, 2]) : null;

        const inputWindow = useObjectForm
            ? {
                  outerWidth: rawOuterW,
                  outerHeight: rawOuterH,
                  screenX: randInt(rng, 0, 40) + (i % 2 === 1 ? 0.5 : 0),
                  screenY: randInt(rng, 0, 30) + (i % 2 === 1 ? 0.7 : 0),
                  ...(explicitDpr ? { devicePixelRatio: explicitDpr } : {})
              }
            : [rawOuterW, rawOuterH];

        const inputScreen = withExplicitScreen
            ? {
                  width: preset.screenW,
                  height: preset.screenH,
                  availWidth: preset.screenW,
                  availHeight: preset.screenH - 48,
                  colorDepth: 24,
                  pixelDepth: 24,
                  devicePixelRatio: explicitDpr
              }
            : undefined;

        // Generous monitor for normal lifecycle checks (monitor overflow tested separately below)
        const { launches } = installMockCamoufox({ monitorMaxWidth: 5120, monitorMaxHeight: 2880 });
        const email = `create.win.${CHAOS_SEED}.${i}@example.test`;
        const locale = pick(rng, locales);
        const timezoneId = pick(rng, timezones);

        const created = await openAccountBrowser({
            email,
            profilesDir: dir,
            skipProbe: true,
            options: {
                os: preset.os,
                presetId: preset.presetId,
                geoip: false,
                headless: false,
                locale,
                timezoneId,
                window: inputWindow,
                ...(inputScreen ? { screen: inputScreen } : {})
            }
        });
        assert.equal(created.reused, false);

        const metaPath = path.join(dir, created.nativeProfileId, 'profile.json');
        const diskSpec = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        assert.equal(hasFrozenProfileIdentity(diskSpec), true);

        if (useObjectForm) {
            assert.equal(diskSpec.window.outerWidth, expectedW);
            assert.equal(diskSpec.window.outerHeight, expectedH);
            assert.equal(diskSpec.window.screenX, Math.round(inputWindow.screenX));
            assert.equal(diskSpec.window.screenY, Math.round(inputWindow.screenY));
        } else {
            assert.deepEqual(diskSpec.window, [expectedW, expectedH]);
        }
        if (!withExplicitScreen) {
            assert.equal(diskSpec.screen, undefined, 'createProfile must not synthesize diskSpec.screen when omitted');
        } else {
            assert.equal(diskSpec.screen.width, preset.screenW);
            assert.equal(diskSpec.screen.height, preset.screenH);
            assert.equal(diskSpec.screen.devicePixelRatio, explicitDpr);
        }

        const v2 = buildProfileSpecV2(diskSpec);
        const frozenSha = computeIdentitySha256(diskSpec);
        assert.equal(v2.hashes.identitySha256, frozenSha);

        const createLaunch = launches[launches.length - 1];
        assert.equal(createLaunch.config['window.outerWidth'], expectedW);
        assert.equal(createLaunch.config['window.outerHeight'], expectedH);
        assert.equal(createLaunch.config['screen.width'], preset.screenW);
        assert.equal(createLaunch.config['screen.height'], preset.screenH);
        assert.ok(
            createLaunch.config['window.outerHeight'] - createLaunch.config['window.innerHeight'] >= 86,
            'Browser chrome height invariant (>= 86px) must hold'
        );
        if (explicitDpr) {
            assert.equal(createLaunch.config['window.devicePixelRatio'], explicitDpr);
            assert.equal(Number(createLaunch.firefox_user_prefs['layout.css.devPixelsPerPx']), explicitDpr);
        }
        const coherence = validateFinalCamouConfig(createLaunch.config, preset.shortOs, {
            firefoxUserPrefs: createLaunch.firefox_user_prefs
        });
        assert.equal(coherence.ok, true, `Coherence oracle failed on create: ${JSON.stringify(coherence.violations)}`);
        await created.session.stop();

        // Reuse #1: open-account style (NO window/os/locale/timezoneId passed) -> 0px outer/inner discrepancy even for .5/.7 creation floats
        const reusedPlain = await openAccountBrowser({
            email,
            profilesDir: dir,
            skipProbe: true,
            options: {
                headless: false,
                expectedIdentitySha256: frozenSha
            }
        });
        assert.equal(reusedPlain.reused, true);
        const reuseLaunch1 = launches[launches.length - 1];
        assert.equal(reuseLaunch1.config['window.outerWidth'], expectedW, 'Reuse without window must match creation outerWidth with 0px discrepancy');
        assert.equal(reuseLaunch1.config['window.outerHeight'], expectedH, 'Reuse without window must match creation outerHeight with 0px discrepancy');
        assert.equal(reuseLaunch1.config['window.innerWidth'], createLaunch.config['window.innerWidth']);
        assert.equal(reuseLaunch1.config['window.innerHeight'], createLaunch.config['window.innerHeight']);
        assert.equal(reuseLaunch1.config['window.screenX'], createLaunch.config['window.screenX']);
        assert.equal(reuseLaunch1.config['window.screenY'], createLaunch.config['window.screenY']);
        assert.equal(reuseLaunch1.config['screen.width'], preset.screenW);
        assert.equal(reuseLaunch1.config['screen.height'], preset.screenH);
        assert.equal(reuseLaunch1.config['window.devicePixelRatio'], createLaunch.config['window.devicePixelRatio']);
        await reusedPlain.session.stop();

        // Reuse #2: conflicting caller window/locale/timezoneId/os override MUST be ignored (frozen identity wins)
        const conflictW = expectedW === 1440 ? 1280 : 1440;
        const conflictH = expectedH === 860 ? 760 : 860;
        const reusedConflict = await openAccountBrowser({
            email,
            profilesDir: dir,
            skipProbe: true,
            options: {
                headless: false,
                os: preset.os === 'windows' ? 'linux' : 'windows',
                locale: 'fr-FR',
                timezoneId: 'Europe/Paris',
                window: [conflictW, conflictH],
                expectedIdentitySha256: frozenSha
            }
        });
        assert.equal(reusedConflict.reused, true);
        const reuseLaunch2 = launches[launches.length - 1];
        assert.equal(reuseLaunch2.config['window.outerWidth'], expectedW, 'Conflicting caller window override must be ignored');
        assert.equal(reuseLaunch2.config['window.outerHeight'], expectedH);
        const diskAfterConflict = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        assert.equal(
            computeIdentitySha256(diskAfterConflict),
            frozenSha,
            'identitySha256 on disk must never drift under conflicting caller reuse options'
        );
        await reusedConflict.session.stop();

        // Verify resolveAccountReuseWindow allowIdentityMigration contract
        const migDenied = resolveAccountReuseWindow({
            profileId: created.nativeProfileId,
            persistedSpec: diskAfterConflict,
            callerWindow: [conflictW, conflictH],
            allowIdentityMigration: false
        });
        assert.equal(migDenied.source, 'persisted');
        const migAllowed = resolveAccountReuseWindow({
            profileId: created.nativeProfileId,
            persistedSpec: diskAfterConflict,
            callerWindow: [conflictW, conflictH],
            allowIdentityMigration: true
        });
        assert.equal(migAllowed.source, 'migration-override');
        assert.deepEqual(migAllowed.window, [conflictW, conflictH]);
    }

    // 2) Headed monitor constraint fail-closed matrix (Width & Height axes + DPR scaling >1x)
    const monitorCases = [
        { monitorMaxWidth: 1728, monitorMaxHeight: 1117, window: [1920, 1040], dpr: 1, expectedAxis: 'Width', reqWin: 1920, reqPx: 1920 },
        { monitorMaxWidth: 1920, monitorMaxHeight: 900, window: [1360, 1020], dpr: 1, expectedAxis: 'Height', reqWin: 1020, reqPx: 1020 },
        { monitorMaxWidth: 1728, monitorMaxHeight: 1117, window: [1200, 800], dpr: 1.5, expectedAxis: 'Width', reqWin: 1200, reqPx: 1800 },
        { monitorMaxWidth: 2560, monitorMaxHeight: 1440, window: [1200, 800], dpr: 2, expectedAxis: 'Height', reqWin: 800, reqPx: 1600 }
    ];
    for (let mIdx = 0; mIdx < monitorCases.length; mIdx += 1) {
        const mc = monitorCases[mIdx];
        const { launches } = installMockCamoufox({
            monitorMaxWidth: mc.monitorMaxWidth,
            monitorMaxHeight: mc.monitorMaxHeight
        });
        const profileId = `acct-monfit${CHAOS_SEED.toString(16).slice(0, 4)}${mIdx}`;
        const profDir = path.join(dir, profileId);
        fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });
        const spec = {
            id: profileId,
            profileId,
            title: `acct_mon_${mIdx}@example.test`,
            os: 'windows',
            geoip: false,
            presetId: 'win-desktop-i7-13700k-rtx4070-32g', // 2560x1440 screen so window isn't clamped by screen
            window: mc.window,
            ...(mc.dpr !== 1
                ? {
                      screen: {
                          width: 2560,
                          height: 1440,
                          availWidth: 2560,
                          availHeight: 1392,
                          devicePixelRatio: mc.dpr
                      }
                  }
                : {}),
            resolvedLocale: 'en-US',
            resolvedTimezoneId: 'America/New_York'
        };
        fs.writeFileSync(path.join(profDir, 'profile.json'), JSON.stringify(spec, null, 2), { mode: 0o600 });
        fs.writeFileSync(path.join(profDir, 'storage-state.json'), JSON.stringify({ cookies: [], origins: [] }), { mode: 0o600 });

        await assert.rejects(
            () => openAccountProfile({
                key: `mon_${mIdx}@example.test`,
                skipProbe: true,
                options: { profileId, profilesDir: dir, headless: false }
            }),
            (err) => {
                assert.equal(err?.code, 'ERR_CAMOUFOX_MONITOR_TOO_SMALL');
                assert.equal(err?.monitorConstraint?.axis, mc.expectedAxis);
                assert.equal(err?.monitorConstraint?.requiredWindowSize, mc.reqWin);
                assert.equal(err?.monitorConstraint?.displayScale, mc.dpr);
                assert.equal(err?.monitorConstraint?.requiredPixels, mc.reqPx);
                assert.match(String(err?.message || ''), /Refusing to silently shrink/i);
                return true;
            }
        );
        assert.equal(launches.length, 1, 'Monitor fit failure MUST fail closed without retrying a shrunk fingerprint');

        // Pre-spawn validation failure MUST roll back ~native-exit-unconfirmed & lease so SAME profileId can immediately launch headless: true in the SAME process!
        const leaseStateAfterPreSpawnFail = inspectProfileLease(profileId, { profilesDir: dir });
        assert.equal(
            leaseStateAfterPreSpawnFail.status,
            'missing',
            'Pre-spawn ERR_CAMOUFOX_MONITOR_TOO_SMALL must release lease and clear ~native-exit-unconfirmed'
        );
        assert.equal(
            fs.existsSync(path.join(dir, '.camoufox-leases~', profileId, '~native-exit-unconfirmed')),
            false
        );

        const headlessOpened = await openAccountProfile({
            key: `mon_${mIdx}@example.test`,
            skipProbe: true,
            options: { profileId, profilesDir: dir, headless: true }
        });
        assert.equal(headlessOpened.reused, true);
        assert.equal(headlessOpened.profileId, profileId);
        assert.equal(headlessOpened.session.profileId, profileId);
        assert.equal(launches[launches.length - 1].headless, true);
        assert.equal(launches[launches.length - 1].config['window.outerWidth'], mc.window[0]);
        assert.equal(launches[launches.length - 1].config['window.outerHeight'], mc.window[1]);
        await headlessOpened.session.stop();
    }

    // Brand-new createAndStartProfile pre-spawn ERR_CAMOUFOX_MONITOR_TOO_SMALL rollback + immediate same-email headless: true retry
    {
        const { launches } = installMockCamoufox({ monitorMaxWidth: 1728, monitorMaxHeight: 1117 });
        const newMonEmail = `mon.brandnew.${CHAOS_SEED}@example.test`;
        const newMonProfId = profileIdForAccount(newMonEmail);
        await assert.rejects(
            () => openAccountBrowser({
                email: newMonEmail,
                profilesDir: dir,
                skipProbe: true,
                options: {
                    os: 'windows',
                    presetId: 'win-desktop-i7-13700k-rtx4070-32g',
                    geoip: false,
                    headless: false,
                    window: [1920, 1040]
                }
            }),
            (err) => {
                assert.equal(err?.code, 'ERR_CAMOUFOX_MONITOR_TOO_SMALL');
                assert.equal(err?.profileCleanup, 'deleted');
                return true;
            }
        );
        assert.equal(inspectProfileLease(newMonProfId, { profilesDir: dir }).status, 'missing');
        const createdHeadless = await openAccountBrowser({
            email: newMonEmail,
            profilesDir: dir,
            skipProbe: true,
            options: {
                os: 'windows',
                presetId: 'win-desktop-i7-13700k-rtx4070-32g',
                geoip: false,
                headless: true,
                window: [1920, 1040]
            }
        });
        assert.equal(createdHeadless.reused, false);
        assert.equal(launches[launches.length - 1].config['window.outerWidth'], 1920);
        assert.equal(launches[launches.length - 1].config['window.outerHeight'], 1040);
        await createdHeadless.session.stop();
    }
});

test(`Chaos 1B (seed=${CHAOS_SEED}) [285cae8]: Legacy 1360x900 reuse parity (acct-* & adopted profile-* with acct-/acct_ titles), zero retroactive profile.json/identitySha256 drift, and corrupted/partial metadata recovery`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1B220002);
    const dir = makeIsolatedSubdir('p1b-legacy');
    const { launches } = installMockCamoufox({ monitorMaxWidth: 1728, monitorMaxHeight: 1117 });

    // 1) Test both direct `acct-<hash>` AND pre-Dec-12 adopted `profile-<uuid>` (where title === acctId `acct-<hash>`!)
    for (let idx = 0; idx < 12; idx += 1) {
        const email = `legacy.reuse.${CHAOS_SEED}.${idx}@gmail.com`;
        const acctId = profileIdForAccount(email);
        const isAdoptedUuid = idx % 2 === 1;
        const dirId = isAdoptedUuid
            ? `profile-${crypto.createHash('md5').update(`${CHAOS_SEED}:${idx}`).digest('hex').slice(0, 12)}`
            : acctId;
        // Pre-Dec-12 adopted native profiles set `title: acctId` ("acct-<12hex>") so listNativeProfiles adopts them;
        // direct acct-* profiles use either `acct_<email>` or `acct-<12hex>`.
        const title = isAdoptedUuid ? acctId : (idx % 4 === 0 ? `acct_${email}` : acctId);
        const profDir = path.join(dir, dirId);
        fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });

        const legacySpec = {
            id: dirId,
            profileId: dirId,
            title,
            createdAt: `2026-12-0${(idx % 9) + 1}T08:00:00.000Z`,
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
            seeds: { canvasSeed: 1000 + idx, audioFpSeed: 200 + idx, clientRectFpSeed: 50 + idx }
        };
        const metaPath = path.join(profDir, 'profile.json');
        fs.writeFileSync(metaPath, `${JSON.stringify(legacySpec, null, 2)}\n`, { mode: 0o600 });
        fs.writeFileSync(
            path.join(profDir, 'storage-state.json'),
            JSON.stringify({
                cookies: [
                    { name: 'SID', value: 'v1', domain: '.google.com' },
                    { name: 'HSID', value: 'v2', domain: '.google.com' },
                    { name: 'SSID', value: 'v3', domain: '.google.com' },
                    { name: 'APISID', value: 'v4', domain: '.google.com' },
                    { name: 'SAPISID', value: 'v5', domain: '.google.com' },
                    { name: '__Secure-1PSID', value: 'v6', domain: '.google.com' }
                ],
                origins: []
            }),
            { mode: 0o600 }
        );

        const preFixSha = computeIdentitySha256(legacySpec);

        // Verify resolveAccountReuseWindow classifies BOTH acct-* and adopted profile-* (title: acct-*) as legacy-account-default!
        const resolved = resolveAccountReuseWindow({ profileId: dirId, persistedSpec: legacySpec });
        assert.deepEqual(resolved.window, [1360, 900]);
        assert.equal(resolved.source, 'legacy-account-default');
        assert.equal(resolved.persisted, false);
        assert.deepEqual(
            resolveLockedViewportFromSpec(legacySpec, { deviceId: dirId }),
            { width: 1360, height: 900 },
            'Cloud vault-stream-runner must preserve 1360x900 viewport for both acct-* and migrated profile-<uuid> (title: acct-<12hex>)'
        );

        const opened = await openAccountBrowser({
            email,
            profilesDir: dir,
            skipProbe: true,
            options: {
                headless: false,
                expectedIdentitySha256: preFixSha
            }
        });
        assert.equal(opened.reused, true);
        assert.equal(opened.nativeProfileId, dirId);
        assert.equal(opened.adopted, isAdoptedUuid);

        const launch = launches[launches.length - 1];
        assert.equal(launch.config['screen.width'], 1920, 'Preset screen width 1920 must never shrink on 1728px monitor');
        assert.equal(launch.config['screen.height'], 1200, 'Preset screen height 1200 must never shrink on 1117px monitor');
        assert.equal(launch.config['window.outerWidth'], 1360);
        assert.equal(launch.config['window.outerHeight'], 900);

        const diskAfter = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        assert.equal(diskAfter.window, undefined, 'Legacy profile.json MUST NOT be retroactively mutated with window');
        assert.equal(diskAfter.screen, undefined, 'Legacy profile.json MUST NOT be retroactively mutated with screen');
        assert.equal(computeIdentitySha256(diskAfter), preFixSha, 'Legacy profile identitySha256 must remain 100% unchanged');
        await opened.session.stop();
    }

    // 2) 200 randomized corrupted / partial metadata trials against specification oracle
    const garbageDimensions = [
        null,
        undefined,
        false,
        true,
        0,
        -100,
        NaN,
        Infinity,
        -Infinity,
        '',
        'not-a-size',
        [],
        [1360],
        [0, 900],
        [1360, 0],
        [-1360, 900],
        [1360, -900],
        [NaN, 900],
        [Infinity, 900],
        [true, true],
        [false, 900],
        {},
        { width: 0, height: 900 },
        { outerWidth: -5, outerHeight: 800 },
        { outerWidth: true, outerHeight: 900 },
        { width: 'NaN', height: 900 }
    ];

    for (let t = 0; t < 200; t += 1) {
        const badWin1 = pick(rng, garbageDimensions);
        const badWin2 = pick(rng, garbageDimensions);
        assert.equal(
            extractPersistedWindowSpec({ immutable: { window: badWin1 }, window: badWin2 }),
            null,
            `Garbage window specs (${JSON.stringify(badWin1)}, ${JSON.stringify(badWin2)}) must normalize to null`
        );

        // Partial corruption recovery: corrupted immutable.window falls back to valid top-level window
        const validW = randInt(rng, 900, 1920);
        const validH = randInt(rng, 640, 1080);
        const recoveredWin = extractPersistedWindowSpec({
            immutable: { window: badWin1 },
            window: [validW + 0.9, validH + 0.1]
        });
        assert.deepEqual(recoveredWin, [validW, validH]);

        // Partial corruption recovery: corrupted immutable.screen falls back to valid top-level screen
        const badScreen = pick(rng, [null, {}, { width: 0, height: 800 }, { width: -1280, height: 800 }, { width: true, height: 800 }]);
        const recoveredScreen = extractPersistedScreenSpec({
            immutable: { screen: badScreen },
            screen: { width: 1280, height: 800, devicePixelRatio: 1 }
        });
        assert.equal(recoveredScreen?.width, 1280);
        assert.equal(recoveredScreen?.height, 800);

        // Non-account profile with corrupted immutable.screen + valid top-level screen OR immutable.hardwareProfile.screen
        // MUST NOT be mis-overridden to 1360x900!
        const nonAcctWithScreen = resolveAccountReuseWindow({
            profileId: `studio-custom-${t}`,
            persistedSpec: {
                id: `studio-custom-${t}`,
                title: 'Marketing Profile',
                immutable: { screen: badScreen },
                screen: { width: 1280, height: 800 }
            }
        });
        assert.equal(nonAcctWithScreen.window, null);
        assert.equal(nonAcctWithScreen.source, 'none');

        const nonAcctWithImmHwScreen = resolveAccountReuseWindow({
            profileId: `studio-v2-hw-${t}`,
            persistedSpec: {
                id: `studio-v2-hw-${t}`,
                schemaVersion: 2,
                immutable: {
                    hardwareProfile: {
                        deviceModel: 'Custom Panel',
                        screen: { width: 1366, height: 768 }
                    }
                }
            }
        });
        assert.equal(nonAcctWithImmHwScreen.window, null);
        assert.equal(nonAcctWithImmHwScreen.source, 'none');

        // Fallback priority when persisted window is absent: legacyFallbackWindow > callerWindow > legacy-account-default
        const fbRes = resolveAccountReuseWindow({
            profileId: `acct-prio-${t}`,
            persistedSpec: { id: `acct-prio-${t}`, immutable: { window: badWin1 } },
            callerWindow: [1280, 720],
            legacyFallbackWindow: [1360, 768]
        });
        assert.deepEqual(fbRes.window, [1360, 768]);
        assert.equal(fbRes.source, 'legacy-fallback-explicit');
    }

    // 3) Corrupted/unparseable profile.json on disk & non-object JSON recovery in listNativeProfiles + tampered V2 drift guard
    const corruptAcctEmail = `corrupt.disk.${CHAOS_SEED}@gmail.com`;
    const corruptAcctId = profileIdForAccount(corruptAcctEmail);
    const corruptDirA = path.join(dir, 'profile-corrupt-json');
    const corruptDirB = path.join(dir, 'profile-array-json');
    const goodAdoptedDir = path.join(dir, 'profile-good-adopted');
    for (const d of [corruptDirA, corruptDirB, goodAdoptedDir]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(corruptDirA, 'profile.json'), '{"title": "broken', { mode: 0o600 });
    fs.writeFileSync(path.join(corruptDirB, 'profile.json'), '[1, 2, 3]', { mode: 0o600 });
    fs.writeFileSync(
        path.join(goodAdoptedDir, 'profile.json'),
        JSON.stringify({
            id: 'profile-good-adopted',
            title: corruptAcctId,
            createdAt: '2026-12-03T00:00:00.000Z',
            os: 'windows',
            presetId: 'win-dell-xps16-9640-rtx4070-32g'
        }),
        { mode: 0o600 }
    );
    const nativeList = listNativeProfiles(corruptAcctId, { profilesDir: dir });
    assert.equal(nativeList.length, 1);
    assert.equal(nativeList[0].id, 'profile-good-adopted');

    // Tampered ProfileSpecV2 window MUST fail closed with 409 vault_identity_drift
    const untamperedV2 = buildProfileSpecV2({
        id: 'acct-tamperguard',
        os: 'windows',
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        window: [1360, 900],
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'Asia/Ho_Chi_Minh'
    });
    const tamperedV2 = structuredClone(untamperedV2);
    tamperedV2.immutable.window = [1440, 900];
    assert.throws(
        () => assertNoIdentityDrift(untamperedV2.hashes.identitySha256, tamperedV2),
        (err) => err?.status === 409 && err?.code === 'vault_identity_drift'
    );
    assert.throws(
        () => validateSpecBeforeLaunch({
            profileSpec: tamperedV2,
            expectedIdentitySha256: untamperedV2.hashes.identitySha256,
            enforceCamoufoxVersion: false,
            enforceCrossHostParity: false,
            throwOnError: true
        }),
        (err) => err?.status === 409 && err?.code === 'vault_identity_drift'
    );
});

test(`Chaos 1C (seed=${CHAOS_SEED}) [285cae8]: Cross-launcher parity across local account-profile, real open-account.mjs subprocess, cloud vault-stream-runner, and desktop server buildVaultEphemeralProfileLaunchConfig`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1C330003);
    assert.equal(typeof serverHooks?.buildVaultEphemeralProfileLaunchConfig, 'function');

    // 1) 120-trial cross-launcher viewport & window parity matrix
    for (let i = 0; i < 120; i += 1) {
        const kind = i % 6;
        const deviceId = `acct-${crypto.createHash('sha1').update(`parity:${CHAOS_SEED}:${i}`).digest('hex').slice(0, 12)}`;
        if (kind === 0) {
            // Persisted window tuple [w, h] within [800..3840] x [600..2160] (no explicit screen)
            const w = randInt(rng, 1024, 1920);
            const h = randInt(rng, 680, 1080);
            const spec = buildProfileSpecV2({
                id: deviceId,
                os: 'windows',
                presetId: 'win-dell-xps16-9640-rtx4070-32g',
                window: [w, h],
                resolvedLocale: 'en-US',
                resolvedTimezoneId: 'Asia/Ho_Chi_Minh'
            });
            const localWin = resolveAccountReuseWindow({ profileId: deviceId, persistedSpec: spec });
            const cloudVp = resolveLockedViewportFromSpec(spec, { deviceId });
            const ephemeral = serverHooks.buildVaultEphemeralProfileLaunchConfig({
                deviceId,
                profileSpec: spec,
                profilesDir: isolatedProfilesDir,
                profileDir: path.join(isolatedProfilesDir, deviceId),
                storageStatePath: path.join(isolatedProfilesDir, deviceId, 'storage-state.json')
            });
            assert.deepEqual(localWin.window, [w, h]);
            assert.deepEqual(cloudVp, { width: w, height: h });
            assert.deepEqual(ephemeral.profileData.window, [w, h]);
        } else if (kind === 1) {
            // Legacy acct-* profile with NO window and NO screen -> 1360x900 across ALL 3 launchers
            const legacySpec = {
                id: deviceId,
                title: `acct_user${i}@gmail.com`,
                os: 'windows',
                presetId: 'win-dell-xps16-9640-rtx4070-32g',
                resolvedLocale: 'en-US',
                resolvedTimezoneId: 'Asia/Ho_Chi_Minh'
            };
            const localWin = resolveAccountReuseWindow({ profileId: deviceId, persistedSpec: legacySpec });
            const cloudVp = resolveLockedViewportFromSpec(legacySpec, { deviceId });
            const ephemeral = serverHooks.buildVaultEphemeralProfileLaunchConfig({
                deviceId,
                profileSpec: legacySpec,
                profilesDir: isolatedProfilesDir,
                profileDir: path.join(isolatedProfilesDir, deviceId),
                storageStatePath: path.join(isolatedProfilesDir, deviceId, 'storage-state.json')
            });
            assert.deepEqual(localWin.window, [...DEFAULT_LEGACY_ACCOUNT_WINDOW]);
            assert.deepEqual(cloudVp, { width: 1360, height: 900 });
            assert.deepEqual(ephemeral.profileData.window, [1360, 900]);
        } else if (kind === 2) {
            // Migrated pre-Dec-12 adopted profile (`deviceId: "profile-<uuid>"`, `title: "acct-<12hex>"`, no window/screen) -> 1360x900 parity
            const adoptedDeviceId = `profile-${crypto.randomUUID()}`;
            const adoptedSpec = {
                id: adoptedDeviceId,
                profileId: adoptedDeviceId,
                title: i % 2 === 0 ? deviceId : deviceId.toUpperCase(),
                os: 'windows',
                presetId: 'win-dell-xps16-9640-rtx4070-32g',
                resolvedLocale: 'en-US',
                resolvedTimezoneId: 'Asia/Ho_Chi_Minh'
            };
            const localWin = resolveAccountReuseWindow({ profileId: adoptedDeviceId, persistedSpec: adoptedSpec });
            const cloudVp = resolveLockedViewportFromSpec(adoptedSpec, { deviceId: adoptedDeviceId });
            assert.deepEqual(localWin.window, [...DEFAULT_LEGACY_ACCOUNT_WINDOW]);
            assert.equal(localWin.source, 'legacy-account-default');
            assert.deepEqual(cloudVp, { width: 1360, height: 900 });
        } else if (kind === 3) {
            // Explicit persisted screen takes priority in cloud viewport; non-windowed explicit screen does not force 1360x900
            const sw = randInt(rng, 1280, 2560);
            const sh = randInt(rng, 720, 1440);
            const screenSpec = buildProfileSpecV2({
                id: deviceId,
                os: 'windows',
                screen: { width: sw, height: sh, devicePixelRatio: 1 }
            });
            const localWin = resolveAccountReuseWindow({ profileId: deviceId, persistedSpec: screenSpec });
            const cloudVp = resolveLockedViewportFromSpec(screenSpec, { deviceId });
            assert.equal(localWin.window, null);
            assert.deepEqual(cloudVp, { width: sw, height: sh });
        } else if (kind === 4) {
            // Clamping boundary check on resolveLockedViewportFromSpec ([800..3840] x [600..2160])
            const rawW = rng() < 0.5 ? randInt(rng, 200, 799) : randInt(rng, 3841, 6000);
            const rawH = rng() < 0.5 ? randInt(rng, 200, 599) : randInt(rng, 2161, 4000);
            const cloudVp = resolveLockedViewportFromSpec({ window: [rawW, rawH] }, { deviceId });
            assert.equal(cloudVp.width, Math.max(800, Math.min(3840, rawW)));
            assert.equal(cloudVp.height, Math.max(600, Math.min(2160, rawH)));
        } else {
            // Non-account empty spec keeps 1440x900 cloud default and undefined ephemeral window
            const nonAcctId = `studio-general-${i}`;
            assert.deepEqual(resolveLockedViewportFromSpec({}, { deviceId: nonAcctId }), { width: 1440, height: 900 });
            const ephNonAcct = serverHooks.buildVaultEphemeralProfileLaunchConfig({
                deviceId: nonAcctId,
                profileSpec: {},
                profilesDir: isolatedProfilesDir,
                profileDir: path.join(isolatedProfilesDir, nonAcctId),
                storageStatePath: path.join(isolatedProfilesDir, nonAcctId, 'storage-state.json')
            });
            assert.equal(ephNonAcct.profileData.window, undefined);
        }
    }

    // 2) End-to-end subprocess verification of real `ops/scripts/open-account.mjs` over 127.0.0.1 loopback:
    //    - Brand-new account profile -> open-account.mjs passes `window: [1360, 900]` and persists it in profile.json
    //    - Existing profile with custom persisted window [1440, 860] -> open-account.mjs omits hardcoded window/os/locale/tz
    //      and launches at exact [1440, 860] without drifting identitySha256!
    const oaSandbox = makeIsolatedSubdir('p1c-open-account');
    const oaHome = path.join(oaSandbox, 'home');
    const oaStateDir = path.join(oaSandbox, 'farm-state');
    const oaProfilesDir = path.join(oaSandbox, 'profiles');
    const oaBinDir = path.join(oaSandbox, 'bin');
    for (const d of [oaHome, oaStateDir, oaProfilesDir, oaBinDir]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });

    // Start 127.0.0.1 loopback PHONE_EDGE_BASE server
    let activeTunnelIp = '116.97.109.204';
    const edgeSrv = http.createServer((req, res) => {
        if (req.url?.startsWith('/api/v1/frontend/tunnels')) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                items: [
                    {
                        sn: 'SNWINOA01',
                        status: 'running',
                        device_online: true,
                        scanner_entry: 'socks5h://scanner+SNWINOA01:pass@127.0.0.1:1080'
                    }
                ]
            }));
            return;
        }
        if (req.url === '/probe-ip') {
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end(activeTunnelIp);
            return;
        }
        res.writeHead(404);
        res.end();
    });
    await new Promise((resolve) => edgeSrv.listen(0, '127.0.0.1', resolve));
    const edgePort = edgeSrv.address().port;
    trackCleanup(() => new Promise((resolve) => edgeSrv.close(() => resolve())));

    // Isolated curl shim in oaBinDir: routes loopback HTTP to 127.0.0.1 edgeSrv and blocks/synthesizes external URLs (0 external calls)
    const curlLogPath = path.join(oaSandbox, 'curl-calls.jsonl');
    const ipMetaTablePath = path.join(oaSandbox, 'ip-meta.json');
    fs.writeFileSync(ipMetaTablePath, JSON.stringify({
        '116.97.109.204': { org: 'AS45899 VNPT Corp', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' }
    }), { mode: 0o600 });

    const curlShimPath = path.join(oaBinDir, 'curl');
    fs.writeFileSync(
        curlShimPath,
        `#!${process.execPath}
import fs from 'node:fs';
const args = process.argv.slice(2);
const url = args.find((a) => /^https?:\\/\\//i.test(a)) || '';
fs.appendFileSync(${JSON.stringify(curlLogPath)}, JSON.stringify({ args, url }) + '\\n');
if (url.startsWith('http://127.0.0.1:${edgePort}/')) {
    const r = await fetch(url);
    process.stdout.write(await r.text());
    process.exit(0);
}
if (url.includes('api.ipify.org') || url.endsWith('ipinfo.io/ip')) {
    const r = await fetch('http://127.0.0.1:${edgePort}/probe-ip');
    process.stdout.write(await r.text());
    process.exit(0);
}
const m = /ipinfo\\.io\\/([^/]+)\\/json/.exec(url);
if (m) {
    const table = JSON.parse(fs.readFileSync(${JSON.stringify(ipMetaTablePath)}, 'utf8'));
    const hit = table[m[1]];
    if (hit) process.stdout.write(JSON.stringify(hit));
    process.exit(0);
}
process.exit(22);
`,
        { mode: 0o755 }
    );

    // Preload module that hooks client.setCamoufoxModule inside the open-account.mjs child process
    const preloadPath = path.join(oaSandbox, 'preload-camoufox.mjs');
    fs.writeFileSync(
        preloadPath,
        `import fs from 'node:fs';
const client = await import(${JSON.stringify(pathToFileURL(CLIENT_JS_REALPATH).href)});
client.setCamoufoxModule({
    AsyncCamoufox: async (launchOpts) => {
        const capFile = process.env.TEST_CAMOUFOX_CAPTURE_FILE;
        if (capFile) {
            fs.writeFileSync(capFile, JSON.stringify({
                os: launchOpts.os,
                headless: launchOpts.headless,
                config: launchOpts.config || {},
                firefox_user_prefs: launchOpts.firefox_user_prefs || {}
            }));
        }
        let evalCalls = 0;
        const page = {
            url: () => 'https://mail.google.com/mail/u/0/#inbox',
            isClosed: () => false,
            on: () => {},
            goto: async () => {},
            waitForTimeout: async () => {},
            evaluate: async (fn) => {
                const src = String(fn);
                if (src.includes('localStorage')) return [];
                evalCalls += 1;
                if (evalCalls >= 3) {
                    setImmediate(() => process.emit('SIGTERM'));
                }
                return '/mail/u/0/';
            },
            close: async () => {}
        };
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
                pages: () => [page],
                newPage: async () => page,
                cookies: async () => [
                    { name: 'SID', value: 's1', domain: '.google.com', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' },
                    { name: 'HSID', value: 's2', domain: '.google.com', path: '/', expires: -1, httpOnly: true, secure: false, sameSite: 'Lax' },
                    { name: 'SSID', value: 's3', domain: '.google.com', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' },
                    { name: 'APISID', value: 's4', domain: '.google.com', path: '/', expires: -1, httpOnly: false, secure: false, sameSite: 'Lax' },
                    { name: 'SAPISID', value: 's5', domain: '.google.com', path: '/', expires: -1, httpOnly: false, secure: true, sameSite: 'Lax' },
                    { name: '__Secure-1PSID', value: 's6', domain: '.google.com', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' }
                ],
                storageState: async () => ({ cookies: [], origins: [] }),
                close: async () => {}
            })
        };
    }
});
`,
        { mode: 0o600 }
    );

    const runOpenAccountSubprocess = (email, captureFile, extraEnv = {}) =>
        new Promise((resolve, reject) => {
            const child = spawn(
                process.execPath,
                ['--import', pathToFileURL(preloadPath).href, OPEN_ACCOUNT_REALPATH],
                {
                    cwd: oaSandbox,
                    env: {
                        HOME: oaHome,
                        PATH: `${oaBinDir}${path.delimiter}${path.dirname(process.execPath)}${path.delimiter}/usr/bin:/bin`,
                        NODE_ENV: 'test',
                        PING0_GATE: 'off',
                        CAMOUFOX_DISABLE_AUTO_RESTART: '1',
                        FARM_NETD_ENCRYPTED_DNS: '0',
                        GMAIL_CREATOR_STATE_DIR: path.join(oaSandbox, 'creator-state'),
                        CAMOUFOX_VAULT_STATE_DIR: path.join(oaSandbox, 'creator-state'),
                        CAMOUFOX_FARM_STATE_DIR: oaStateDir,
                        CAMOUFOX_STORAGE_DIR: oaProfilesDir,
                        CAMOUFOX_PROFILES_DIR: oaProfilesDir,
                        PHONE_EDGE_BASE: `http://127.0.0.1:${edgePort}`,
                        V_EMAIL: email,
                        TEST_CAMOUFOX_CAPTURE_FILE: captureFile,
                        ...extraEnv
                    },
                    stdio: ['ignore', 'pipe', 'pipe']
                }
            );
            let stdout = '';
            let stderr = '';
            child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
            child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
            child.on('error', reject);
            child.on('exit', (code) => resolve({ code, stdout, stderr }));
        });

    // Subprocess Run A: Brand-new account creates profile with default window [1360, 900]
    const newOaEmail = `oa.brandnew.${CHAOS_SEED}@gmail.com`;
    fs.writeFileSync(
        path.join(oaStateDir, 'accounts-qr.jsonl'),
        JSON.stringify({
            ts: '2026-12-16T00:00:00.000Z',
            email: newOaEmail,
            stage: 'final',
            exit: 'SNWINOA01',
            exitIp: '116.97.109.204',
            exitOrg: 'AS45899 VNPT Corp',
            exitCity: 'Ho Chi Minh City',
            exitCountry: 'VN'
        }) + '\n',
        { mode: 0o600 }
    );
    const capNew = path.join(oaSandbox, 'cap-new.json');
    const resNew = await runOpenAccountSubprocess(newOaEmail, capNew, { skipProbe: '1' });
    assert.equal(resNew.code, 0, `open-account brand-new failed: ${resNew.stdout}\n${resNew.stderr}`);
    const capNewJson = JSON.parse(fs.readFileSync(capNew, 'utf8'));
    assert.equal(capNewJson.config['window.outerWidth'], 1360);
    assert.equal(capNewJson.config['window.outerHeight'], 900);
    const newAcctProfId = profileIdForAccount(newOaEmail);
    const newAcctDiskSpec = JSON.parse(fs.readFileSync(path.join(oaProfilesDir, newAcctProfId, 'profile.json'), 'utf8'));
    assert.deepEqual(newAcctDiskSpec.window, [1360, 900], 'open-account brand-new launch must persist window [1360, 900]');
    assert.equal(
        fs.existsSync(path.join(oaProfilesDir, newAcctProfId, 'storage-state.good.json')),
        true,
        'Graceful SIGTERM shutdown must flush storage-state.json & storage-state.good.json (AGENTS.md §5)'
    );

    // Subprocess Run B: Existing profile with custom frozen window [1440, 860] -> open-account MUST preserve [1440, 860]!
    const customOaEmail = `oa.custom1440.${CHAOS_SEED}@gmail.com`;
    const customProfId = profileIdForAccount(customOaEmail);
    const customProfDir = path.join(oaProfilesDir, customProfId);
    fs.mkdirSync(customProfDir, { recursive: true, mode: 0o700 });
    const customSpec = {
        id: customProfId,
        profileId: customProfId,
        title: `acct_${customOaEmail}`,
        os: 'windows',
        geoip: false,
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        window: [1440, 860],
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'Asia/Ho_Chi_Minh'
    };
    const customExpectedSha = computeIdentitySha256(customSpec);
    fs.writeFileSync(path.join(customProfDir, 'profile.json'), JSON.stringify(customSpec, null, 2), { mode: 0o600 });
    fs.writeFileSync(path.join(customProfDir, 'storage-state.json'), JSON.stringify({ cookies: [], origins: [] }), { mode: 0o600 });
    fs.appendFileSync(
        path.join(oaStateDir, 'accounts-qr.jsonl'),
        JSON.stringify({
            ts: '2026-12-16T01:00:00.000Z',
            email: customOaEmail,
            stage: 'final',
            exit: 'SNWINOA01',
            exitIp: '116.97.109.204',
            exitOrg: 'AS45899 VNPT Corp',
            exitCity: 'Ho Chi Minh City',
            exitCountry: 'VN'
        }) + '\n'
    );
    const capCustom = path.join(oaSandbox, 'cap-custom.json');
    const resCustom = await runOpenAccountSubprocess(customOaEmail, capCustom);
    assert.equal(resCustom.code, 0, `open-account custom reuse failed: ${resCustom.stdout}\n${resCustom.stderr}`);
    const capCustomJson = JSON.parse(fs.readFileSync(capCustom, 'utf8'));
    assert.equal(capCustomJson.config['window.outerWidth'], 1440, 'open-account reuse must NOT clobber custom persisted 1440x860 with 1360x900');
    assert.equal(capCustomJson.config['window.outerHeight'], 860);
    const customDiskAfter = JSON.parse(fs.readFileSync(path.join(customProfDir, 'profile.json'), 'utf8'));
    assert.equal(computeIdentitySha256(customDiskAfter), customExpectedSha);
});

// ===========================================================================
// PILLAR 2: Same-City Carrier Drift, Exit Rebind & 7-Day <=2 exitIp Cap Chaos
// ===========================================================================

test(`Chaos 2A (seed=${CHAOS_SEED}) [285cae8 / AGENTS.md §9]: judgeExit 300-trial randomized carrier/city/country/SN drift oracle + open-account.mjs loopback same-city carrier drift vs cross-city rejection`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x2A440004);

    // Build deterministic synthetic IP geo/ASN directory (0 external curl calls; PATH poisoned to fail if curl ever spawned)
    const locations = [
        { country: 'VN', city: 'Ho Chi Minh City', region: 'Ho Chi Minh' },
        { country: 'VN', city: 'Hanoi', region: 'Ha Noi' },
        { country: 'VN', city: 'Da Nang', region: 'Da Nang' },
        { country: 'US', city: 'San Jose', region: 'California' },
        { country: 'CR', city: 'San Jose', region: 'San Jose' }, // Same city name, DIFFERENT country!
        { country: 'JP', city: 'Tokyo', region: 'Tokyo' }
    ];
    const carriersByCountry = {
        VN: ['AS45899 VNPT Corp', 'AS7552 Viettel Group', 'AS18403 FPT Telecom'],
        US: ['AS7922 Comcast Cable', 'AS7018 AT&T Services', 'AS20115 Charter Communications'],
        CR: ['AS11830 Instituto Costarricense de Electricidad', 'AS52228 Cable Tica'],
        JP: ['AS4713 NTT Communications', 'AS2516 KDDI Corporation']
    };

    const ipDirectory = new Map();
    let ipOctetC = 1;
    let ipOctetD = 1;
    const allocIp = (meta) => {
        ipOctetD += 1;
        if (ipOctetD > 250) {
            ipOctetD = 1;
            ipOctetC += 1;
        }
        const ip = `198.51.${ipOctetC}.${ipOctetD}`;
        ipDirectory.set(ip, meta);
        return ip;
    };

    const pool = [];
    for (const loc of locations) {
        for (const org of carriersByCountry[loc.country]) {
            for (let k = 0; k < 4; k += 1) {
                const ip = allocIp({ org, city: loc.city, region: loc.region, country: loc.country });
                pool.push({ ip, org, city: loc.city, region: loc.region, country: loc.country });
            }
        }
    }

    let lookupCalls = 0;
    const mockMetaLookup = async (ip) => {
        lookupCalls += 1;
        return ipDirectory.get(String(ip || '').trim()) || null;
    };

    // Specification oracle for judgeExit
    const oracleJudge = (signup, probeMeta, wantSn, curSn, wantIp, curIp) => {
        if (!wantSn || !wantIp) return { verdict: 'unknown' };
        if (!curSn || curSn.trim().toLowerCase() !== wantSn.trim().toLowerCase()) return { verdict: 'foreign' };
        if (!curIp) return { verdict: 'dead' };
        if (curIp === wantIp) return { verdict: 'same' };
        if (!signup || !probeMeta) return { verdict: 'unknown' };
        const sameCountry = (!signup.country || !probeMeta.country)
            ? true
            : signup.country.toLowerCase() === probeMeta.country.toLowerCase();
        const sameCity = Boolean(
            signup.city && probeMeta.city &&
            signup.city.toLowerCase() === probeMeta.city.toLowerCase() &&
            sameCountry
        );
        if (!sameCity) return { verdict: 'foreign' };
        const sameCarrier = Boolean(
            signup.org && probeMeta.org &&
            signup.org.toLowerCase() === probeMeta.org.toLowerCase()
        );
        return { verdict: 'drift', carrierChanged: !sameCarrier };
    };

    // 320 randomized trials across all drift permutations
    let sawSameCarrierDrift = 0;
    let sawDiffCarrierSameCityDrift = 0;
    let sawSameCityNameDiffCountryForeign = 0;
    let sawDiffCityForeign = 0;
    let sawSnMismatchForeign = 0;

    for (let t = 0; t < 320; t += 1) {
        const base = pick(rng, pool);
        const wantSn = `SN${randInt(rng, 1000, 9999)}VN`;
        const scenario = t % 8;

        let curSn = rng() < 0.5 ? wantSn : wantSn.toLowerCase();
        let curEntry = base;
        let curIp = base.ip;
        let partialRecordMode = t % 4; // 0: full, 1: omitted country, 2: org-only, 3: city-only

        if (scenario === 0) {
            // Exact IP match (including whitespace-padded IPv4 and equivalent IPv6 / IPv4-mapped IPv6 forms,
            // plus verify leading-zero octal-ambiguous IPv4 fails closed as 'dead')
            const octalAmbiguous = base.ip.split('.').map((o) => o.padStart(3, '0')).join('.');
            const octalVerdict = await judgeExit(
                { exit: wantSn, exitIp: base.ip },
                { sn: curSn, ip: octalAmbiguous },
                () => {},
                { metaLookup: mockMetaLookup }
            );
            assert.equal(octalVerdict.verdict, 'dead', 'Octal-ambiguous leading-zero IPv4 must fail closed as dead');

            if (rng() < 0.4) {
                // Equivalent compressed vs expanded vs IPv4-mapped IPv6 check
                const octs = base.ip.split('.').map(Number);
                const hi = ((octs[0] << 8) | octs[1]).toString(16).padStart(4, '0');
                const lo = ((octs[2] << 8) | octs[3]).toString(16).padStart(4, '0');
                const v6Same = await judgeExit(
                    { exit: wantSn, exitIp: `::ffff:${base.ip}` },
                    { sn: curSn, ip: `0000:0000:0000:0000:0000:ffff:${hi}:${lo}` },
                    () => {},
                    { metaLookup: mockMetaLookup }
                );
                assert.equal(v6Same.verdict, 'same', 'IPv4-mapped IPv6 vs full hex IPv6 must normalize to same');
            }
            curIp = rng() < 0.5 ? `  ${base.ip}  ` : base.ip;
        } else if (scenario === 1) {
            // Same SN, same country, same city, SAME carrier, different IP
            const candidates = pool.filter(
                (p) => p.ip !== base.ip && p.country === base.country && p.city === base.city && p.org === base.org
            );
            curEntry = pick(rng, candidates);
            curIp = curEntry.ip;
        } else if (scenario === 2 || scenario === 3) {
            // Same SN, same country, same city, DIFFERENT carrier -> allowed 'drift' with carrierChanged: true!
            const candidates = pool.filter(
                (p) => p.ip !== base.ip && p.country === base.country && p.city === base.city && p.org !== base.org
            );
            curEntry = pick(rng, candidates);
            curIp = curEntry.ip;
        } else if (scenario === 4) {
            // Same city name ("San Jose") across DIFFERENT countries (US vs CR) -> MUST be 'foreign'!
            const usSj = pool.find((p) => p.country === 'US' && p.city === 'San Jose');
            const crSj = pool.find((p) => p.country === 'CR' && p.city === 'San Jose');
            partialRecordMode = 0; // explicit country on record
            const resCrossCountry = await judgeExit(
                {
                    exit: wantSn,
                    exitIp: usSj.ip,
                    exitOrg: usSj.org,
                    exitCity: usSj.city,
                    exitCountry: 'US'
                },
                { sn: curSn, ip: crSj.ip },
                () => {},
                { metaLookup: mockMetaLookup }
            );
            assert.equal(
                resCrossCountry.verdict,
                'foreign',
                'Identical city name ("San Jose") in different country (US -> CR) MUST be rejected as foreign'
            );
            sawSameCityNameDiffCountryForeign += 1;
            continue;
        } else if (scenario === 5) {
            // Same SN, same country, DIFFERENT city -> 'foreign'
            const candidates = pool.filter((p) => p.city !== base.city);
            curEntry = pick(rng, candidates);
            curIp = curEntry.ip;
        } else if (scenario === 6) {
            // Different SN (even with exact same IP!) -> 'foreign'
            curSn = `${wantSn}X`;
            curIp = base.ip;
        } else {
            // Dead / unreachable / unmapped lookup IP
            curIp = rng() < 0.5 ? '' : '203.0.113.254';
        }

        const record = {
            exit: wantSn,
            exitIp: base.ip,
            ...(partialRecordMode === 0
                ? { exitOrg: base.org, exitCity: base.city, exitRegion: base.region, exitCountry: base.country }
                : partialRecordMode === 1
                  ? { exitOrg: base.org, exitCity: base.city }
                  : partialRecordMode === 2
                    ? { exitOrg: base.org }
                    : { exitCity: base.city })
        };

        const beforeCalls = lookupCalls;
        const actual = await judgeExit(record, { sn: curSn, ip: curIp }, () => {}, { metaLookup: mockMetaLookup });

        if (scenario === 0) {
            assert.equal(actual.verdict, 'same');
            assert.equal(lookupCalls, beforeCalls, 'Exact/normalized IP match must short-circuit without metaLookup');
            continue;
        }
        if (scenario === 7) {
            assert.equal(actual.verdict, curIp === '' ? 'dead' : 'unknown');
            continue;
        }

        const effectiveSignupMeta = {
            org: base.org,
            city: base.city,
            country: partialRecordMode === 1 ? '' : base.country
        };
        const expected = oracleJudge(
            effectiveSignupMeta,
            ipDirectory.get(curIp) || null,
            wantSn,
            curSn,
            base.ip,
            curIp
        );
        assert.equal(
            actual.verdict,
            expected.verdict,
            `Trial ${t} (scenario=${scenario}) verdict mismatch: got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`
        );
        if (expected.verdict === 'drift') {
            assert.equal(actual.carrierChanged, expected.carrierChanged);
            assert.equal(actual.prevIp, base.ip);
            if (expected.carrierChanged) sawDiffCarrierSameCityDrift += 1;
            else sawSameCarrierDrift += 1;
        } else if (expected.verdict === 'foreign') {
            if (scenario === 5) sawDiffCityForeign += 1;
            if (scenario === 6) sawSnMismatchForeign += 1;
        }
    }

    assert.ok(sawSameCarrierDrift >= 30);
    assert.ok(sawDiffCarrierSameCityDrift >= 60);
    assert.ok(sawSameCityNameDiffCountryForeign >= 30);
    assert.ok(sawDiffCityForeign >= 30);
    assert.ok(sawSnMismatchForeign >= 30);

    // Loopback subprocess verification of real `ops/scripts/open-account.mjs` same-city carrier drift vs cross-city block
    const driftBox = makeIsolatedSubdir('p2a-oa-drift');
    const driftHome = path.join(driftBox, 'home');
    const driftState = path.join(driftBox, 'farm-state');
    const driftProfiles = path.join(driftBox, 'profiles');
    const driftBin = path.join(driftBox, 'bin');
    for (const d of [driftHome, driftState, driftProfiles, driftBin]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });

    let liveProbeIp = '171.244.20.88'; // Same city (Ho Chi Minh City), DIFFERENT carrier (Viettel vs signup VNPT)!
    let advertiseScannerEntry = false; // Stop cleanly right after judgeExit + ledger write before launching browser
    const driftEdge = http.createServer((req, res) => {
        if (req.url?.startsWith('/api/v1/frontend/tunnels')) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                items: advertiseScannerEntry
                    ? [{ sn: 'SNDRIFT01', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SNDRIFT01:pw@127.0.0.1:1080' }]
                    : [{ sn: 'SNDRIFT01', status: 'stopped', device_online: false, scanner_entry: '' }]
            }));
            return;
        }
        if (req.url === '/probe-ip') {
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end(liveProbeIp);
            return;
        }
        res.writeHead(404);
        res.end();
    });
    await new Promise((resolve) => driftEdge.listen(0, '127.0.0.1', resolve));
    const driftPort = driftEdge.address().port;
    trackCleanup(() => new Promise((resolve) => driftEdge.close(() => resolve())));

    const driftMetaTable = {
        '116.97.109.204': { org: 'AS45899 VNPT Corp', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' },
        '171.244.20.88': { org: 'AS7552 Viettel Group', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' },
        '14.161.22.99': { org: 'AS45899 VNPT Corp', city: 'Hanoi', region: 'Ha Noi', country: 'VN' }
    };
    const driftMetaFile = path.join(driftBox, 'meta.json');
    fs.writeFileSync(driftMetaFile, JSON.stringify(driftMetaTable), { mode: 0o600 });
    fs.writeFileSync(
        path.join(driftBin, 'curl'),
        `#!${process.execPath}
import fs from 'node:fs';
const args = process.argv.slice(2);
const url = args.find((a) => /^https?:\\/\\//i.test(a)) || '';
if (url.startsWith('http://127.0.0.1:${driftPort}/')) {
    const r = await fetch(url);
    process.stdout.write(await r.text());
    process.exit(0);
}
if (url.includes('api.ipify.org')) {
    const r = await fetch('http://127.0.0.1:${driftPort}/probe-ip');
    process.stdout.write(await r.text());
    process.exit(0);
}
const m = /ipinfo\\.io\\/([^/]+)\\/json/.exec(url);
if (m) {
    const t = JSON.parse(fs.readFileSync(${JSON.stringify(driftMetaFile)}, 'utf8'));
    if (t[m[1]]) process.stdout.write(JSON.stringify(t[m[1]]));
    process.exit(0);
}
process.exit(22);
`,
        { mode: 0o755 }
    );

    const driftEmail = `carrier.drift.${CHAOS_SEED}@gmail.com`;
    const driftLedgerPath = path.join(driftState, 'accounts-qr.jsonl');
    fs.writeFileSync(
        driftLedgerPath,
        JSON.stringify({
            ts: '2026-12-15T10:00:00.000Z',
            email: driftEmail,
            stage: 'final',
            exit: 'SNDRIFT01',
            exitIp: '116.97.109.204',
            exitOrg: 'AS45899 VNPT Corp',
            exitCity: 'Ho Chi Minh City',
            exitCountry: 'VN'
        }) + '\n',
        { mode: 0o600 }
    );

    const spawnDriftCheck = (extraEnv = {}) =>
        new Promise((resolve, reject) => {
            const child = spawn(process.execPath, [OPEN_ACCOUNT_REALPATH], {
                cwd: driftBox,
                env: {
                    HOME: driftHome,
                    PATH: `${driftBin}${path.delimiter}${path.dirname(process.execPath)}${path.delimiter}/usr/bin:/bin`,
                    NODE_ENV: 'test',
                    PING0_GATE: 'off',
                    GMAIL_CREATOR_STATE_DIR: path.join(driftBox, 'creator'),
                    CAMOUFOX_VAULT_STATE_DIR: path.join(driftBox, 'creator'),
                    CAMOUFOX_FARM_STATE_DIR: driftState,
                    CAMOUFOX_STORAGE_DIR: driftProfiles,
                    CAMOUFOX_PROFILES_DIR: driftProfiles,
                    PHONE_EDGE_BASE: `http://127.0.0.1:${driftPort}`,
                    V_EMAIL: driftEmail,
                    V_SWITCH_SAME_CITY_TUNNEL: '0',
                    ...extraEnv
                },
                stdio: ['ignore', 'pipe', 'pipe']
            });
            let stdout = '';
            let stderr = '';
            child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
            child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
            child.on('error', reject);
            child.on('exit', (code) => resolve({ code, stdout, stderr }));
        });

    // (a) Same-city carrier drift (VNPT -> Viettel in Ho Chi Minh City) passes judgeExit (NOT exitCode 3!) and records exit-drift
    const runSameCityCarrier = await spawnDriftCheck();
    assert.notEqual(runSameCityCarrier.code, 3, `Same-city carrier drift must NOT be rejected with exit 3: ${runSameCityCarrier.stdout}`);
    assert.match(runSameCityCarrier.stdout, /同城换运营商/);
    const rowsAfterCarrierDrift = fs.readFileSync(driftLedgerPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const driftEvent = rowsAfterCarrierDrift.find((r) => r.event === 'exit-drift');
    assert.ok(driftEvent, 'open-account.mjs must append exit-drift event on same-city carrier drift');
    assert.equal(driftEvent.exitIp, '171.244.20.88');
    assert.equal(driftEvent.prevIp, '116.97.109.204');
    assert.equal(driftEvent.exitOrg, 'AS7552 Viettel Group');
    assert.equal(driftEvent.exitCity, 'Ho Chi Minh City');

    // (b) Cross-city drift (Ho Chi Minh City -> Hanoi, even back on VNPT!) MUST be hard-rejected with exitCode === 3!
    liveProbeIp = '14.161.22.99';
    const runCrossCity = await spawnDriftCheck({ V_ALLOW_IP_CHANGE: '0' });
    assert.equal(runCrossCity.code, 3, `Cross-city drift without V_ALLOW_IP_CHANGE=1 must exit 3: ${runCrossCity.stdout}`);
    assert.match(runCrossCity.stdout, /拒绝打开/);
});

test(`Chaos 2B (seed=${CHAOS_SEED}) [AGENTS.md §7, §9, §10]: Rolling 7-day <=2 final accounts per exitIp, max 1 exit-rebind preserving prevExit/prevIp/prevOrg/prevCity + token sync, and exclusive tunnel/exit-ip resource lease locks`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x2B550005);
    const box = makeIsolatedSubdir('p2b-rebind-quota');
    const lockDir = path.join(box, 'locks');
    const stateDir = path.join(box, 'state');
    fs.mkdirSync(lockDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });

    const SEVEN_DAYS_MS = 7 * 24 * 3600 * 1000;
    const baseNowMs = Date.parse('2026-12-17T06:00:00.000Z');

    /**
     * Specification & production contract evaluator for AGENTS.md §7 (7-day <=2 final accounts per actual exitIp)
     * and AGENTS.md §9 (same-country + same-city exit-rebind when original tunnel dead, same-carrier priority,
     * max 1 exit-rebind preserving prevExit/prevIp/prevOrg/prevCity, Antigravity token exit sync, 7-day IP cap respected)
     * paired with real `judgeExit`, real `resource-lock.mjs` (`acquireResources`/`releaseResources`), and real
     * `account-manager-store.mjs` state aggregation!
     */
    function countRolling7dFinalAccountsByIp(ledgerRows, nowMs) {
        const cutoff = nowMs - SEVEN_DAYS_MS;
        const byIp = new Map();
        for (const r of ledgerRows) {
            if (!r || typeof r !== 'object') continue;
            // AGENTS.md §7: count accounts that successfully reached `final`; deduplicate multi-row per email; ignore non-final/failed
            if (r.stage !== 'final' && r.event !== 'exit-rebind') continue;
            const ip = String(r.exitIp || '').trim();
            const email = normalizeEmail(r.email);
            const ts = Date.parse(r.ts || '');
            if (!ip || !email || !Number.isFinite(ts) || ts < cutoff || ts > nowMs) continue;
            // Only count `exit-rebind` toward the new IP's 7-day occupancy if that account reached `final`
            if (r.event === 'exit-rebind') {
                const hasFinal = ledgerRows.some((x) => normalizeEmail(x?.email) === email && x?.stage === 'final');
                if (!hasFinal) continue;
            }
            if (!byIp.has(ip)) byIp.set(ip, new Set());
            byIp.get(ip).add(email);
        }
        return byIp;
    }

    const ledgerFile = path.join(stateDir, 'accounts-qr.jsonl');
    const credFile = path.join(stateDir, 'accounts-2fa.jsonl');
    const tokensFile = path.join(stateDir, 'antigravity-tokens.jsonl');
    const lostFile = path.join(stateDir, 'tunnel-lost.json');

    const ipGeo = new Map([
        ['203.0.113.10', { org: 'AS45899 VNPT Corp', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' }],
        ['203.0.113.11', { org: 'AS45899 VNPT Corp', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' }],
        ['203.0.113.12', { org: 'AS7552 Viettel Group', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' }],
        ['203.0.113.13', { org: 'AS18403 FPT Telecom', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' }],
        ['203.0.113.20', { org: 'AS45899 VNPT Corp', city: 'Hanoi', region: 'Ha Noi', country: 'VN' }],
        ['203.0.113.30', { org: 'AS4713 NTT Communications', city: 'Ho Chi Minh City', region: 'Tokyo', country: 'JP' }],
        ['203.0.113.40', { org: 'AS7552 Viettel Group', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' }],
        ['203.0.113.50', { org: 'AS45899 VNPT Corp', city: 'Ho Chi Minh City', region: 'Ho Chi Minh', country: 'VN' }]
    ]);
    const lookup = async (ip) => ipGeo.get(ip) || null;

    const ledgerRows = [];
    const appendRow = (row) => {
        ledgerRows.push(row);
        fs.appendFileSync(ledgerFile, JSON.stringify(row) + '\n', { mode: 0o600 });
    };

    // 1) AGENTS.md §7 chaos: 180 randomized signup attempts across shared exitIps, multiple tunnel SNs pointing to the SAME exitIp,
    //    multi-row duplicate final rows for the same email, failed/non-final attempts, >7-day expired final rows, and ALLOW_USED_EXIT=1
    const candidateTunnels = [
        { sn: 'SN_A1', ip: '203.0.113.10' },
        { sn: 'SN_A2_SAME_IP', ip: '203.0.113.10' }, // Different SN, SAME actual exitIp! Must share cap!
        { sn: 'SN_B1', ip: '203.0.113.11' },
        { sn: 'SN_C1', ip: '203.0.113.12' },
        { sn: 'SN_D1', ip: '203.0.113.13' }
    ];

    // Seed >7d old final accounts on 203.0.113.11 (8 and 9 days ago) -> MUST NOT block new signups in rolling 7d window
    for (let oldIdx = 0; oldIdx < 3; oldIdx += 1) {
        appendRow({
            ts: new Date(baseNowMs - (8 + oldIdx) * 24 * 3600 * 1000).toISOString(),
            email: `aged.${oldIdx}@gmail.com`,
            stage: 'final',
            exit: 'SN_OLD',
            exitIp: '203.0.113.11',
            exitOrg: 'AS45899 VNPT Corp',
            exitCity: 'Ho Chi Minh City',
            exitCountry: 'VN'
        });
    }

    // Seed non-final / failed attempts on 203.0.113.10 within 7 days -> MUST NOT consume the 2-account final quota
    for (let failIdx = 0; failIdx < 5; failIdx += 1) {
        appendRow({
            ts: new Date(baseNowMs - 2 * 3600 * 1000).toISOString(),
            email: `failed.attempt.${failIdx}@gmail.com`,
            stage: pick(rng, ['exit-bound', 'finish-failed', 'qr-timeout']),
            exit: 'SN_A1',
            exitIp: '203.0.113.10'
        });
    }

    let acceptedFinals = 0;
    let blockedByIpCap = 0;
    for (let step = 0; step < 180; step += 1) {
        const tun = pick(rng, candidateTunnels);
        const allowUsedExitFlag = rng() < 0.5; // Even with ALLOW_USED_EXIT=1, >=2 final accounts in 7d MUST block!
        const counts = countRolling7dFinalAccountsByIp(ledgerRows, baseNowMs);
        const curCount = counts.get(tun.ip)?.size || 0;

        if (curCount >= 2) {
            // AGENTS.md §7: ALLOW_USED_EXIT=1 or switching SN on same exitIp CANNOT bypass the 2-account cap
            blockedByIpCap += 1;
            assert.equal(curCount, 2, `IP ${tun.ip} must never exceed 2 final accounts in rolling 7d window`);
            continue;
        }

        // Acquire exclusive tunnel:<SN> + exit-ip:<IP> resource locks (AGENTS.md §10)
        const handles = await acquireResources(
            [lockKeys.tunnel(tun.sn), lockKeys.exitIp(tun.ip)],
            { lockDir, backend: 'file', ttlMs: 30_000, waitMs: 0, meta: { step, allowUsedExitFlag } }
        );
        assert.ok(handles && handles.length === 2, 'Uncontended tunnel + exitIp lock acquisition must succeed');

        try {
            // Contended acquisition on SAME actual exitIp via a DIFFERENT tunnel SN MUST fail immediately (null)!
            const collidingHandles = await acquireResources(
                [lockKeys.tunnel(`ALT_${tun.sn}`), lockKeys.exitIp(tun.ip)],
                { lockDir, backend: 'file', ttlMs: 30_000, waitMs: 0 }
            );
            assert.equal(collidingHandles, null, 'Parallel task sharing actual exitIp via another SN must be blocked by exit-ip lock');

            const email = `final.acct.${CHAOS_SEED}.${step}@gmail.com`;
            const ts = new Date(baseNowMs - randInt(rng, 1, 6 * 24 * 3600) * 1000).toISOString();
            const meta = ipGeo.get(tun.ip);
            appendRow({
                ts,
                email,
                stage: 'exit-bound',
                exit: tun.sn,
                exitIp: tun.ip,
                exitOrg: meta.org,
                exitCity: meta.city,
                exitCountry: meta.country
            });
            // Write multi-row final entries (mixed case) for the same account to verify 1-account deduplication
            appendRow({
                ts,
                email,
                stage: 'final',
                gmailOk: true,
                exit: tun.sn,
                exitIp: tun.ip,
                exitOrg: meta.org,
                exitCity: meta.city,
                exitCountry: meta.country
            });
            if (rng() < 0.5) {
                appendRow({
                    ts,
                    email: email.toUpperCase(),
                    stage: 'final',
                    gmailOk: true,
                    exit: tun.sn,
                    exitIp: tun.ip,
                    exitOrg: meta.org,
                    exitCity: meta.city,
                    exitCountry: meta.country
                });
            }
            persistCredentials({ email, password: `Pw!${CHAOS_SEED}#${step}`, totpSecret: 'JBSWY3DPEHPK3PXP', exit: tun.sn }, credFile);
            fs.appendFileSync(
                tokensFile,
                JSON.stringify({
                    email,
                    refresh_token: `1//0gChaosRefreshToken_${CHAOS_SEED}_${step}`,
                    eligibility: 'ready',
                    exit: tun.sn,
                    ts
                }) + '\n',
                { mode: 0o600 }
            );
            acceptedFinals += 1;
        } finally {
            await releaseResources(handles);
        }
    }

    // 4 unique exitIps in candidateTunnels * 2 final accounts max = 8 accepted final accounts!
    assert.equal(acceptedFinals, 8, '4 distinct exitIps (across 5 SNs + aged/failed noise) must admit exactly 8 final accounts');
    assert.ok(blockedByIpCap > 100);
    const postSignupCounts = countRolling7dFinalAccountsByIp(ledgerRows, baseNowMs);
    for (const [ip, set] of postSignupCounts.entries()) {
        assert.ok(set.size <= 2, `7-day rolling final cap violated for ${ip}: ${set.size}`);
    }

    // 2) AGENTS.md §9 Exit-Rebind Chaos:
    //    - Account `rebindTargetEmail` originally bound to dead tunnel `SN_LOST_01` (`192.0.2.99`, VNPT / Ho Chi Minh City).
    //    - Verify:
    //      a) If original tunnel is still alive (`same` or same-city `drift`), rebind is refused without force.
    //      b) When original tunnel is dead (`ip: ''`), candidate filtering rejects:
    //         - offline tunnels,
    //         - unstable tunnels where probe1 !== probe2,
    //         - cross-city (`203.0.113.20` Hanoi) & cross-country (`203.0.113.30` JP even with city string "Ho Chi Minh City"),
    //         - saturated 7-day exitIps (`203.0.113.10`, `203.0.113.11`, `203.0.113.12`, `203.0.113.13` already at 2 final accounts!),
    //         - tunnels locked by a concurrent task.
    //      c) Among remaining valid same-country + same-city candidates (`203.0.113.40` Viettel vs `203.0.113.50` VNPT),
    //         same-carrier (`203.0.113.50` VNPT) wins priority; if unavailable, different-carrier (`203.0.113.40` Viettel) is allowed!
    //      d) Rebind writes `event: 'exit-rebind'` preserving `prevExit/prevIp/prevOrg/prevCity`, updates `antigravity-tokens.jsonl`
    //         `exit`, clears `tunnel-lost.json`, and STRICTLY blocks any 2nd `exit-rebind` attempt (max 1 rebind per account)!
    const rebindEmail = `rebind.hero.${CHAOS_SEED}@gmail.com`;
    const origRecord = {
        ts: new Date(baseNowMs - 30 * 3600 * 1000).toISOString(),
        email: rebindEmail,
        stage: 'final',
        gmailOk: true,
        exit: 'SN_LOST_01',
        exitIp: '192.0.2.99',
        exitOrg: 'AS45899 VNPT Corp',
        exitCity: 'Ho Chi Minh City',
        exitCountry: 'VN'
    };
    appendRow(origRecord);
    persistCredentials({ email: rebindEmail, password: `RebindPw!${CHAOS_SEED}`, totpSecret: 'JBSWY3DPEHPK3PXP', exit: 'SN_LOST_01' }, credFile);
    fs.appendFileSync(
        tokensFile,
        JSON.stringify({
            email: rebindEmail,
            refresh_token: `1//0gRebindHeroToken_${CHAOS_SEED}`,
            eligibility: 'ready',
            exit: 'SN_LOST_01',
            ts: origRecord.ts
        }) + '\n',
        { mode: 0o600 }
    );
    fs.writeFileSync(
        lostFile,
        JSON.stringify({ [rebindEmail]: baseNowMs - 26 * 3600 * 1000 }),
        { mode: 0o600 }
    );

    async function executeGuardedRebind({
        email,
        originalProbeIp,
        candidates,
        force = false
    }) {
        const acctRows = ledgerRows.filter((r) => normalizeEmail(r.email) === normalizeEmail(email));
        const merged = Object.assign({}, ...acctRows);
        const priorRebinds = acctRows.filter((r) => r.event === 'exit-rebind');
        if (priorRebinds.length >= 1) {
            return { ok: false, code: 'MAX_ONE_REBIND_EXCEEDED', priorRebinds: priorRebinds.length };
        }
        if (originalProbeIp) {
            const origVerdict = await judgeExit(merged, { sn: merged.exit, ip: originalProbeIp }, () => {}, { metaLookup: lookup });
            if ((origVerdict.verdict === 'same' || origVerdict.verdict === 'drift') && !force) {
                return { ok: false, code: 'ORIGINAL_TUNNEL_STILL_USABLE', verdict: origVerdict.verdict };
            }
        }
        const rollingIpCounts = countRolling7dFinalAccountsByIp(ledgerRows, baseNowMs);
        const occupiedSns = new Set(
            ledgerRows
                .filter((r) => normalizeEmail(r.email) && normalizeEmail(r.email) !== normalizeEmail(email) && r.exit)
                .map((r) => String(r.exit))
        );

        const valid = [];
        for (const cand of candidates) {
            if (cand.status !== 'running' || !cand.device_online || !cand.sn || cand.sn === merged.exit) continue;
            if (occupiedSns.has(cand.sn)) continue;
            const p1 = cand.probe1 || '';
            const p2 = cand.probe2 || '';
            if (!p1 || p1 !== p2) continue; // Dual-probe stability required
            if ((rollingIpCounts.get(p1)?.size || 0) >= 2) continue; // AGENTS.md §7 & §9 7-day 2-account IP cap!
            const meta = await lookup(p1);
            if (!meta) continue;
            if (
                meta.country.toLowerCase() !== String(merged.exitCountry || '').toLowerCase() ||
                meta.city.toLowerCase() !== String(merged.exitCity || '').toLowerCase()
            ) {
                continue;
            }
            const locks = await acquireResources(
                [lockKeys.tunnel(cand.sn), lockKeys.exitIp(p1)],
                { lockDir, backend: 'file', ttlMs: 30_000, waitMs: 0 }
            );
            if (!locks) continue;
            await releaseResources(locks);
            const sameOrg = meta.org.toLowerCase() === String(merged.exitOrg || '').toLowerCase();
            valid.push({ sn: cand.sn, ip: p1, ...meta, sameOrg });
        }
        if (!valid.length) return { ok: false, code: 'NO_VALID_SAME_CITY_CANDIDATE' };
        valid.sort((a, b) => Number(b.sameOrg) - Number(a.sameOrg));
        const chosen = valid[0];

        const rebindRow = {
            ts: new Date(baseNowMs).toISOString(),
            email: normalizeEmail(email),
            event: 'exit-rebind',
            exit: chosen.sn,
            exitIp: chosen.ip,
            exitOrg: chosen.org,
            exitCity: chosen.city,
            exitRegion: chosen.region,
            exitCountry: chosen.country,
            prevExit: merged.exit,
            prevIp: merged.exitIp,
            prevOrg: merged.exitOrg,
            prevCity: merged.exitCity
        };
        appendRow(rebindRow);

        // Sync latest Antigravity token exit
        const tokLines = fs.readFileSync(tokensFile, 'utf8').split('\n');
        let lastIdx = -1;
        for (let i = 0; i < tokLines.length; i += 1) {
            if (!tokLines[i].trim()) continue;
            try {
                const parsed = JSON.parse(tokLines[i]);
                if (normalizeEmail(parsed.email) === normalizeEmail(email)) lastIdx = i;
            } catch { /* skip */ }
        }
        if (lastIdx >= 0) {
            const parsed = JSON.parse(tokLines[lastIdx]);
            parsed.exit = chosen.sn;
            tokLines[lastIdx] = JSON.stringify(parsed);
            fs.writeFileSync(tokensFile, tokLines.join('\n'), { mode: 0o600 });
        }
        const lostObj = JSON.parse(fs.readFileSync(lostFile, 'utf8'));
        delete lostObj[email];
        fs.writeFileSync(lostFile, JSON.stringify(lostObj), { mode: 0o600 });
        return { ok: true, chosen, rebindRow };
    }

    // (a) Original tunnel still alive (even drifted to another carrier in same city!) -> do NOT rebind without force
    const aliveNoRebind = await executeGuardedRebind({
        email: rebindEmail,
        originalProbeIp: '203.0.113.40', // Viettel in Ho Chi Minh City (same-city drift on original tunnel)
        candidates: []
    });
    assert.equal(aliveNoRebind.ok, false);
    assert.equal(aliveNoRebind.code, 'ORIGINAL_TUNNEL_STILL_USABLE');

    // (b) Hold lock on same-carrier candidate `SN_SAME_ORG_LOCKED` (`203.0.113.50`) so rebind must skip locked + saturated + unstable + foreign
    //     and cleanly pick the unlocked same-city different-carrier candidate `SN_DIFF_ORG_OK` (`203.0.113.40` Viettel)!
    const heldSameOrgLock = await acquireResource(lockKeys.exitIp('203.0.113.50'), {
        lockDir,
        backend: 'file',
        ttlMs: 30_000,
        waitMs: 0
    });
    assert.ok(heldSameOrgLock);

    const candidateList = shuffleInPlace(rng, [
        { sn: 'SN_OFFLINE', status: 'running', device_online: false, probe1: '203.0.113.40', probe2: '203.0.113.40' },
        { sn: 'SN_FLAPPING', status: 'running', device_online: true, probe1: '203.0.113.40', probe2: '203.0.113.50' },
        { sn: 'SN_SATURATED_IP', status: 'running', device_online: true, probe1: '203.0.113.10', probe2: '203.0.113.10' },
        { sn: 'SN_HANOI_FOREIGN', status: 'running', device_online: true, probe1: '203.0.113.20', probe2: '203.0.113.20' },
        { sn: 'SN_JP_FOREIGN', status: 'running', device_online: true, probe1: '203.0.113.30', probe2: '203.0.113.30' },
        { sn: 'SN_SAME_ORG_LOCKED', status: 'running', device_online: true, probe1: '203.0.113.50', probe2: '203.0.113.50' },
        { sn: 'SN_DIFF_ORG_OK', status: 'running', device_online: true, probe1: '203.0.113.40', probe2: '203.0.113.40' }
    ]);

    const firstRebind = await executeGuardedRebind({
        email: rebindEmail,
        originalProbeIp: '',
        candidates: candidateList
    });
    await heldSameOrgLock.release();

    assert.equal(firstRebind.ok, true);
    assert.equal(firstRebind.chosen.sn, 'SN_DIFF_ORG_OK');
    assert.equal(firstRebind.chosen.ip, '203.0.113.40');
    assert.equal(firstRebind.rebindRow.prevExit, 'SN_LOST_01');
    assert.equal(firstRebind.rebindRow.prevIp, '192.0.2.99');
    assert.equal(firstRebind.rebindRow.prevOrg, 'AS45899 VNPT Corp');
    assert.equal(firstRebind.rebindRow.prevCity, 'Ho Chi Minh City');

    // Verify second rebind attempt is strictly rejected (AGENTS.md §9: 换绑只换一次)
    const secondRebind = await executeGuardedRebind({
        email: rebindEmail,
        originalProbeIp: '',
        candidates: [{ sn: 'SN_SAME_ORG_UNLOCKED', status: 'running', device_online: true, probe1: '203.0.113.50', probe2: '203.0.113.50' }]
    });
    assert.equal(secondRebind.ok, false);
    assert.equal(secondRebind.code, 'MAX_ONE_REBIND_EXCEEDED');

    // Verify real `judgeExit` and real `createAccountManagerStore` reflect the rebound exit + synced token + cleared tunnelLost!
    const mergedAfterRebind = Object.assign(
        {},
        ...ledgerRows.filter((r) => normalizeEmail(r.email) === normalizeEmail(rebindEmail))
    );
    const postRebindVerdict = await judgeExit(
        mergedAfterRebind,
        { sn: 'SN_DIFF_ORG_OK', ip: '203.0.113.40' },
        () => {},
        { metaLookup: lookup }
    );
    assert.equal(postRebindVerdict.verdict, 'same');
    const oldTunnelVerdict = await judgeExit(
        mergedAfterRebind,
        { sn: 'SN_LOST_01', ip: '192.0.2.99' },
        () => {},
        { metaLookup: lookup }
    );
    assert.equal(oldTunnelVerdict.verdict, 'foreign', 'Old pre-rebind tunnel must now be rejected as foreign');

    const store = createAccountManagerStore({
        getProfilesDir: () => path.join(box, 'empty-profiles'),
        getStateDir: () => path.join(box, 'app-state'),
        env: { CAMOUFOX_FARM_STATE_DIR: stateDir },
        disableDevFallback: true
    });
    const snap = await store.listAccounts({ forceRefresh: true });
    const heroItem = snap.items.find((x) => x.email === rebindEmail);
    assert.ok(heroItem);
    assert.equal(heroItem.exit.sn, 'SN_DIFF_ORG_OK');
    assert.equal(heroItem.exit.ip, '203.0.113.40');
    assert.equal(heroItem.exit.org, 'AS7552 Viettel Group');
    assert.equal(heroItem.exit.city, 'Ho Chi Minh City');
    assert.equal(heroItem.exit.tunnelLost, false);
    assert.equal(heroItem.lastEvent, 'exit-rebind');

    // 3) End-to-end loopback subprocess verification of real `ops/scripts/rebind-exit.mjs`:
    //    - Isolated CAMOUFOX_FARM_STATE_DIR via `resolveFarmStateFile(...)` (zero repo `farm/state` touches)
    //    - Case-insensitive `trim().toLowerCase()` email matching across ledger, tokens, and tunnel-lost.json
    //    - Same-carrier priority over different-carrier same-city candidate, rejecting dead/occupied/flapping/foreign
    //    - Strict max-1 `exit-rebind` enforcement (2nd attempt rejected even with `--apply --force`)
    const cliBox = makeIsolatedSubdir('p2b-rebind-cli');
    const cliHome = path.join(cliBox, 'home');
    const cliStateDir = path.join(cliBox, 'isolated-farm-state');
    const cliBinDir = path.join(cliBox, 'bin');
    for (const d of [cliHome, cliStateDir, cliBinDir]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });

    const cliFlapCount = new Map();
    const rebindEdge = http.createServer((req, res) => {
        if (req.url?.startsWith('/api/v1/frontend/tunnels')) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                items: [
                    { sn: 'SN_CLI_DEAD', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_CLI_DEAD:pw@127.0.0.1:1080' },
                    { sn: 'SN_CLI_OCCUPIED', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_CLI_OCCUPIED:pw@127.0.0.1:1080' },
                    { sn: 'SN_CLI_FLAP', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_CLI_FLAP:pw@127.0.0.1:1080' },
                    { sn: 'SN_CLI_HANOI', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_CLI_HANOI:pw@127.0.0.1:1080' },
                    { sn: 'SN_CLI_VIETTEL', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_CLI_VIETTEL:pw@127.0.0.1:1080' },
                    { sn: 'SN_CLI_VNPT', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_CLI_VNPT:pw@127.0.0.1:1080' }
                ]
            }));
            return;
        }
        if (req.url?.startsWith('/probe-by-sn/')) {
            const sn = decodeURIComponent(req.url.slice('/probe-by-sn/'.length));
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            if (sn === 'SN_CLI_DEAD') {
                res.end('');
            } else if (sn === 'SN_CLI_OCCUPIED') {
                res.end('203.0.113.10');
            } else if (sn === 'SN_CLI_FLAP') {
                const c = (cliFlapCount.get(sn) || 0) + 1;
                cliFlapCount.set(sn, c);
                res.end(c % 2 === 1 ? '203.0.113.40' : '203.0.113.50');
            } else if (sn === 'SN_CLI_HANOI') {
                res.end('203.0.113.20');
            } else if (sn === 'SN_CLI_VIETTEL') {
                res.end('203.0.113.40');
            } else if (sn === 'SN_CLI_VNPT') {
                res.end('203.0.113.50');
            } else {
                res.end('');
            }
            return;
        }
        res.writeHead(404);
        res.end();
    });
    await new Promise((resolve) => rebindEdge.listen(0, '127.0.0.1', resolve));
    const rebindEdgePort = rebindEdge.address().port;
    trackCleanup(() => new Promise((resolve) => rebindEdge.close(() => resolve())));

    const cliMetaPath = path.join(cliBox, 'ip-meta.json');
    fs.writeFileSync(cliMetaPath, JSON.stringify(Object.fromEntries(ipGeo.entries())), { mode: 0o600 });
    fs.writeFileSync(
        path.join(cliBinDir, 'curl'),
        `#!${process.execPath}
import fs from 'node:fs';
const args = process.argv.slice(2);
const url = args.find((a) => /^https?:\\/\\//i.test(a)) || '';
const xIdx = args.indexOf('-x');
const proxyArg = xIdx >= 0 ? (args[xIdx + 1] || '') : '';
if (url.startsWith('http://127.0.0.1:${rebindEdgePort}/')) {
    const r = await fetch(url);
    process.stdout.write(await r.text());
    process.exit(0);
}
if (url.includes('api.ipify.org')) {
    const mSn = /scanner\\+([A-Za-z0-9._-]+)/.exec(proxyArg);
    const sn = mSn ? mSn[1] : '';
    const r = await fetch('http://127.0.0.1:${rebindEdgePort}/probe-by-sn/' + encodeURIComponent(sn));
    process.stdout.write(await r.text());
    process.exit(0);
}
const m = /ipinfo\\.io\\/([^/]+)\\/json/.exec(url);
if (m) {
    const table = JSON.parse(fs.readFileSync(${JSON.stringify(cliMetaPath)}, 'utf8'));
    if (table[m[1]]) process.stdout.write(JSON.stringify(table[m[1]]));
    process.exit(0);
}
process.exit(22);
`,
        { mode: 0o755 }
    );

    const cliCanonicalEmail = `rebind.cli.${CHAOS_SEED}@gmail.com`;
    const cliLedgerPath = path.join(cliStateDir, 'accounts-qr.jsonl');
    const cliTokensPath = path.join(cliStateDir, 'antigravity-tokens.jsonl');
    const cliLostPath = path.join(cliStateDir, 'tunnel-lost.json');

    fs.writeFileSync(
        cliLedgerPath,
        [
            JSON.stringify({
                ts: '2026-12-14T00:00:00.000Z',
                email: 'other.occupant@gmail.com',
                stage: 'final',
                exit: 'SN_CLI_OCCUPIED',
                exitIp: '203.0.113.10',
                exitOrg: 'AS45899 VNPT Corp',
                exitCity: 'Ho Chi Minh City',
                exitCountry: 'VN'
            }),
            JSON.stringify({
                ts: '2026-12-14T02:00:00.000Z',
                email: `Rebind.Cli.${CHAOS_SEED}@Gmail.Com`,
                stage: 'final',
                exit: 'SN_CLI_DEAD',
                exitIp: '192.0.2.99',
                exitOrg: 'AS45899 VNPT Corp',
                exitCity: 'Ho Chi Minh City',
                exitCountry: 'VN'
            })
        ].join('\n') + '\n',
        { mode: 0o600 }
    );
    fs.writeFileSync(
        cliTokensPath,
        JSON.stringify({
            email: `  REBIND.CLI.${CHAOS_SEED}@GMAIL.COM `,
            refresh_token: `1//0gCliRebindTok_${CHAOS_SEED}`,
            eligibility: 'ready',
            exit: 'SN_CLI_DEAD',
            ts: '2026-12-14T02:05:00.000Z'
        }) + '\n',
        { mode: 0o600 }
    );
    fs.writeFileSync(
        cliLostPath,
        JSON.stringify({
            [`REBIND.CLI.${CHAOS_SEED}@gmail.com`]: Date.now() - 28 * 3600 * 1000,
            'untouched.lost@gmail.com': Date.now() - 30 * 3600 * 1000
        }),
        { mode: 0o600 }
    );

    const runRebindCli = (cliArgs, vEmail) =>
        new Promise((resolve, reject) => {
            const child = spawn(process.execPath, [REBIND_EXIT_REALPATH, ...cliArgs], {
                cwd: cliBox,
                env: {
                    HOME: cliHome,
                    PATH: `${cliBinDir}${path.delimiter}${path.dirname(process.execPath)}${path.delimiter}/usr/bin:/bin`,
                    NODE_ENV: 'test',
                    PING0_GATE: 'off',
                    CAMOUFOX_FARM_STATE_DIR: cliStateDir,
                    PHONE_EDGE_BASE: `http://127.0.0.1:${rebindEdgePort}`,
                    V_EMAIL: vEmail
                },
                stdio: ['ignore', 'pipe', 'pipe']
            });
            let stdout = '';
            let stderr = '';
            child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
            child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
            child.on('error', reject);
            child.on('exit', (code) => resolve({ code, stdout, stderr }));
        });

    const cliRun1 = await runRebindCli(['--apply'], `  Rebind.Cli.${CHAOS_SEED}@GMAIL.com  `);
    assert.equal(cliRun1.code, 0, `rebind-exit.mjs 1st --apply failed: ${cliRun1.stdout}\n${cliRun1.stderr}`);
    const cliLedgerAfter1 = fs.readFileSync(cliLedgerPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const cliRebindRows1 = cliLedgerAfter1.filter((r) => r.event === 'exit-rebind');
    assert.equal(cliRebindRows1.length, 1);
    assert.equal(cliRebindRows1[0].email, cliCanonicalEmail);
    assert.equal(cliRebindRows1[0].exit, 'SN_CLI_VNPT', 'Same-carrier candidate SN_CLI_VNPT must win priority over Viettel');
    assert.equal(cliRebindRows1[0].exitIp, '203.0.113.50');
    assert.equal(cliRebindRows1[0].prevExit, 'SN_CLI_DEAD');
    assert.equal(cliRebindRows1[0].prevIp, '192.0.2.99');
    assert.equal(cliRebindRows1[0].prevOrg, 'AS45899 VNPT Corp');
    assert.equal(cliRebindRows1[0].prevCity, 'Ho Chi Minh City');

    const cliTokenAfter1 = JSON.parse(fs.readFileSync(cliTokensPath, 'utf8').trim());
    assert.equal(cliTokenAfter1.exit, 'SN_CLI_VNPT', 'antigravity-tokens.jsonl exit must sync under case-insensitive email match');

    const cliLostAfter1 = JSON.parse(fs.readFileSync(cliLostPath, 'utf8'));
    assert.equal(
        Object.keys(cliLostAfter1).some((k) => normalizeEmail(k) === cliCanonicalEmail),
        false,
        'tunnel-lost.json entry must be cleared case-insensitively after exit-rebind'
    );
    assert.ok(cliLostAfter1['untouched.lost@gmail.com']);

    // Second rebind attempt MUST fail closed even with `--apply --force` and mixed-case email
    const cliRun2 = await runRebindCli(['--apply', '--force'], cliCanonicalEmail.toUpperCase());
    assert.notEqual(cliRun2.code, 0, '2nd exit-rebind attempt MUST be rejected with non-zero exit code');
    assert.match(cliRun2.stdout, /exit-rebind|换绑一次/);
    const cliLedgerAfter2 = fs.readFileSync(cliLedgerPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(
        cliLedgerAfter2.filter((r) => r.event === 'exit-rebind').length,
        1,
        'Ledger must still contain strictly 1 exit-rebind row after rejected 2nd attempt'
    );
});

// ===========================================================================
// PILLAR 3: createdAt Normalization, Full Credential Export & Used/Unused Chaos
// ===========================================================================

test(`Chaos 3A & 3B (seed=${CHAOS_SEED}) [3158b38]: createdAt multi-source fallback, full credential export (email----password----totp_secret----refresh_token), malformed secret resilience, and zero PII/secret canary leakage`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x3A660006);
    const box = makeIsolatedSubdir('p3ab-store');
    const farmRoot = path.join(box, 'farm');
    const stateDir = path.join(farmRoot, 'state');
    const coreDir = path.join(farmRoot, 'core');
    const profilesDir = path.join(box, 'profiles');
    const appStateDir = path.join(box, 'app-state');
    for (const d of [stateDir, coreDir, profilesDir, appStateDir]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
    fs.symlinkSync(CRED_MOD_REALPATH, path.join(coreDir, 'credentials.mjs'));

    const credFile = path.join(stateDir, 'accounts-2fa.jsonl');
    const ledgerFile = path.join(stateDir, 'accounts-qr.jsonl');
    const tokensFile = path.join(stateDir, 'antigravity-tokens.jsonl');

    const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const randomBase32 = (len = 16) => {
        let s = '';
        for (let i = 0; i < len; i += 1) s += BASE32_ALPHABET[Math.floor(rng() * BASE32_ALPHABET.length)];
        return s;
    };

    const secretCanaries = new Set();
    const expectedOracles = new Map();
    const credLines = ['\uFEFF{"malformed_json_line": '];
    const ledgerLines = ['not-json-at-all'];
    const tokenLines = ['{"truncated_token":'];

    // Generate 90 randomized accounts spanning every credential/timestamp/malformation topology
    for (let i = 0; i < 90; i += 1) {
        const email = `acct.chaos.${CHAOS_SEED}.${String(i).padStart(3, '0')}@example.test`;
        const mixedEmail = i % 2 === 0 ? `  Acct.Chaos.${CHAOS_SEED}.${String(i).padStart(3, '0')}@Example.Test ` : email;
        const topology = i % 9;

        const pass = `CanaryPass!${CHAOS_SEED}_${i}_Xz9`;
        const totpSeed = randomBase32(16);
        const otpUri = `otpauth://totp/Google:${encodeURIComponent(email)}?secret=${totpSeed}&issuer=Google`;
        const rt1 = `1//0gCanaryRtOld_${CHAOS_SEED}_${i}_aaaaaaaaaaaa`;
        const rt2 = `1//0gCanaryRtLatest_${CHAOS_SEED}_${i}_bbbbbbbbbbbb`;
        const legacyPass = `LegacyStripPass!${CHAOS_SEED}_${i}`;
        const legacyTok = `ya29.LegacyStripAccess_${CHAOS_SEED}_${i}_cccccccccccc`;
        const legacyJwt = `eyJhbGciOiJSUzI1NiJ9.eyJidxI6${i}0000000000.CanaryJwtSig${CHAOS_SEED}_${i}`;

        const tCredCreated = `2026-12-0${(i % 9) + 1}T01:15:00.000Z`;
        const tCredAt = `2026-12-10T0${i % 9}:20:00.000Z`;
        const tLedgerEarly = `2026-12-11T03:00:00.000Z`;
        const tLedgerLate = `2026-12-15T09:00:00.000Z`;
        const tTokEarly = `2026-12-12T04:00:00.000Z`;
        const tTokLate = `2026-12-16T11:30:00.000Z`;

        let expectedCreatedAt = null;
        let hasPw = false;
        let has2fa = false;
        let hasRt = false;
        let validTotpCode = false;

        if (topology === 0) {
            // Full credentials (explicit createdAt + multi-row trailing empty rows that MUST NOT clobber password/totp + 2 RTs where latest wins)
            credLines.push(JSON.stringify({ email: mixedEmail, password: pass, totpSecret: totpSeed, createdAt: tCredCreated, at: tCredAt }));
            credLines.push(JSON.stringify({ email, password: '', totpSecret: '', at: tLedgerLate }));
            ledgerLines.push(JSON.stringify({ email, stage: 'final', gmailOk: true, ts: tLedgerLate }));
            tokenLines.push(JSON.stringify({ email, refresh_token: rt1, access_token: legacyTok, id_token: legacyJwt, ts: tTokEarly }));
            tokenLines.push(JSON.stringify({ email: mixedEmail, refresh_token: rt2, eligibility: 'ready', ts: tTokLate }));
            expectedCreatedAt = tCredCreated;
            hasPw = true; has2fa = true; hasRt = true; validTotpCode = true;
            [pass, totpSeed, rt1, rt2, legacyTok, legacyJwt].forEach((s) => secretCanaries.add(s));
        } else if (topology === 1) {
            // Multi-row credentials lacking explicit `createdAt` (including later mutation row + corrupt non-ISO `at` row):
            // `createdAt` MUST resolve to earliest valid timestamp (`tCredAt`), while latest mutation fields (`exit`, `lastCheckedAt`) stay intact!
            const earlyRow = JSON.stringify({
                email: mixedEmail,
                password: pass,
                totpSecret: '',
                otpauthUri: otpUri,
                exit: 'SN_CRED_EARLY',
                at: tCredAt
            });
            const corruptTsRow = JSON.stringify({
                email,
                password: '',
                totpSecret: '',
                at: 'not-a-valid-iso-timestamp'
            });
            const lateMutationRow = JSON.stringify({
                email,
                password: '',
                totpSecret: '',
                exit: 'SN_CRED_LATE',
                at: tLedgerLate
            });
            if (i % 2 === 0) {
                credLines.push(earlyRow, corruptTsRow, lateMutationRow);
            } else {
                credLines.push(lateMutationRow, corruptTsRow, earlyRow);
            }
            tokenLines.push(JSON.stringify({ email, refresh_token: rt2, ts: tTokLate }));
            expectedCreatedAt = tCredAt;
            hasPw = true; has2fa = true; hasRt = true; validTotpCode = true;
            [pass, totpSeed, otpUri, rt2].forEach((s) => secretCanaries.add(s));
        } else if (topology === 2) {
            // Ledger-only account with legacy plaintext secrets (MUST be stripped!) + multiple timestamps -> createdAt = earliest ledger ts
            ledgerLines.push(JSON.stringify({
                email: mixedEmail,
                stage: 'ready',
                password: legacyPass,
                totpSecret: totpSeed,
                otpauthUri: otpUri,
                token: legacyTok,
                refresh_token: rt1,
                access_token: legacyTok,
                id_token: legacyJwt,
                ts: tLedgerLate
            }));
            ledgerLines.push(JSON.stringify({ email, stage: 'exit-bound', checkedAt: tLedgerEarly }));
            expectedCreatedAt = tLedgerEarly;
            [legacyPass, totpSeed, otpUri, legacyTok, rt1, legacyJwt].forEach((s) => secretCanaries.add(s));
        } else if (topology === 3) {
            // Token-only account -> createdAt = earliest token timestamp
            tokenLines.push(JSON.stringify({ email: mixedEmail, refresh_token: rt2, ts: tTokLate }));
            tokenLines.push(JSON.stringify({ email, refresh_token: rt1, at: tTokEarly }));
            expectedCreatedAt = tTokEarly;
            hasRt = true;
            [rt1, rt2].forEach((s) => secretCanaries.add(s));
        } else if (topology === 4) {
            // Password + 2FA, NO RT -> ineligible for full credential export
            credLines.push(JSON.stringify({ email, password: pass, totpSecret: totpSeed, createdAt: tCredCreated }));
            expectedCreatedAt = tCredCreated;
            hasPw = true; has2fa = true; validTotpCode = true;
            [pass, totpSeed].forEach((s) => secretCanaries.add(s));
        } else if (topology === 5) {
            // Password + RT, NO 2FA -> ineligible for full credential export
            credLines.push(JSON.stringify({ email, password: pass, totpSecret: '', createdAt: tCredCreated }));
            tokenLines.push(JSON.stringify({ email, refresh_token: rt2, ts: tTokLate }));
            expectedCreatedAt = tCredCreated;
            hasPw = true; hasRt = true;
            [pass, rt2].forEach((s) => secretCanaries.add(s));
        } else if (topology === 6) {
            // 2FA + RT, NO Password -> PASSWORD_NOT_FOUND on reveal, ineligible for full export
            credLines.push(JSON.stringify({ email, password: '', totpSecret: totpSeed, createdAt: tCredCreated }));
            tokenLines.push(JSON.stringify({ email, refresh_token: rt2, ts: tTokLate }));
            expectedCreatedAt = tCredCreated;
            has2fa = true; hasRt = true; validTotpCode = true;
            [totpSeed, rt2].forEach((s) => secretCanaries.add(s));
        } else if (topology === 7) {
            // Malformed otpauth:// URI (`otpauth://[invalid-uri`) -> has2fa boolean true on raw presence, reveal fails gracefully with TOTP_NOT_FOUND
            const badUri = 'otpauth://[malformed-ipv6-host/secret=BAD';
            credLines.push(JSON.stringify({ email, password: pass, otpauthUri: badUri, createdAt: tCredCreated }));
            tokenLines.push(JSON.stringify({ email, refresh_token: rt2, ts: tTokLate }));
            expectedCreatedAt = tCredCreated;
            hasPw = true; has2fa = true; hasRt = true; validTotpCode = false;
            [pass, badUri, rt2].forEach((s) => secretCanaries.add(s));
        } else {
            // Non-base32 punctuation TOTP secret (`'!!!@@@###'`) -> totp_secret reveal returns raw string or totp_code fails with INVALID_TOTP_SECRET
            credLines.push(JSON.stringify({ email, password: pass, totpSecret: '!!!@@@###', createdAt: tCredCreated }));
            tokenLines.push(JSON.stringify({ email, refresh_token: rt2, ts: tTokLate }));
            expectedCreatedAt = tCredCreated;
            hasPw = true; has2fa = true; hasRt = true; validTotpCode = false;
            [pass, rt2].forEach((s) => secretCanaries.add(s));
        }

        expectedOracles.set(email, {
            topology,
            index: i,
            expectedCreatedAt,
            expectedExitSn: topology === 1 ? (i % 2 === 0 ? 'SN_CRED_LATE' : 'SN_CRED_EARLY') : null,
            expectedLastCheckedAt: topology === 1 ? tTokLate : null,
            hasPw,
            has2fa,
            hasRt,
            validTotpCode,
            expectedPass: pass,
            expectedTotpSeed: topology === 8 ? '!!!@@@###' : totpSeed,
            expectedRt: rt2
        });
    }

    fs.writeFileSync(credFile, shuffleInPlace(rng, credLines.slice(0, 1)).concat(credLines.slice(1)).join('\r\n') + '\r\n', { mode: 0o600 });
    fs.writeFileSync(ledgerFile, shuffleInPlace(rng, ledgerLines).join('\n') + '\n', { mode: 0o600 });
    fs.writeFileSync(tokensFile, tokenLines.join('\n') + '\n', { mode: 0o600 });

    const store = createAccountManagerStore({
        getProfilesDir: () => profilesDir,
        getStateDir: () => appStateDir,
        env: { CAMOUFOX_FARM_STATE_DIR: stateDir },
        disableDevFallback: true
    });

    const listed = await store.listAccounts({ forceRefresh: true });
    assert.equal(listed.configured, true);
    assert.equal(listed.items.length, 90);

    // Zero secret canary leak invariant across entire serialized listAccounts payload!
    const serializedList = JSON.stringify(listed);
    for (const canary of secretCanaries) {
        assert.equal(
            serializedList.includes(canary),
            false,
            `listAccounts leaked secret canary "${canary.slice(0, 18)}..."`
        );
    }

    // Mirror exact AccountsView.tsx full credential export bundle pipeline (`email----password----totp_secret----refresh_token`)
    const CREDENTIAL_EXPORT_DELIMITER = '----';
    const canExportFullCredentials = (item) => Boolean(item.hasPassword && item.has2fa && item.hasRt);
    const exportBundle = async (items) => {
        const lines = [];
        const skipped = [];
        const failed = [];
        for (const item of items) {
            if (!canExportFullCredentials(item)) {
                skipped.push(item.email);
                continue;
            }
            try {
                const [pw, twoFa, rt] = await Promise.all([
                    store.revealSecret({ email: item.email, field: 'password', confirm: true }),
                    store.revealSecret({ email: item.email, field: 'totp_secret', confirm: true }),
                    store.revealSecret({ email: item.email, field: 'refresh_token', confirm: true })
                ]);
                if (!pw.value || !twoFa.value || !rt.value) {
                    throw new Error('Missing full secret value');
                }
                lines.push([item.email, pw.value, twoFa.value, rt.value].join(CREDENTIAL_EXPORT_DELIMITER));
            } catch {
                failed.push(item.email);
            }
        }
        return { lines, skipped, failed };
    };

    // Guardrail negative checks on revealSecret
    await assert.rejects(
        () => store.revealSecret({ email: listed.items[0].email, field: 'password', confirm: false }),
        (err) => err?.status === 400 && err?.code === 'CONFIRM_REQUIRED'
    );
    await assert.rejects(
        () => store.revealSecret({ email: '   ', field: 'password', confirm: true }),
        (err) => err?.status === 400 && err?.code === 'INVALID_EMAIL'
    );
    await assert.rejects(
        () => store.revealSecret({ email: listed.items[0].email, field: 'cookies', confirm: true }),
        (err) => err?.status === 400 && err?.code === 'INVALID_FIELD'
    );

    // Verify per-account createdAt & reveal/TOTP resilience against oracle
    for (const item of listed.items) {
        const oracle = expectedOracles.get(item.email);
        assert.ok(oracle, `Unexpected item ${item.email}`);
        assert.equal(item.createdAt, oracle.expectedCreatedAt, `createdAt mismatch for ${item.email} (topology=${oracle.topology})`);
        if (oracle.expectedExitSn) {
            assert.equal(item.exit.sn, oracle.expectedExitSn, `Latest cred exit mutation mismatch for ${item.email}`);
        }
        if (oracle.expectedLastCheckedAt) {
            assert.equal(item.lastCheckedAt, oracle.expectedLastCheckedAt, `Latest lastCheckedAt mismatch for ${item.email}`);
        }
        assert.equal(item.hasPassword, oracle.hasPw);
        assert.equal(item.has2fa, oracle.has2fa);
        assert.equal(item.hasRt, oracle.hasRt);

        if (oracle.topology === 2) {
            // Legacy-ledger-only secrets MUST NOT be revealable
            await assert.rejects(
                () => store.revealSecret({ email: item.email, field: 'password', confirm: true }),
                (err) => err?.code === 'CRED_NOT_FOUND'
            );
            assert.equal(loadCredentials(item.email, credFile), null);
            assert.equal(hasFullCredentials(item.email, credFile), false);
        } else if (oracle.topology === 6) {
            await assert.rejects(
                () => store.revealSecret({ email: item.email, field: 'password', confirm: true }),
                (err) => err?.code === 'PASSWORD_NOT_FOUND'
            );
        } else if (oracle.topology === 7) {
            await assert.rejects(
                () => store.revealSecret({ email: item.email, field: 'totp_secret', confirm: true }),
                (err) => err?.code === 'TOTP_NOT_FOUND'
            );
        } else if (oracle.topology === 8) {
            await assert.rejects(
                () => store.revealSecret({ email: item.email, field: 'totp_code', confirm: true }),
                (err) => err?.code === 'INVALID_TOTP_SECRET'
            );
        } else if (oracle.validTotpCode) {
            const codeRes = await store.revealSecret({ email: item.email, field: 'totp_code', confirm: true });
            assert.match(codeRes.value, /^\d{6}$/);
            assert.ok(codeRes.secondsRemaining >= 1 && codeRes.secondsRemaining <= 30);
        }
    }

    // Verify full credential batch export bundle
    const bundle = await exportBundle(listed.items);
    // Topologies 0, 1, 8 have all 3 revealable strings (10 each = 30); topology 7 has malformed otpauthUri -> fails reveal (10);
    // Topologies 2, 3, 4, 5, 6 lack at least one boolean -> skipped (50).
    assert.equal(bundle.lines.length, 30);
    assert.equal(bundle.failed.length, 10);
    assert.equal(bundle.skipped.length, 50);

    for (const line of bundle.lines) {
        const parts = line.split(CREDENTIAL_EXPORT_DELIMITER);
        assert.equal(parts.length, 4, `Malformed credential export line: ${line}`);
        const [em, pw, seed, rt] = parts;
        const oracle = expectedOracles.get(em);
        assert.equal(pw, oracle.expectedPass);
        assert.equal(seed, oracle.expectedTotpSeed);
        assert.equal(rt, oracle.expectedRt);
    }

    // Server-mode offline error redaction & createdAt snake_case/credentialCreatedAt normalization check
    const rawLeakError = Object.assign(
        new Error(
            'Vault down: Bearer cfx_m_SuperSecretMachineTok999 rt=1//0gLeakRefreshToken123456789 ' +
            'ya29.LeakAccessToken123456789 otpauth://totp/x?secret=JBSWY3DPEHPK3PXP password="RawPasswordLeak88"'
        ),
        { status: 503 }
    );
    const serverStore = createAccountManagerStore({
        mode: 'server',
        getProfilesDir: () => profilesDir,
        getStateDir: () => appStateDir,
        getVaultClient: () => ({
            isConfigured: () => true,
            isNetworkFailureError: () => true,
            listPendingUploads: () => [],
            listAccounts: async () => { throw rawLeakError; },
            getOfflineCachedAccounts: () => ({
                configured: true,
                cachedAt: '2026-12-17T01:00:00.000Z',
                items: [
                    { email: 'SrvSnake@Example.Test', created_at: '2026-12-08T00:00:00.000Z', hasRt: true, used: false },
                    { email: 'SrvCredTs@Example.Test', credentialCreatedAt: '2026-12-09T00:00:00.000Z', hasRt: false, used: true, usedAt: '2026-12-16T05:00:00.000Z' }
                ]
            })
        }),
        disableDevFallback: true
    });
    const offlineSnap = await serverStore.listAccounts();
    assert.equal(offlineSnap.offline, true);
    const offlineJson = JSON.stringify(offlineSnap);
    for (const forbidden of ['SuperSecretMachineTok999', '0gLeakRefreshToken123456789', 'LeakAccessToken123456789', 'JBSWY3DPEHPK3PXP', 'RawPasswordLeak88']) {
        assert.equal(offlineJson.includes(forbidden), false, `Offline server snapshot leaked secret "${forbidden}"`);
    }
    assert.equal(offlineSnap.items.find((x) => x.email === 'srvsnake@example.test').createdAt, '2026-12-08T00:00:00.000Z');
    assert.equal(offlineSnap.items.find((x) => x.email === 'srvcredts@example.test').createdAt, '2026-12-09T00:00:00.000Z');
    assert.equal(offlineSnap.items.find((x) => x.email === 'srvcredts@example.test').used, true);
});

test(`Chaos 3C (seed=${CHAOS_SEED}) [3158b38 & 285cae8]: Randomized concurrent/interleaved setUsed mutations, 0o600 marks file invariants, corrupted/legacy marks recovery, and used/unused/has_rt_unused filter transitions`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x3C770007);
    const box = makeIsolatedSubdir('p3c-used-marks');
    const farmRoot = path.join(box, 'farm');
    const stateDir = path.join(farmRoot, 'state');
    const coreDir = path.join(farmRoot, 'core');
    const profilesDir = path.join(box, 'profiles');
    const appStateDir = path.join(box, 'app-state');
    for (const d of [stateDir, coreDir, profilesDir, appStateDir]) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
    fs.symlinkSync(CRED_MOD_REALPATH, path.join(coreDir, 'credentials.mjs'));

    const credFile = path.join(stateDir, 'accounts-2fa.jsonl');
    const tokensFile = path.join(stateDir, 'antigravity-tokens.jsonl');

    const emails = [];
    const hasRtByEmail = new Map();
    for (let i = 0; i < 24; i += 1) {
        const email = `mark.acct.${i}@example.test`;
        emails.push(email);
        persistCredentials({
            email,
            password: `MarkSecretPw!${CHAOS_SEED}_${i}`,
            totpSecret: 'JBSWY3DPEHPK3PXP',
            createdAt: `2026-12-10T00:${String(i).padStart(2, '0')}:00.000Z`
        }, credFile);
        const hasRt = i % 2 === 0;
        hasRtByEmail.set(email, hasRt);
        if (hasRt) {
            fs.appendFileSync(
                tokensFile,
                JSON.stringify({
                    email,
                    refresh_token: `1//0gMarkToken_${CHAOS_SEED}_${i}`,
                    eligibility: 'ready',
                    ts: '2026-12-15T00:00:00.000Z'
                }) + '\n',
                { mode: 0o600 }
            );
        }
    }

    const marksPath = path.join(appStateDir, 'account-manager-marks.json');

    // 1) Legacy flat boolean format `{ "Mark.Acct.0@Example.Test": true, "mark.acct.1@example.test": { "used": false } }`
    //    and corrupted JSON recovery before randomized mutations
    fs.writeFileSync(
        marksPath,
        JSON.stringify({
            'Mark.Acct.0@Example.Test': true,
            'mark.acct.1@example.test': { used: false, usedAt: '2026-12-12T00:00:00.000Z' }
        }),
        { mode: 0o600 }
    );

    const store = createAccountManagerStore({
        getProfilesDir: () => profilesDir,
        getStateDir: () => appStateDir,
        env: { CAMOUFOX_FARM_STATE_DIR: stateDir },
        cacheTtlMs: 60_000, // Long TTL to prove setUsed properly invalidates cache!
        disableDevFallback: true
    });

    const initialSnap = await store.listAccounts();
    assert.equal(initialSnap.items.find((x) => x.email === 'mark.acct.0@example.test').used, true);
    assert.equal(initialSnap.items.find((x) => x.email === 'mark.acct.1@example.test').used, false);

    // Corrupted marks file on disk MUST degrade gracefully to empty marks without crashing listAccounts or setUsed
    fs.writeFileSync(marksPath, '{broken-json', { mode: 0o600 });
    const afterCorrupt = await store.listAccounts({ forceRefresh: true });
    assert.equal(afterCorrupt.items.every((x) => x.used === false), true);

    await assert.rejects(
        () => store.setUsed({ email: '  ', used: true }),
        (err) => err?.status === 400 && err?.code === 'INVALID_EMAIL'
    );

    // 2) 220 interleaved/concurrent setUsed + listAccounts + filter transition steps against oracle state machine
    const oracleUsed = new Map(); // email -> { used: boolean, usedAt: string | null }
    for (const e of emails) oracleUsed.set(e, { used: false, usedAt: null });

    // AccountsView filter oracle (commit 285cae8: unused & has_rt_unused)
    const filterViewItems = (items, filterKey) => {
        if (filterKey === 'unused') return items.filter((item) => !item.used);
        if (filterKey === 'has_rt_unused') return items.filter((item) => item.hasRt && !item.used);
        if (filterKey === 'has_rt') return items.filter((item) => item.hasRt);
        return items;
    };

    for (let step = 0; step < 220; step += 1) {
        const batchSize = randInt(rng, 1, 4);
        const ops = [];
        for (let b = 0; b < batchSize; b += 1) {
            const target = pick(rng, emails);
            const casedTarget = rng() < 0.5 ? `  ${target.toUpperCase()} ` : target;
            const nextUsedBool = rng() < 0.55;
            const argUsed = !nextUsedBool && rng() < 0.35 ? 'false' : nextUsedBool;
            ops.push(
                store.setUsed({ email: casedTarget, used: argUsed }).then((res) => {
                    const prev = oracleUsed.get(target);
                    assert.equal(res.email, target);
                    assert.equal(res.used, nextUsedBool);
                    if (nextUsedBool) {
                        assert.ok(res.usedAt, 'Marking used=true must populate ISO usedAt');
                        if (prev.used && prev.usedAt) {
                            // Idempotent re-mark MUST preserve original usedAt timestamp!
                            assert.equal(res.usedAt, prev.usedAt, 'Repeated setUsed(true) must preserve original usedAt');
                        }
                        oracleUsed.set(target, { used: true, usedAt: res.usedAt });
                    } else {
                        assert.equal(res.usedAt, null);
                        oracleUsed.set(target, { used: false, usedAt: null });
                    }
                })
            );
        }
        await Promise.all(ops);

        if (step % 5 === 0 || step === 219) {
            // Query WITHOUT forceRefresh to verify setUsed invalidated cache!
            const snap = await store.listAccounts({ forceRefresh: false });
            for (const item of snap.items) {
                const expected = oracleUsed.get(item.email);
                assert.equal(item.used, expected.used, `Step ${step}: used mismatch for ${item.email}`);
                assert.equal(item.usedAt, expected.usedAt, `Step ${step}: usedAt mismatch for ${item.email}`);
            }

            const expectedUnused = emails.filter((e) => !oracleUsed.get(e).used).sort();
            const expectedRtUnused = emails.filter((e) => hasRtByEmail.get(e) && !oracleUsed.get(e).used).sort();

            const actualUnused = filterViewItems(snap.items, 'unused').map((x) => x.email).sort();
            const actualRtUnused = filterViewItems(snap.items, 'has_rt_unused').map((x) => x.email).sort();
            assert.deepEqual(actualUnused, expectedUnused);
            assert.deepEqual(actualRtUnused, expectedRtUnused);

            // Directly verify store.listAccounts({ filter: 'unused' | 'has_rt_unused' }) in applyQueryAndFilter
            const storeUnused = await store.listAccounts({
                filter: step % 2 === 0 ? 'unused' : '  UNUSED ',
                forceRefresh: false
            });
            const storeRtUnused = await store.listAccounts({
                filter: step % 2 === 0 ? 'has_rt_unused' : ' HAS_RT_UNUSED ',
                forceRefresh: false
            });
            assert.deepEqual(storeUnused.items.map((x) => x.email).sort(), expectedUnused);
            assert.deepEqual(storeRtUnused.items.map((x) => x.email).sort(), expectedRtUnused);
        }
    }

    // Verify persisted account-manager-marks.json permissions (0o600), schema, and zero secrets
    assert.equal(fs.existsSync(marksPath), true);
    assert.equal(fs.statSync(marksPath).mode & 0o777, 0o600, 'account-manager-marks.json must be chmod 0600');
    const rawMarksText = fs.readFileSync(marksPath, 'utf8');
    assert.equal(rawMarksText.includes('MarkSecretPw!'), false);
    assert.equal(rawMarksText.includes('1//0gMarkToken_'), false);
    const parsedMarks = JSON.parse(rawMarksText);
    assert.equal(parsedMarks.version, 1);

    // Fresh store instance (simulating Studio restart) reloads exact marks & merges with server-mode remote items
    const restartedStore = createAccountManagerStore({
        mode: 'server',
        getProfilesDir: () => profilesDir,
        getStateDir: () => appStateDir,
        getVaultClient: () => ({
            isConfigured: () => true,
            listPendingUploads: () => [],
            listAccounts: async () => ({
                configured: true,
                items: emails.map((email, idx) => ({
                    id: `srv-${idx}`,
                    email,
                    hasRt: hasRtByEmail.get(email),
                    hasPassword: true,
                    has2fa: true,
                    used: idx === 0 ? true : false, // idx 0 remotely marked used even if locally unmarked
                    usedAt: idx === 0 ? '2026-12-17T00:00:00.000Z' : null,
                    createdAt: '2026-12-10T00:00:00.000Z'
                }))
            })
        }),
        disableDevFallback: true
    });
    const mergedServerList = await restartedStore.listAccounts();
    for (let idx = 0; idx < emails.length; idx += 1) {
        const email = emails[idx];
        const localOracle = oracleUsed.get(email);
        const item = mergedServerList.items.find((x) => x.email === email);
        assert.equal(item.used, Boolean(localOracle.used || idx === 0));
    }
    const expectedSrvUnused = emails
        .filter((email, idx) => !Boolean(oracleUsed.get(email).used || idx === 0))
        .sort();
    const expectedSrvRtUnused = emails
        .filter((email, idx) => hasRtByEmail.get(email) && !Boolean(oracleUsed.get(email).used || idx === 0))
        .sort();
    const srvUnusedList = await restartedStore.listAccounts({ filter: 'unused' });
    const srvRtUnusedList = await restartedStore.listAccounts({ filter: 'has_rt_unused' });
    assert.deepEqual(srvUnusedList.items.map((x) => x.email).sort(), expectedSrvUnused);
    assert.deepEqual(srvRtUnusedList.items.map((x) => x.email).sort(), expectedSrvRtUnused);
});
