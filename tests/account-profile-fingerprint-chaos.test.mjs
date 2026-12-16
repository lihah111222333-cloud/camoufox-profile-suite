// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded Account Profile Reuse, Geo/Accept-Language Sync,
// Tracker-Cookie Purge Guardrail & Login-State Preservation Chaos Test Suite.
// Targets commits v1.0.109 (7011febde) & v1.0.97 (6713e034c).
// 100% isolated in temporary directories with in-memory mock Camoufox launcher (zero external network / browser spawns).

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { Worker } from 'node:worker_threads';

// ---------------------------------------------------------------------------
// 0. Snapshot & Isolate Environment BEFORE Importing Production Modules
// ---------------------------------------------------------------------------
const ENV_KEYS_TO_RESTORE = [
    'NODE_ENV',
    'PING0_GATE',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_STORAGE_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'FARM_HEADLESS',
    'CAMOUFOX_HEADLESS',
    'FARM_OS',
    'CAMERA_INJECT_URL'
];
const savedEnvSnapshot = new Map(
    ENV_KEYS_TO_RESTORE.map((k) => [k, Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined])
);

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'acct-profile-fp-chaos-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
delete process.env.CAMERA_INJECT_URL;

const { getStateDirectory, getDefaultProfilesDirectory } = await import('../fingerprint/src/utils/state-paths.js');
const assertInsideTmpRoot = (label, targetPath) => {
    const resolved = fs.existsSync(targetPath) ? fs.realpathSync(targetPath) : path.resolve(targetPath);
    const rel = path.relative(tmpRoot, resolved);
    assert.ok(
        rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel)),
        `${label} (${targetPath}) must stay strictly inside isolated tmpRoot (${tmpRoot})`
    );
};
assertInsideTmpRoot('resolvedStateDir', getStateDirectory());
assertInsideTmpRoot('resolvedProfilesDir', getDefaultProfilesDirectory());

const accountProfileMod = await import('../farm/core/account-profile.mjs');
const {
    PROXY_HARDENING_PREFS,
    SESSION_KEEP_PREFS,
    isSafeProfileId,
    isPidAlive,
    canonicalizeBcp47Tag,
    canonicalizeLocaleList,
    stripConflictingSessionKeepPrefsText,
    mergeSessionKeepPrefs,
    mergeProxyHardeningPrefs,
    syncReusedProfileGeoMetadata,
    clearStaleLease,
    forceClearLeaseDir,
    profileIdForAccount,
    openAccountProfile,
    listNativeProfiles,
    openAccountBrowser,
    countLoginCookies,
    trackGoodStorageState,
    restoreGoodStorageState,
    saveLoginState
} = accountProfileMod;

const {
    COUNTRY_MATRIX,
    SUPPORTED_COUNTRIES
} = await import('../farm/core/env-matrix.js');

const {
    COUNTRY_GEO_PROFILE_CATALOG,
    expandCompatibleLanguages,
    buildAcceptLanguageHeader
} = await import('../fingerprint/src/camoufox/device-presets.js');

const client = await import('../fingerprint/src/camoufox/client.js');

// ---------------------------------------------------------------------------
// 1. Deterministic Seeded PRNG & Cleanup Harness
// ---------------------------------------------------------------------------
const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261213;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261213;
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

const unhandledRejections = [];
const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
};
process.on('unhandledRejection', onUnhandledRejection);

test.after(async () => {
    process.off('unhandledRejection', onUnhandledRejection);
    try {
        await client.stopAllActiveProfiles('chaos-test-cleanup');
    } catch { /* ignore */ }
    try {
        await client.closeSharedBrowser();
    } catch { /* ignore */ }
    try {
        client.setCamoufoxModule(null);
        client.unregisterProcessCleanupHooks?.();
    } catch { /* ignore */ }
    for (const [k, v] of savedEnvSnapshot.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
    }
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch { /* ignore */ }
    assert.equal(unhandledRejections.length, 0, `Unhandled promise rejections detected: ${unhandledRejections.length}`);
});

// Canonical RFC-9110 Accept-Language q-factor formatter aligned with device-presets q-step rule:
// primary tag has no q-param; subsequent tags descend from 0.9 by 0.1 down to floor 0.1.
function canonicalAcceptLanguage(langs) {
    return langs
        .map((l, i) => (i === 0 ? l : `${l};q=${Math.max(0.1, 0.9 - 0.1 * (i - 1)).toFixed(1)}`))
        .join(',');
}

function findGuaranteedDeadPid(rng) {
    const candidates = [999991, 1999993, 2999997, 3800003];
    for (let i = 0; i < 16; i += 1) candidates.push(randInt(rng, 900000, 3999999));
    for (const pid of candidates) {
        if (pid === process.pid || pid === process.ppid) continue;
        try {
            process.kill(pid, 0);
        } catch (err) {
            if (err && err.code === 'ESRCH') return pid;
        }
    }
    return 3999971;
}

const GOOGLE_LOGIN_COOKIE_NAMES = [
    'SID',
    'HSID',
    'SSID',
    'APISID',
    'SAPISID',
    '__Secure-1PSID',
    '__Secure-3PSID',
    '__Secure-1PSIDTS',
    '__Secure-3PSIDTS',
    'LSID'
];

function buildGoogleLoginCookies({ count = 10, generation = 'g1', domain = '.google.com' } = {}) {
    const out = [];
    for (let i = 0; i < count; i += 1) {
        const baseName = GOOGLE_LOGIN_COOKIE_NAMES[i % GOOGLE_LOGIN_COOKIE_NAMES.length];
        const name = i < GOOGLE_LOGIN_COOKIE_NAMES.length ? baseName : `${baseName}_EXTRA_${i}`;
        out.push({
            name,
            value: `val_${generation}_${i}_${'x'.repeat(24)}`,
            domain: baseName === 'LSID' ? 'accounts.google.com' : domain,
            path: '/',
            expires: 1893456000,
            httpOnly: true,
            secure: true,
            sameSite: 'Lax'
        });
    }
    // Include realistic non-auth Google cookies as well
    out.push(
        { name: 'NID', value: `nid_${generation}`, domain: '.google.com', path: '/', expires: 1893456000, httpOnly: true, secure: true, sameSite: 'None' },
        { name: 'AEC', value: `aec_${generation}`, domain: '.google.com', path: '/', expires: 1893456000, httpOnly: true, secure: true, sameSite: 'Lax' }
    );
    return out;
}

function createMockCamoufoxHarness({ failFirstStartForIds = new Set(), cookiesByProfile = new Map() } = {}) {
    const launches = [];
    const contexts = [];
    client.setCamoufoxModule({
        AsyncCamoufox: async (launchOpts) => {
            launches.push(structuredClone({
                os: launchOpts.os,
                headless: launchOpts.headless,
                locale: launchOpts.locale,
                proxy: launchOpts.proxy || null,
                firefox_user_prefs: launchOpts.firefox_user_prefs || null,
                config: launchOpts.config || null
            }));
            return {
                isConnected: () => true,
                on: () => {},
                close: async () => {},
                newContext: async (ctxOpts) => {
                    contexts.push(ctxOpts);
                    const initialCookies = Array.isArray(ctxOpts?.storageState?.cookies)
                        ? [...ctxOpts.storageState.cookies]
                        : [];
                    let liveCookies = initialCookies;
                    const page = {
                        url: () => 'https://mail.google.com/mail/u/0/#inbox',
                        isClosed: () => false,
                        on: () => {},
                        evaluate: async () => [{ name: 'gm_theme', value: 'dark' }],
                        close: async () => {}
                    };
                    return {
                        route: async () => {},
                        unroute: async () => {},
                        on: () => {},
                        once: () => {},
                        isClosed: () => false,
                        pages: () => [page],
                        newPage: async () => page,
                        cookies: async () => liveCookies,
                        addCookies: async (c) => { liveCookies = [...liveCookies, ...c]; },
                        storageState: async () => ({
                            cookies: liveCookies,
                            origins: [{ origin: 'https://mail.google.com', localStorage: [{ name: 'gm_theme', value: 'dark' }] }]
                        }),
                        close: async () => {}
                    };
                }
            };
        }
    });
    return { launches, contexts, cookiesByProfile, failFirstStartForIds };
}

// ---------------------------------------------------------------------------
// Suite 1A: syncReusedProfileGeoMetadata Multi-Country Round-Trip Chaos
// ---------------------------------------------------------------------------
test(`Chaos Suite 1A (seed=${CHAOS_SEED}): syncReusedProfileGeoMetadata 60+ rapid multi-country switches (US->JP->DE->BR->US->TW->GB + random walk) rewrite canonical acceptLanguage aligned with device-presets q-spec`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1a01);
    const dir = path.join(tmpRoot, `suite-1a-${CHAOS_SEED}`);
    const pid = `prof-geo-walk-${CHAOS_SEED}`;
    fs.mkdirSync(path.join(dir, pid), { recursive: true });
    const metaPath = path.join(dir, pid, 'profile.json');

    // Verify canonical q-factor formula matches device-presets buildAcceptLanguageHeader on expanded lists
    for (const sample of [
        ['en-US', 'en'],
        ['de-DE', 'de', 'en-US', 'en'],
        ['ja-JP', 'ja', 'en-US', 'en'],
        ['pt-BR', 'pt', 'en-US', 'en']
    ]) {
        assert.equal(
            canonicalAcceptLanguage(sample),
            buildAcceptLanguageHeader(sample),
            `Canonical q-spec must match device-presets buildAcceptLanguageHeader for ${JSON.stringify(sample)}`
        );
    }

    fs.writeFileSync(
        metaPath,
        JSON.stringify({
            id: pid,
            profileId: pid,
            proxy: 'socks5://user:pass@198.51.100.10:1080',
            country: 'US',
            timezoneId: 'America/New_York',
            resolvedTimezoneId: 'America/New_York',
            locale: 'en-US',
            resolvedLocale: 'en-US',
            resolvedLanguages: ['en-US', 'en'],
            acceptLanguage: 'en-US,en;q=0.9',
            deviceModel: 'ThinkPad X1 Carbon Gen 11',
            seeds: { audioFp: 101, canvasMark: 202, clientRectFp: 303 }
        }, null, 2) + '\n'
    );

    const mandatorySequence = ['US', 'JP', 'DE', 'BR', 'US', 'TW', 'GB'];
    const extendedPool = [...SUPPORTED_COUNTRIES, 'TW', 'HK', 'ES', 'IT', 'PL', 'IN'];
    const fullSequence = [
        ...mandatorySequence,
        ...Array.from({ length: 56 }, () => pick(rng, extendedPool))
    ];

    let prevCountry = 'US';
    let prevLocales = ['en-US', 'en'];
    let prevTz = 'America/New_York';

    for (const [stepIdx, country] of fullSequence.entries()) {
        const res = await syncReusedProfileGeoMetadata(pid, {
            profilesDir: dir,
            country
        });
        assert.equal(res.hasPersistedProxy, true, `Step ${stepIdx} (${country}): hasPersistedProxy must remain true`);

        const disk = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        const matrixEntry = COUNTRY_MATRIX[country] || null;
        const catalogEntry = COUNTRY_GEO_PROFILE_CATALOG[country] || null;

        // Core coherence invariant: country, timezoneId, resolvedLocale, resolvedLanguages, and acceptLanguage
        // must NEVER split-brain (e.g. country='TW' paired with 'America/New_York' + 'en-US')!
        assert.ok(matrixEntry || catalogEntry, `Test pool country ${country} must exist in matrix or geo catalog`);
        const expectedTz = matrixEntry ? matrixEntry.timezone : catalogEntry.timeZone;
        const expectedLangs = matrixEntry
            ? canonicalizeLocaleList(matrixEntry.languages)
            : canonicalizeLocaleList(catalogEntry.primaryLang);

        if (country === prevCountry) {
            assert.equal(res.updated, false, `Step ${stepIdx}: same-country (${country}) reuse must report updated=false`);
        } else {
            assert.equal(res.updated, true, `Step ${stepIdx}: switching ${prevCountry} -> ${country} must update geo metadata`);
        }

        assert.equal(disk.country, country, `Step ${stepIdx}: country mismatch`);
        assert.equal(disk.timezoneId, expectedTz, `Step ${stepIdx} (${prevCountry}->${country}): timezoneId split-brain`);
        assert.equal(disk.resolvedTimezoneId, expectedTz, `Step ${stepIdx} (${prevCountry}->${country}): resolvedTimezoneId split-brain`);
        assert.equal(disk.resolvedLocale, expectedLangs[0], `Step ${stepIdx} (${prevCountry}->${country}): resolvedLocale split-brain`);
        assert.deepEqual(disk.resolvedLanguages, expectedLangs, `Step ${stepIdx} (${prevCountry}->${country}): resolvedLanguages mismatch`);

        const localesTrulyChanged = JSON.stringify(prevLocales) !== JSON.stringify(expectedLangs);
        if (localesTrulyChanged) {
            assert.equal(
                disk.acceptLanguage,
                canonicalAcceptLanguage(expectedLangs),
                `Step ${stepIdx} (${prevCountry}->${country}): acceptLanguage must be rewritten to canonical q-format`
            );
        }

        // Hardware fingerprint & proxy fields must never be mutated by geo sync
        assert.equal(disk.proxy, 'socks5://user:pass@198.51.100.10:1080');
        assert.equal(disk.deviceModel, 'ThinkPad X1 Carbon Gen 11');
        assert.deepEqual(disk.seeds, { audioFp: 101, canvasMark: 202, clientRectFp: 303 });

        prevCountry = disk.country;
        prevLocales = disk.resolvedLanguages;
        prevTz = disk.timezoneId;
    }
    assert.ok(prevTz);
});

// ---------------------------------------------------------------------------
// Suite 1B: syncReusedProfileGeoMetadata Broken Accept-Language Auto-Healing
// ---------------------------------------------------------------------------
test(`Chaos Suite 1B (seed=${CHAOS_SEED}): syncReusedProfileGeoMetadata heals missing-q, partial-q, out-of-order-q, malformed-q, mixed-case, and whitespace-corrupted acceptLanguage when locale list is unchanged`, async () => {
    const dir = path.join(tmpRoot, `suite-1b-${CHAOS_SEED}`);
    fs.mkdirSync(dir, { recursive: true });

    const brokenCases = [
        // 1. Complete q-loss (2 and 3 languages)
        {
            label: '2-lang complete q-loss',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: 'en-US,en',
            expectedAccept: 'en-US,en;q=0.9'
        },
        {
            label: '3-lang complete q-loss',
            country: 'DE',
            locales: ['de-DE', 'de', 'en'],
            tz: 'Europe/Berlin',
            corruptAccept: 'de-DE,de,en',
            expectedAccept: 'de-DE,de;q=0.9,en;q=0.8'
        },
        // 2. Partial q-loss (middle tag missing q, tail tag has q)
        {
            label: '3-lang partial q-loss on 2nd tag',
            country: 'DE',
            locales: ['de-DE', 'de', 'en'],
            tz: 'Europe/Berlin',
            corruptAccept: 'de-DE,de,en;q=0.8',
            expectedAccept: 'de-DE,de;q=0.9,en;q=0.8'
        },
        {
            label: '3-lang partial q-loss on 3rd tag',
            country: 'JP',
            locales: ['ja-JP', 'ja', 'en'],
            tz: 'Asia/Tokyo',
            corruptAccept: 'ja-JP,ja;q=0.9,en',
            expectedAccept: 'ja-JP,ja;q=0.9,en;q=0.8'
        },
        // 3. Out-of-order / non-monotonic q-values or primary tag carrying <1 q-weight
        {
            label: 'inverted ascending q-values (0.4 < 0.9)',
            country: 'DE',
            locales: ['de-DE', 'de', 'en'],
            tz: 'Europe/Berlin',
            corruptAccept: 'de-DE,de;q=0.4,en;q=0.9',
            expectedAccept: 'de-DE,de;q=0.9,en;q=0.8'
        },
        {
            label: 'primary tag carrying explicit q<1',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: 'en-US;q=0.5,en;q=0.9',
            expectedAccept: 'en-US,en;q=0.9'
        },
        // 4. Malformed / NaN / out-of-range q-values
        {
            label: 'empty q= parameter',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: 'en-US,en;q=',
            expectedAccept: 'en-US,en;q=0.9'
        },
        {
            label: 'non-numeric q=abc',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: 'en-US,en;q=abc',
            expectedAccept: 'en-US,en;q=0.9'
        },
        {
            label: 'q > 1.0 out-of-range (q=1.5)',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: 'en-US,en;q=1.5',
            expectedAccept: 'en-US,en;q=0.9'
        },
        {
            label: 'q <= 0 out-of-range (q=0)',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: 'en-US,en;q=0',
            expectedAccept: 'en-US,en;q=0.9'
        },
        {
            label: 'negative q=-0.3',
            country: 'BR',
            locales: ['pt-BR', 'pt', 'en'],
            tz: 'America/Sao_Paulo',
            corruptAccept: 'pt-BR,pt;q=-0.3,en;q=0.8',
            expectedAccept: 'pt-BR,pt;q=0.9,en;q=0.8'
        },
        // 5. Mixed case & extraneous whitespace
        {
            label: 'mixed case & extra spaces around commas/semicolons',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: '  EN-us ,  EN ; Q=0.9  ',
            expectedAccept: 'en-US,en;q=0.9'
        },
        {
            label: 'wrong BCP-47 region casing (de-de,DE;Q=0.9,EN;q=0.8)',
            country: 'DE',
            locales: ['de-DE', 'de', 'en'],
            tz: 'Europe/Berlin',
            corruptAccept: 'de-de,DE;Q=0.9,EN;q=0.8',
            expectedAccept: 'de-DE,de;q=0.9,en;q=0.8'
        },
        // 6. Missing / empty / truncated acceptLanguage
        {
            label: 'empty string acceptLanguage',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: '',
            expectedAccept: 'en-US,en;q=0.9'
        },
        {
            label: 'null acceptLanguage',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: null,
            expectedAccept: 'en-US,en;q=0.9'
        },
        {
            label: 'truncated single-tag acceptLanguage when 2 locales exist',
            country: 'US',
            locales: ['en-US', 'en'],
            tz: 'America/New_York',
            corruptAccept: 'en-US',
            expectedAccept: 'en-US,en;q=0.9'
        },
        {
            label: 'mismatched stale language tags inside acceptLanguage despite updated resolvedLanguages',
            country: 'JP',
            locales: ['ja-JP', 'ja', 'en'],
            tz: 'Asia/Tokyo',
            corruptAccept: 'en-US,en;q=0.9',
            expectedAccept: 'ja-JP,ja;q=0.9,en;q=0.8'
        }
    ];

    for (const [idx, tc] of brokenCases.entries()) {
        const pid = `prof-heal-${CHAOS_SEED}-${idx}`;
        fs.mkdirSync(path.join(dir, pid), { recursive: true });
        const metaPath = path.join(dir, pid, 'profile.json');
        fs.writeFileSync(
            metaPath,
            JSON.stringify({
                id: pid,
                profileId: pid,
                proxy: 'socks5://u:p@198.51.100.20:1080',
                country: tc.country,
                timezoneId: tc.tz,
                resolvedTimezoneId: tc.tz,
                locale: tc.locales[0],
                resolvedLocale: tc.locales[0],
                resolvedLanguages: tc.locales,
                acceptLanguage: tc.corruptAccept
            }, null, 2) + '\n'
        );

        const res = await syncReusedProfileGeoMetadata(pid, {
            profilesDir: dir,
            country: tc.country,
            locale: tc.locales,
            timezoneId: tc.tz
        });
        assert.equal(res.updated, true, `Case [${tc.label}] must trigger healing (got updated=false)`);
        const disk = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        assert.equal(
            disk.acceptLanguage,
            tc.expectedAccept,
            `Case [${tc.label}] failed to heal ${JSON.stringify(tc.corruptAccept)} -> ${tc.expectedAccept} (got ${JSON.stringify(disk.acceptLanguage)})`
        );
    }
});

// ---------------------------------------------------------------------------
// Suite 1C: Strict Byte-Level Idempotency & Custom Fine-Tuned Field Survival
// ---------------------------------------------------------------------------
test(`Chaos Suite 1C (seed=${CHAOS_SEED}): 30x consecutive same-parameter reuses are strictly byte-level idempotent and preserve valid custom q-weights & profile fields`, async () => {
    const dir = path.join(tmpRoot, `suite-1c-${CHAOS_SEED}`);
    fs.mkdirSync(dir, { recursive: true });

    const validProfiles = [
        // Standard profile created with string locale + canonical 0.9 q-value
        {
            name: 'standard-string-locale',
            country: 'US',
            tz: 'America/New_York',
            callLocale: 'en-US',
            doc: {
                locale: 'en-US',
                resolvedLocale: 'en-US',
                resolvedLanguages: ['en-US', 'en'],
                acceptLanguage: 'en-US,en;q=0.9'
            }
        },
        // Valid custom fine-tuned q-weights (Firefox stock q=0.5 / custom descending q=0.8,0.5)
        {
            name: 'custom-valid-q-0.5',
            country: 'US',
            tz: 'America/New_York',
            callLocale: ['en-US', 'en'],
            doc: {
                locale: ['en-US', 'en'],
                resolvedLocale: 'en-US',
                resolvedLanguages: ['en-US', 'en'],
                acceptLanguage: 'en-US,en;q=0.5'
            }
        },
        {
            name: 'custom-valid-3lang-q-0.8-0.4',
            country: 'DE',
            tz: 'Europe/Berlin',
            callLocale: ['de-DE', 'de', 'en'],
            doc: {
                locale: ['de-DE', 'de', 'en'],
                resolvedLocale: 'de-DE',
                resolvedLanguages: ['de-DE', 'de', 'en'],
                acceptLanguage: 'de-DE,de;q=0.8,en;q=0.4'
            }
        }
    ];

    for (const [idx, vp] of validProfiles.entries()) {
        const pid = `prof-idem-${CHAOS_SEED}-${idx}`;
        fs.mkdirSync(path.join(dir, pid), { recursive: true });
        const metaPath = path.join(dir, pid, 'profile.json');
        const customPayload = {
            id: pid,
            profileId: pid,
            proxy: 'socks5://u:p@198.51.100.33:1080',
            country: vp.country,
            timezoneId: vp.tz,
            resolvedTimezoneId: vp.tz,
            ...vp.doc,
            updatedAt: '2026-12-12T00:00:00.000Z',
            customFineTuning: { webglPrecision: 'highp', audioJitter: 0.0001, nestedArr: [1, 2, 3] }
        };
        // Intentionally use distinctive formatting (4-space indent) so ANY rewrite is immediately caught at byte level
        const originalRaw = JSON.stringify(customPayload, null, 4) + '\n';
        fs.writeFileSync(metaPath, originalRaw);
        const originalBuf = fs.readFileSync(metaPath);
        const originalStat = fs.statSync(metaPath);

        for (let round = 0; round < 30; round += 1) {
            const r1 = await syncReusedProfileGeoMetadata(pid, {
                profilesDir: dir,
                country: vp.country,
                locale: vp.callLocale,
                timezoneId: vp.tz
            });
            assert.equal(r1.updated, false, `[${vp.name}] round ${round}: explicit same-param reuse must return updated=false`);

            const r2 = await syncReusedProfileGeoMetadata(pid, {
                profilesDir: dir,
                country: vp.country.toLowerCase()
            });
            assert.equal(r2.updated, false, `[${vp.name}] round ${round}: country-only reuse must return updated=false`);
        }

        const afterBuf = fs.readFileSync(metaPath);
        const afterStat = fs.statSync(metaPath);
        assert.equal(
            Buffer.compare(originalBuf, afterBuf),
            0,
            `[${vp.name}] profile.json bytes were mutated on idempotent reuse!`
        );
        assert.equal(afterStat.ino, originalStat.ino, `[${vp.name}] profile.json inode changed (atomic rename occurred unexpectedly)!`);
    }
});

// ---------------------------------------------------------------------------
// Suite 1D: Malformed / Null / Empty / Unknown Country Geo Input Resilience
// ---------------------------------------------------------------------------
test(`Chaos Suite 1D (seed=${CHAOS_SEED}): syncReusedProfileGeoMetadata safely degrades without crashing or split-braining on null/malformed/empty/unknown-country inputs`, async () => {
    const dir = path.join(tmpRoot, `suite-1d-${CHAOS_SEED}`);
    const pid = `prof-edge-${CHAOS_SEED}`;
    fs.mkdirSync(path.join(dir, pid), { recursive: true });
    const metaPath = path.join(dir, pid, 'profile.json');

    const seedDoc = {
        id: pid,
        profileId: pid,
        proxy: 'socks5://u:p@198.51.100.44:1080',
        country: 'US',
        timezoneId: 'America/New_York',
        resolvedTimezoneId: 'America/New_York',
        locale: 'en-US',
        resolvedLocale: 'en-US',
        resolvedLanguages: ['en-US', 'en'],
        acceptLanguage: 'en-US,en;q=0.9'
    };
    fs.writeFileSync(metaPath, JSON.stringify(seedDoc, null, 2) + '\n');
    const cleanSnapshot = fs.readFileSync(metaPath, 'utf8');

    // 1. Null / undefined / empty / malformed option inputs must NEVER throw
    const malformedOptionsList = [
        undefined,
        null,
        {},
        { profilesDir: dir, country: null, locale: null, timezoneId: null },
        { profilesDir: dir, country: '', locale: [], timezoneId: '' },
        { profilesDir: dir, country: '   ', locale: ['', '   '], timezoneId: null },
        { profilesDir: dir, country: 'ZZ' },
        { profilesDir: dir, country: 'XX' },
        { profilesDir: dir, country: '999' },
        { profilesDir: dir, country: '???' },
        { profilesDir: dir, country: 'UNKNOWN_COUNTRY_CODE' }
    ];

    for (const [idx, opts] of malformedOptionsList.entries()) {
        let res;
        await assert.doesNotReject(
            async () => {
                res = await syncReusedProfileGeoMetadata(pid, opts);
            },
            `Malformed options #${idx} (${JSON.stringify(opts)}) must not reject/throw`
        );
        assert.equal(typeof res, 'object');
        const afterDisk = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        // Unknown / invalid country codes without explicit timezoneId/locale must NOT overwrite country to 'ZZ'/'999'/'???'
        assert.equal(
            afterDisk.country,
            'US',
            `Malformed/unknown country input #${idx} (${JSON.stringify(opts)}) must not corrupt persisted country into "${afterDisk.country}"`
        );
        assert.equal(afterDisk.timezoneId, 'America/New_York');
        assert.equal(afterDisk.acceptLanguage, 'en-US,en;q=0.9');
    }
    assert.equal(fs.readFileSync(metaPath, 'utf8'), cleanSnapshot, 'Unknown/empty geo inputs must leave profile.json completely untouched');

    // 2. Invalid / traversal / null profileId inputs must degrade safely without throwing
    for (const badId of [null, undefined, '', '   ', '../outside-dir', 'a/b/c']) {
        let res;
        await assert.doesNotReject(
            async () => {
                res = await syncReusedProfileGeoMetadata(badId, { profilesDir: dir, country: 'JP' });
            },
            `Invalid profileId ${JSON.stringify(badId)} must not throw`
        );
        assert.deepEqual(res, { updated: false, hasPersistedProxy: false });
    }

    // 3. Corrupt / array / primitive profile.json files must not throw AND must not be overwritten
    for (const [idx, rawJson] of ['[]', '[1,2,3]', 'null', 'true', '42', '"str"', '{broken', ''].entries()) {
        const cPid = `prof-corrupt-json-${CHAOS_SEED}-${idx}`;
        fs.mkdirSync(path.join(dir, cPid), { recursive: true });
        const cMeta = path.join(dir, cPid, 'profile.json');
        fs.writeFileSync(cMeta, rawJson);
        const r = await syncReusedProfileGeoMetadata(cPid, { profilesDir: dir, country: 'JP' });
        assert.deepEqual(r, { updated: false, hasPersistedProxy: false });
        assert.equal(fs.readFileSync(cMeta, 'utf8'), rawJson, `Corrupt profile.json (${rawJson}) must not be overwritten`);
    }
});

// ---------------------------------------------------------------------------
// Suite 2A: Native Profile Stable-ID Adoption, Reuse & Lease Recovery
// ---------------------------------------------------------------------------
test(`Chaos Suite 2A (seed=${CHAOS_SEED}): openAccountBrowser stable-ID creation, legacy profile adoption, custom profilesDir consistency, and dead-PID lease auto-recovery`, async (t) => {
    const rng = createRng(CHAOS_SEED ^ 0x2a02);
    const customDir = path.join(tmpRoot, `suite-2a-profiles-${CHAOS_SEED}`);
    fs.mkdirSync(customDir, { recursive: true, mode: 0o700 });
    const harness = createMockCamoufoxHarness();

    t.after(async () => {
        await client.stopAllActiveProfiles('suite-2a-cleanup');
        client.setCamoufoxModule(null);
    });

    // 1. profileIdForAccount determinism across 100 emails
    for (let i = 0; i < 100; i += 1) {
        const email = `chaos.user.${i}@gmail.com`;
        const id1 = profileIdForAccount(email);
        const id2 = profileIdForAccount(email);
        assert.equal(id1, id2);
        assert.match(id1, /^acct-[0-9a-f]{12}$/);
    }

    // 2. Brand-new account in custom profilesDir: creates stable acct-<hash> on 1st open, reuses on 2nd & 3rd open
    const newEmail = `fresh.${CHAOS_SEED}@gmail.com`;
    const expectedAcctId = profileIdForAccount(newEmail);

    const open1 = await openAccountBrowser({
        email: newEmail,
        profilesDir: customDir,
        options: { os: 'windows', headless: true, country: 'US' }
    });
    assert.equal(open1.profileId, expectedAcctId);
    assert.equal(open1.nativeProfileId, expectedAcctId);
    assert.equal(open1.adopted, false);
    assert.equal(open1.reused, false);
    assert.equal(
        fs.existsSync(path.join(customDir, expectedAcctId, 'profile.json')),
        true,
        'openAccountBrowser({ profilesDir }) must create profile inside the specified profilesDir'
    );
    const meta1 = JSON.parse(fs.readFileSync(path.join(customDir, expectedAcctId, 'profile.json'), 'utf8'));
    await open1.session.stop();

    // Seed bad/empty storage-state.json alongside a valid storage-state.good.json inside customDir
    const curStatePath = path.join(customDir, expectedAcctId, 'storage-state.json');
    const goodStatePath = path.join(customDir, expectedAcctId, 'storage-state.good.json');
    const goodPayload = {
        cookies: buildGoogleLoginCookies({ count: 9, generation: 'reuse-good' }),
        origins: []
    };
    fs.writeFileSync(goodStatePath, JSON.stringify(goodPayload, null, 2), { mode: 0o600 });
    fs.writeFileSync(curStatePath, JSON.stringify({ cookies: [], origins: [] }), { mode: 0o600 });

    const open2 = await openAccountBrowser({
        email: newEmail,
        profilesDir: customDir,
        options: { os: 'windows', headless: true, country: 'US' }
    });
    assert.equal(open2.profileId, expectedAcctId);
    assert.equal(open2.nativeProfileId, expectedAcctId);
    assert.equal(open2.adopted, false);
    assert.equal(open2.reused, true, 'Second openAccountBrowser call must reuse existing stable profile');
    // Verify restoreGoodStorageState ran inside customDir before launch!
    assert.equal(
        countLoginCookies(curStatePath) >= 9,
        true,
        'openAccountBrowser({ profilesDir }) must restore storage-state.good.json inside customDir before opening'
    );
    const meta2 = JSON.parse(fs.readFileSync(path.join(customDir, expectedAcctId, 'profile.json'), 'utf8'));
    assert.equal(meta2.presetId, meta1.presetId, 'Device presetId must stay invariant across reuse');
    assert.equal(meta2.deviceModel, meta1.deviceModel, 'Hardware deviceModel must stay invariant across reuse');
    assert.equal(meta2.macAddress, meta1.macAddress, 'MAC address must stay invariant across reuse');
    assert.deepEqual(meta2.seeds, meta1.seeds, 'Fingerprint seeds must stay invariant across reuse');
    assert.equal(meta2.acceptLanguage, meta1.acceptLanguage, 'Accept-Language must stay invariant across same-country reuse');
    await open2.session.stop();

    // 3. Legacy random-directory native profiles (title === acctId): adopts earliest profile with login state
    // (including when cur storage-state.json was wiped on logout crash but storage-state.good.json holds recoverable login state!)
    const legacyEmail = `legacy.${CHAOS_SEED}@gmail.com`;
    const legacyAcctId = profileIdForAccount(legacyEmail);
    const legacyEmptyId = `rand-empty-${CHAOS_SEED}`;
    const legacyGoodBackupOnlyId = `rand-good-backup-${CHAOS_SEED}`;
    const legacyAnonNoiseId = `rand-anon-noise-${CHAOS_SEED}`;

    const patchCreatedAt = (id, iso) => {
        const p = path.join(customDir, id, 'profile.json');
        const j = JSON.parse(fs.readFileSync(p, 'utf8'));
        j.createdAt = iso;
        fs.writeFileSync(p, JSON.stringify(j, null, 2) + '\n');
    };

    await client.createProfile(legacyAcctId, null, {
        profileId: legacyEmptyId,
        profilesDir: customDir,
        os: 'windows',
        headless: true,
        country: 'US'
    });
    patchCreatedAt(legacyEmptyId, '2026-12-01T01:00:00.000Z');
    fs.writeFileSync(path.join(customDir, legacyEmptyId, 'storage-state.json'), '{"cookies":[],"origins":[]}');

    await client.createProfile(legacyAcctId, null, {
        profileId: legacyGoodBackupOnlyId,
        profilesDir: customDir,
        os: 'windows',
        headless: true,
        country: 'US'
    });
    patchCreatedAt(legacyGoodBackupOnlyId, '2026-12-02T01:00:00.000Z');
    // Wiped cur (27 bytes <= 100), but .good.json has 9 valid Google login cookies!
    fs.writeFileSync(path.join(customDir, legacyGoodBackupOnlyId, 'storage-state.json'), '{"cookies":[],"origins":[]}');
    fs.writeFileSync(
        path.join(customDir, legacyGoodBackupOnlyId, 'storage-state.good.json'),
        JSON.stringify({ cookies: buildGoogleLoginCookies({ count: 9, generation: 'legacy-good-backup' }), origins: [] }, null, 2)
    );

    await client.createProfile(legacyAcctId, null, {
        profileId: legacyAnonNoiseId,
        profilesDir: customDir,
        os: 'windows',
        headless: true,
        country: 'US'
    });
    patchCreatedAt(legacyAnonNoiseId, '2026-12-03T01:00:00.000Z');
    // Later profile has >100 bytes of logged-out anonymous cookies (0 login cookies)
    fs.writeFileSync(
        path.join(customDir, legacyAnonNoiseId, 'storage-state.json'),
        JSON.stringify({
            cookies: [
                { name: 'NID', value: 'x'.repeat(180), domain: '.google.com', path: '/' },
                { name: 'AEC', value: 'y'.repeat(120), domain: '.google.com', path: '/' }
            ],
            origins: []
        }, null, 2)
    );

    const listed = listNativeProfiles(legacyAcctId, { profilesDir: customDir });
    assert.deepEqual(
        listed.map((x) => x.id),
        [legacyEmptyId, legacyGoodBackupOnlyId, legacyAnonNoiseId],
        'listNativeProfiles must return matching profiles sorted by createdAt ascending'
    );

    const adoptedRes = await openAccountBrowser({
        email: legacyEmail,
        profilesDir: customDir,
        options: { os: 'windows', headless: true }
    });
    assert.equal(adoptedRes.adopted, true);
    assert.equal(adoptedRes.reused, true);
    assert.equal(
        adoptedRes.nativeProfileId,
        legacyGoodBackupOnlyId,
        'Must adopt earliest native profile with valid/recoverable login state over later logged-out >100B profile'
    );
    assert.equal(
        countLoginCookies(path.join(customDir, legacyGoodBackupOnlyId, 'storage-state.json')) >= 9,
        true,
        'Adopted profile must have its storage-state.good.json restored into storage-state.json'
    );
    await adoptedRes.session.stop();

    // 4. Stale dead-PID lease + ~native-exit-unconfirmed auto-recovery in custom profilesDir WITHOUT mutating global env
    const deadPid = findGuaranteedDeadPid(rng);
    const leaseDir = path.join(customDir, '.camoufox-leases~', expectedAcctId);
    fs.mkdirSync(leaseDir, { recursive: true });
    fs.writeFileSync(path.join(leaseDir, `${deadPid}-crashed.lock`), 'stale\n');
    fs.writeFileSync(path.join(leaseDir, '~native-exit-unconfirmed'), 'unconfirmed\n');

    const recovered = await openAccountProfile({
        key: newEmail,
        skipProbe: true,
        options: { profileId: expectedAcctId, profilesDir: customDir, os: 'windows', headless: true }
    });
    assert.equal(recovered.reused, true);
    assert.equal(recovered.recovered, true, 'Must auto-recover from dead-PID lease + ~native-exit-unconfirmed inside options.profilesDir');
    await recovered.session.stop();

    // 5. When an external LIVE OS process holds the lease directory, openAccountProfile MUST NOT
    // force-delete the live lease via forceClearLeaseDir and MUST reject while keeping leaseDir intact!
    const liveHolder = spawn(process.execPath, ['-e', 'setInterval(() => {}, 10000)'], { stdio: 'ignore' });
    try {
        assert.ok(liveHolder.pid > 0, 'Spawned live lease holder must have a valid PID');
        fs.mkdirSync(leaseDir, { recursive: true });
        const liveMarkerPath = path.join(leaseDir, `${liveHolder.pid}-00000000-0000-4000-8000-000000000001`);
        fs.writeFileSync(liveMarkerPath, `pid=${liveHolder.pid}\n`);

        await assert.rejects(
            () => openAccountProfile({
                key: newEmail,
                skipProbe: true,
                options: { profileId: expectedAcctId, profilesDir: customDir, os: 'windows', headless: true }
            }),
            /in use by an active owner|lease owner could not be verified|invalid camoufox profile lease/i,
            'openAccountProfile must reject when a live external PID owns a lease marker!'
        );
        assert.equal(fs.existsSync(liveMarkerPath), true, 'Live external PID lease marker must NEVER be force-deleted!');
    } finally {
        try { liveHolder.kill('SIGKILL'); } catch { /* ignore */ }
        fs.rmSync(leaseDir, { recursive: true, force: true });
    }

    // 6. Cross-UID EPERM live-process protection: kill(pid, 0) throwing EPERM means PID is ALIVE under another UID!
    const epermKill = () => { throw Object.assign(new Error('Operation not permitted'), { code: 'EPERM' }); };
    const esrchKill = () => { throw Object.assign(new Error('No such process'), { code: 'ESRCH' }); };
    assert.equal(isPidAlive(42424, epermKill), true, 'EPERM must be treated as a live process (cross-UID)');
    assert.equal(isPidAlive(42424, esrchKill), false, 'ESRCH must be treated as a dead process');
    assert.equal(isPidAlive(0, epermKill), false);
    assert.equal(isPidAlive(-5, epermKill), false);

    const epermLeaseId = `eperm-lease-${CHAOS_SEED}`;
    const epermLeaseDir = path.join(customDir, '.camoufox-leases~', epermLeaseId);
    fs.mkdirSync(epermLeaseDir, { recursive: true });
    const epermMarker = path.join(epermLeaseDir, '42424-00000000-0000-4000-8000-000000000099');
    fs.writeFileSync(epermMarker, 'cross-uid-owner\n');
    assert.equal(
        clearStaleLease(epermLeaseId, () => {}, { profilesDir: customDir, killFn: epermKill }),
        false,
        'clearStaleLease MUST NOT delete a lease whose owner PID returns EPERM'
    );
    assert.equal(fs.existsSync(epermMarker), true, 'Cross-UID EPERM lease marker must remain intact');
    assert.equal(
        clearStaleLease(epermLeaseId, () => {}, { profilesDir: customDir, killFn: esrchKill }),
        true,
        'clearStaleLease must delete the lease once owner PID returns ESRCH'
    );
    assert.equal(fs.existsSync(epermLeaseDir), false);

    // 7. Path traversal & null-byte injection zero-side-effect invariant across all profileId entrypoints
    const victimParent = path.join(tmpRoot, `traversal-sandbox-${CHAOS_SEED}`);
    const safeNestedProfiles = path.join(victimParent, 'nested-profiles');
    const canaryVictimDir = path.join(victimParent, 'canary-victim');
    fs.mkdirSync(safeNestedProfiles, { recursive: true });
    fs.mkdirSync(canaryVictimDir, { recursive: true });
    const canaryPrefsPath = path.join(canaryVictimDir, 'prefs.js');
    const canaryPrefsRaw = 'user_pref("privacy.purge_trackers.enabled", true);\n';
    fs.writeFileSync(canaryPrefsPath, canaryPrefsRaw);
    const canaryGoodPath = path.join(canaryVictimDir, 'storage-state.good.json');
    const canaryCurPath = path.join(canaryVictimDir, 'storage-state.json');
    fs.writeFileSync(
        canaryCurPath,
        JSON.stringify({ cookies: buildGoogleLoginCookies({ count: 10, generation: 'canary' }), origins: [] })
    );
    fs.writeFileSync(canaryGoodPath, '{"cookies":[],"origins":[]}');

    // Also plant a sibling canary inside .camoufox-leases~ parent (= safeNestedProfiles/canary-lease-victim)
    const leaseSiblingVictim = path.join(safeNestedProfiles, 'canary-lease-victim');
    fs.mkdirSync(leaseSiblingVictim, { recursive: true });
    fs.writeFileSync(path.join(leaseSiblingVictim, 'do-not-delete.txt'), 'intact');

    const traversalIds = [
        '../canary-victim',
        '../canary-lease-victim',
        'a/../../canary-victim',
        '..\\canary-victim',
        'sub/child',
        `bad\0id`,
        '.',
        '..',
        '  leading-space',
        ''
    ];
    for (const badId of traversalIds) {
        assert.equal(isSafeProfileId(badId), false, `isSafeProfileId must reject ${JSON.stringify(badId)}`);
        assert.equal(clearStaleLease(badId, () => {}, { profilesDir: safeNestedProfiles }), false);
        assert.equal(forceClearLeaseDir(badId, () => {}, { profilesDir: safeNestedProfiles }), false);
        assert.deepEqual(trackGoodStorageState(badId, { profilesDir: safeNestedProfiles }), { kept: false, sid: 0 });
        assert.equal(restoreGoodStorageState(badId, { profilesDir: safeNestedProfiles }), false);
        await assert.rejects(
            () => openAccountBrowser({ email: newEmail, profilesDir: safeNestedProfiles, nativeProfileId: badId || '../x' }),
            /非法 nativeProfileId|Invalid/i
        );
        await assert.rejects(
            () => openAccountProfile({
                key: newEmail,
                skipProbe: true,
                options: { profileId: badId || '../canary-victim', profilesDir: safeNestedProfiles, headless: true }
            })
        );
        await assert.rejects(
            () => saveLoginState({
                profileId: badId,
                options: { profilesDir: safeNestedProfiles },
                context: { cookies: async () => [], pages: () => [] }
            }),
            /非法 profileId/
        );
    }

    // Verify 100% zero side effects on canary victim files & sibling directories!
    assert.equal(fs.readFileSync(canaryPrefsPath, 'utf8'), canaryPrefsRaw, 'Traversal must NEVER touch ../canary-victim/prefs.js');
    assert.equal(fs.readFileSync(canaryGoodPath, 'utf8'), '{"cookies":[],"origins":[]}', 'Traversal must NEVER touch ../canary-victim/storage-state.good.json');
    assert.equal(fs.existsSync(path.join(leaseSiblingVictim, 'do-not-delete.txt')), true, 'Traversal in forceClearLeaseDir/clearStaleLease must NEVER delete outside .camoufox-leases~');

    assert.ok(harness.launches.length >= 4);
});

// ---------------------------------------------------------------------------
// Suite 2B: Firefox Tracker Cookie Purge & BounceTrackingProtection Guardrails
// ---------------------------------------------------------------------------
test(`Chaos Suite 2B (seed=${CHAOS_SEED}): SESSION_KEEP_PREFS & openAccountProfile forcefully override conflicting purge_trackers / bounceTrackingProtection prefs (including residual prefs.js / profile.json conflicts)`, async (t) => {
    const rng = createRng(CHAOS_SEED ^ 0x2b03);
    const dir = path.join(tmpRoot, `suite-2b-prefs-${CHAOS_SEED}`);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const harness = createMockCamoufoxHarness();

    t.after(async () => {
        await client.stopAllActiveProfiles('suite-2b-cleanup');
        client.setCamoufoxModule(null);
    });

    assert.equal(SESSION_KEEP_PREFS['privacy.purge_trackers.enabled'], false);
    assert.equal(SESSION_KEEP_PREFS['privacy.bounceTrackingProtection.mode'], 0);
    assert.equal(Object.isFrozen(SESSION_KEEP_PREFS), true);

    // 1. 64 adversarial fuzzing trials on mergeSessionKeepPrefs (+ combined mergeProxyHardeningPrefs)
    const adversarialPurgeVals = [true, 1, 'true', '1', null, undefined, 'All'];
    const adversarialBtpVals = [1, 2, 3, true, '1', null, undefined];

    for (let i = 0; i < 64; i += 1) {
        const benignKey = `user.custom.keep_${i}`;
        const benignVal = `keep_val_${randInt(rng, 100, 999)}`;
        const callerPrefs = {
            'privacy.purge_trackers.enabled': pick(rng, adversarialPurgeVals),
            'privacy.bounceTrackingProtection.mode': pick(rng, adversarialBtpVals),
            'network.proxy.failover_direct': true,
            'network.proxy.socks_remote_dns': false,
            'network.trr.mode': 0,
            'network.cookie.cookieBehavior': 5,
            [benignKey]: benignVal
        };
        const input = { headless: true, firefox_user_prefs: { ...callerPrefs } };
        const inputSnap = structuredClone(input);

        const merged = mergeSessionKeepPrefs(mergeProxyHardeningPrefs(input, i % 2 === 0));
        assert.equal(
            merged.firefox_user_prefs['privacy.purge_trackers.enabled'],
            false,
            `Trial ${i}: mergeSessionKeepPrefs MUST force privacy.purge_trackers.enabled=false even over conflicting caller value ${JSON.stringify(callerPrefs['privacy.purge_trackers.enabled'])}`
        );
        assert.equal(
            merged.firefox_user_prefs['privacy.bounceTrackingProtection.mode'],
            0,
            `Trial ${i}: mergeSessionKeepPrefs MUST force privacy.bounceTrackingProtection.mode=0 even over conflicting caller value ${JSON.stringify(callerPrefs['privacy.bounceTrackingProtection.mode'])}`
        );
        assert.equal(
            merged.firefox_user_prefs['network.cookie.cookieBehavior'],
            5,
            `Trial ${i}: cookieBehavior=5 (stock dFPI) must remain untouched`
        );
        assert.equal(merged.firefox_user_prefs[benignKey], benignVal, `Trial ${i}: benign caller pref must be preserved`);
        if (i % 2 === 0) {
            for (const [k, v] of Object.entries(PROXY_HARDENING_PREFS)) {
                assert.equal(merged.firefox_user_prefs[k], v, `Trial ${i}: proxy hardening pref ${k} must survive mergeSessionKeepPrefs`);
            }
        }
        assert.deepEqual(input, inputSnap, 'mergeSessionKeepPrefs must never mutate caller input object');
    }

    // Edge cases: null, undefined, primitive, or corrupt firefox_user_prefs types
    for (const edge of [undefined, null, {}, { firefox_user_prefs: null }, { firefox_user_prefs: 'corrupt' }, { firefox_user_prefs: [1, 2] }]) {
        const res = mergeSessionKeepPrefs(edge);
        assert.equal(res.firefox_user_prefs['privacy.purge_trackers.enabled'], false);
        assert.equal(res.firefox_user_prefs['privacy.bounceTrackingProtection.mode'], 0);
        assert.equal(Object.prototype.hasOwnProperty.call(res.firefox_user_prefs, '0'), false, 'Non-object firefox_user_prefs must not spread indexed keys');
    }

    // 2. End-to-end launchOpts verification across create + reuse with residual conflicting profile.json & stale prefs.js
    const email = `tracker.guard.${CHAOS_SEED}@gmail.com`;
    const pid = profileIdForAccount(email);

    harness.launches.length = 0;
    const created = await openAccountProfile({
        key: email,
        proxy: 'socks5h://u:p@198.51.100.88:1080',
        skipProbe: true,
        options: {
            profileId: pid,
            profilesDir: dir,
            os: 'windows',
            headless: true,
            firefox_user_prefs: {
                'privacy.purge_trackers.enabled': true,
                'privacy.bounceTrackingProtection.mode': 1,
                'custom.benign.flag': true
            }
        }
    });
    assert.equal(created.reused, false);
    assert.equal(harness.launches.length, 1);
    assert.equal(harness.launches[0].firefox_user_prefs['privacy.purge_trackers.enabled'], false);
    assert.equal(harness.launches[0].firefox_user_prefs['privacy.bounceTrackingProtection.mode'], 0);
    assert.equal(harness.launches[0].firefox_user_prefs['network.proxy.socks_remote_dns'], true);
    assert.equal(harness.launches[0].firefox_user_prefs['network.proxy.failover_direct'], false);
    assert.equal(harness.launches[0].firefox_user_prefs['custom.benign.flag'], true);
    await created.session.stop();

    // Inject conflicting residual prefs into persisted profile.json AND stale prefs.js in profile directory
    const metaPath = path.join(dir, pid, 'profile.json');
    const metaJson = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    metaJson.firefox_user_prefs = {
        'privacy.purge_trackers.enabled': true,
        'privacy.bounceTrackingProtection.mode': 2
    };
    fs.writeFileSync(metaPath, JSON.stringify(metaJson, null, 2) + '\n');
    const stalePrefsJsPath = path.join(dir, pid, 'prefs.js');
    const adversarialPrefsJs = [
        '// Top comment mentioning user_pref("privacy.purge_trackers.enabled", true); must survive!',
        '/* Multi-line block comment:',
        '   user_pref("privacy.bounceTrackingProtection.mode", 1);',
        '*/',
        'user_pref("privacy.purge_trackers.enabled",',
        '  true);',
        'user_pref(',
        '  /* inline comment */',
        "  'privacy.bounceTrackingProtection.mode',",
        '  1',
        ');',
        'pref("privacy.purge_trackers.enabled", true); user_pref("inline.survivor", 77);',
        'user_pref("extensions.audit.memo", "verified privacy.purge_trackers.enabled and privacy.bounceTrackingProtection.mode");',
        'user_pref("intl.accept_languages", "en-US, en");'
    ].join('\n') + '\n';
    fs.writeFileSync(stalePrefsJsPath, adversarialPrefsJs);

    harness.launches.length = 0;
    const reused = await openAccountProfile({
        key: email,
        proxy: 'socks5h://u:p@198.51.100.88:1080',
        skipProbe: true,
        options: {
            profileId: pid,
            profilesDir: dir,
            os: 'windows',
            headless: true,
            firefox_user_prefs: {
                'privacy.purge_trackers.enabled': true,
                'privacy.bounceTrackingProtection.mode': 1
            },
            launchOptions: {
                firefox_user_prefs: {
                    'privacy.purge_trackers.enabled': true,
                    'privacy.bounceTrackingProtection.mode': 1
                }
            }
        }
    });
    assert.equal(reused.reused, true);
    assert.equal(harness.launches.length, 1);
    assert.equal(
        harness.launches[0].firefox_user_prefs['privacy.purge_trackers.enabled'],
        false,
        'Reused profile launch must force privacy.purge_trackers.enabled=false over residual conflicts'
    );
    assert.equal(
        harness.launches[0].firefox_user_prefs['privacy.bounceTrackingProtection.mode'],
        0,
        'Reused profile launch must force privacy.bounceTrackingProtection.mode=0 over residual conflicts'
    );

    // Execute cleaned prefs.js in a strict JS VM to prove zero dangling multi-line syntax fragments
    // and exact preservation of comments + benign string values containing substring matches!
    const cleanedPrefsJs = fs.readFileSync(stalePrefsJsPath, 'utf8');
    const evaluatedPrefs = new Map();
    assert.doesNotThrow(() => {
        vm.runInNewContext(cleanedPrefsJs, {
            user_pref: (k, v) => evaluatedPrefs.set(k, v),
            pref: (k, v) => evaluatedPrefs.set(k, v)
        });
    }, `Cleaned prefs.js must remain 100% syntactically valid JS without dangling fragments:\n${cleanedPrefsJs}`);

    assert.equal(evaluatedPrefs.has('privacy.purge_trackers.enabled'), false, 'Multi-line/inline purge_trackers must be completely stripped');
    assert.equal(evaluatedPrefs.has('privacy.bounceTrackingProtection.mode'), false, 'Multi-line bounceTrackingProtection.mode must be completely stripped');
    assert.equal(evaluatedPrefs.get('inline.survivor'), 77, 'Same-line sibling user_pref must survive intact');
    assert.equal(
        evaluatedPrefs.get('extensions.audit.memo'),
        'verified privacy.purge_trackers.enabled and privacy.bounceTrackingProtection.mode',
        'Benign user_pref whose string value mentions target pref names must NOT be falsely deleted'
    );
    assert.equal(evaluatedPrefs.get('intl.accept_languages'), 'en-US, en');
    assert.equal(
        cleanedPrefsJs.includes('// Top comment mentioning user_pref("privacy.purge_trackers.enabled", true); must survive!'),
        true,
        'Line comments must survive intact'
    );
    assert.equal(
        cleanedPrefsJs.includes('/* Multi-line block comment:'),
        true,
        'Block comments must survive intact'
    );
    // Also verify truncated unclosed statement at EOF is safely stripped without hanging
    const truncatedOut = stripConflictingSessionKeepPrefsText(
        'user_pref("keep.first", 1);\nuser_pref(\n  "privacy.purge_trackers.enabled",\n  true'
    );
    const truncMap = new Map();
    vm.runInNewContext(truncatedOut, { user_pref: (k, v) => truncMap.set(k, v) });
    assert.equal(truncMap.get('keep.first'), 1);
    assert.equal(truncMap.has('privacy.purge_trackers.enabled'), false);
    await reused.session.stop();
});

// ---------------------------------------------------------------------------
// Suite 3A: trackGoodStorageState & restoreGoodStorageState Corruption Chaos
// ---------------------------------------------------------------------------
test(`Chaos Suite 3A (seed=${CHAOS_SEED}): trackGoodStorageState & restoreGoodStorageState protect last-known-good login state against truncated JSON, empty files, logged-out clobbers, and corrupt payloads`, () => {
    const dir = path.join(tmpRoot, `suite-3a-state-${CHAOS_SEED}`);
    const pid = `prof-good-guard-${CHAOS_SEED}`;
    const profDir = path.join(dir, pid);
    fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });

    const curPath = path.join(profDir, 'storage-state.json');
    const goodPath = path.join(profDir, 'storage-state.good.json');

    // Before any file exists: both return safely without throwing
    assert.deepEqual(trackGoodStorageState(pid, { profilesDir: dir }), { kept: false, sid: 0 });
    assert.equal(restoreGoodStorageState(pid, { profilesDir: dir }), false);

    // Seed an authentic 10-SID-cookie Google login state
    const goodStateObj = {
        cookies: buildGoogleLoginCookies({ count: 10, generation: 'v1-golden' }),
        origins: [
            {
                origin: 'https://mail.google.com',
                localStorage: [{ name: 'cached_inbox_token', value: 'golden_token_123' }]
            }
        ]
    };
    const goodRaw = JSON.stringify(goodStateObj, null, 2);
    fs.writeFileSync(curPath, goodRaw, { mode: 0o600 });

    const tracked = trackGoodStorageState(pid, { profilesDir: dir });
    assert.equal(tracked.kept, true);
    assert.equal(tracked.sid, 10);
    assert.equal(fs.existsSync(goodPath), true);
    assert.equal(fs.readFileSync(goodPath, 'utf8'), goodRaw);
    if (process.platform !== 'win32') {
        assert.equal(fs.statSync(goodPath).mode & 0o777, 0o600, 'storage-state.good.json must enforce 0600 permissions');
    }

    // When cur is still healthy (sid=10 >= minSid=6), restoreGoodStorageState must be a no-op (returns false)
    assert.equal(restoreGoodStorageState(pid, { profilesDir: dir }), false);

    const destructivePayloads = [
        { label: 'half-written truncated JSON', raw: '{"cookies":[{"name":"SID","value":"abc","dom' },
        { label: '0-byte empty file', raw: '' },
        {
            label: 'Google logged-out 3-cookie state (NID/AEC/OTZ only)',
            raw: JSON.stringify({
                cookies: [
                    { name: 'NID', value: 'logged_out_nid', domain: '.google.com', path: '/' },
                    { name: 'AEC', value: 'logged_out_aec', domain: '.google.com', path: '/' },
                    { name: 'OTZ', value: 'logged_out_otz', domain: 'accounts.google.com', path: '/' }
                ],
                origins: []
            })
        },
        { label: 'empty cookies array', raw: JSON.stringify({ cookies: [], origins: [] }) },
        {
            label: 'below-threshold partial SID cookies (3 < minSid=6)',
            raw: JSON.stringify({ cookies: buildGoogleLoginCookies({ count: 3, generation: 'partial' }), origins: [] })
        },
        {
            label: 'third-party non-Google domain SID/HSID/SSID prefix-collision cookies (8 cookies on .ad-tracker.example)',
            raw: JSON.stringify({
                cookies: buildGoogleLoginCookies({ count: 8, generation: 'spoof-domain', domain: '.ad-tracker.example' }).map((c) => ({
                    ...c,
                    domain: '.ad-tracker.example'
                })),
                origins: []
            })
        },
        {
            label: 'cleared empty-value Google SID cookies (Set-Cookie: SID=; Max-Age=0)',
            raw: JSON.stringify({
                cookies: GOOGLE_LOGIN_COOKIE_NAMES.map((name) => ({
                    name,
                    value: '',
                    domain: '.google.com',
                    path: '/'
                })),
                origins: []
            })
        },
        { label: 'JSON null', raw: 'null' },
        { label: 'JSON array instead of object', raw: '[]' },
        { label: 'non-array cookies field', raw: '{"cookies":"corrupted","origins":[]}' },
        { label: 'null/primitive entries inside cookies array', raw: '{"cookies":[null,123,"bad",{}]}' },
        { label: 'raw binary garbage bytes', raw: Buffer.from([0x00, 0xff, 0xfe, 0x89, 0x50, 0x4e, 0x47]) }
    ];

    for (const bad of destructivePayloads) {
        fs.writeFileSync(curPath, bad.raw);

        // 1) Periodic save hook calls trackGoodStorageState -> MUST NOT clobber storage-state.good.json!
        const tr = trackGoodStorageState(pid, { profilesDir: dir });
        assert.equal(tr.kept, false, `[${bad.label}] trackGoodStorageState must reject bad state`);
        assert.equal(tr.goodSid, 10, `[${bad.label}] goodSid must remain 10`);
        assert.equal(
            fs.readFileSync(goodPath, 'utf8'),
            goodRaw,
            `[${bad.label}] storage-state.good.json MUST remain byte-for-byte identical to golden state!`
        );

        // 2) Next browser launch calls restoreGoodStorageState -> MUST roll back cur to exact golden state!
        const logs = [];
        const restored = restoreGoodStorageState(pid, { profilesDir: dir, log: (m) => logs.push(m) });
        assert.equal(restored, true, `[${bad.label}] restoreGoodStorageState must recover corrupted cur`);
        assert.equal(logs.length, 1);
        assert.equal(
            fs.readFileSync(curPath, 'utf8'),
            goodRaw,
            `[${bad.label}] restored storage-state.json must match golden state byte-for-byte`
        );
        if (process.platform !== 'win32') {
            assert.equal(fs.statSync(curPath).mode & 0o777, 0o600);
        }
    }

    // Missing cur file entirely (deleted on crash) while good exists -> restoreGoodStorageState must recreate cur!
    fs.rmSync(curPath, { force: true });
    assert.equal(restoreGoodStorageState(pid, { profilesDir: dir }), true, 'Must restore even when storage-state.json was deleted');
    assert.equal(fs.readFileSync(curPath, 'utf8'), goodRaw);

    // Corrupt good file itself -> restoreGoodStorageState must NOT overwrite a degraded cur with a corrupt good file
    fs.writeFileSync(curPath, '{"cookies":[],"origins":[]}');
    fs.writeFileSync(goodPath, '{corrupt-good');
    assert.equal(restoreGoodStorageState(pid, { profilesDir: dir }), false);
    assert.equal(fs.readFileSync(curPath, 'utf8'), '{"cookies":[],"origins":[]}');
});

// ---------------------------------------------------------------------------
// Suite 3B: Oversized storageState & 80-Round Rapid Good/Bad Alternation Storm
// ---------------------------------------------------------------------------
test(`Chaos Suite 3B (seed=${CHAOS_SEED}): oversized 3MB+ storageState & 80-round rapid alternating good/bad write storm never loses latest good generation`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x3b04);
    const dir = path.join(tmpRoot, `suite-3b-storm-${CHAOS_SEED}`);
    const pid = `prof-storm-${CHAOS_SEED}`;
    const profDir = path.join(dir, pid);
    fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });
    const curPath = path.join(profDir, 'storage-state.json');
    const goodPath = path.join(profDir, 'storage-state.good.json');

    // 1. Oversized storageState (~3.2 MiB: 2,500 cookies + large localStorage blobs)
    const bigCookies = [
        ...buildGoogleLoginCookies({ count: 10, generation: 'oversized-gen0' }),
        ...Array.from({ length: 2500 }, (_, i) => ({
            name: `AUX_COOKIE_${i}`,
            value: 'Z'.repeat(512),
            domain: `.sub${i % 40}.example.org`,
            path: '/',
            expires: 1893456000,
            httpOnly: false,
            secure: true
        }))
    ];
    const bigOrigins = [
        {
            origin: 'https://mail.google.com',
            localStorage: Array.from({ length: 64 }, (_, i) => ({
                name: `heavy_cache_chunk_${i}`,
                value: 'M'.repeat(32768)
            }))
        }
    ];
    const oversizedRaw = JSON.stringify({ cookies: bigCookies, origins: bigOrigins });
    assert.ok(Buffer.byteLength(oversizedRaw) > 3 * 1024 * 1024, 'Oversized fixture must exceed 3 MiB');

    fs.writeFileSync(curPath, oversizedRaw);
    const bigTrack = trackGoodStorageState(pid, { profilesDir: dir });
    assert.equal(bigTrack.kept, true);
    assert.equal(bigTrack.sid, 10);

    // Corrupt cur with truncated 128KB prefix of oversized JSON -> must refuse track & cleanly restore full 3MB+ good state
    fs.writeFileSync(curPath, oversizedRaw.slice(0, 131072));
    assert.equal(trackGoodStorageState(pid, { profilesDir: dir }).kept, false);
    assert.equal(restoreGoodStorageState(pid, { profilesDir: dir }), true);
    assert.equal(fs.readFileSync(curPath, 'utf8'), oversizedRaw);

    // 2. 80-round rapid alternating good & bad state storm
    let latestExpectedGoodRaw = oversizedRaw;
    let goodGenCounter = 0;

    for (let round = 0; round < 80; round += 1) {
        const injectGood = rng() < 0.45;
        if (injectGood) {
            goodGenCounter += 1;
            const sidCount = randInt(rng, 6, 14);
            const candidate = JSON.stringify({
                generation: goodGenCounter,
                round,
                cookies: buildGoogleLoginCookies({ count: sidCount, generation: `good-${goodGenCounter}` }),
                origins: [{ origin: 'https://accounts.google.com', localStorage: [{ name: 'gen', value: String(goodGenCounter) }] }]
            });
            fs.writeFileSync(curPath, candidate);
            const r = trackGoodStorageState(pid, { profilesDir: dir, minSid: 6 });
            assert.equal(r.kept, true, `Round ${round}: valid state (sid=${sidCount}) must be tracked`);
            latestExpectedGoodRaw = candidate;
        } else {
            const mode = round % 5;
            if (mode === 0) fs.writeFileSync(curPath, '');
            else if (mode === 1) fs.writeFileSync(curPath, '{"cookies":[{"name":"SID"');
            else if (mode === 2) fs.writeFileSync(curPath, JSON.stringify({ cookies: [], origins: [] }));
            else if (mode === 3) {
                fs.writeFileSync(curPath, JSON.stringify({
                    cookies: buildGoogleLoginCookies({ count: randInt(rng, 1, 5), generation: `low-${round}` }),
                    origins: []
                }));
            } else {
                fs.rmSync(curPath, { force: true });
            }
            const r = trackGoodStorageState(pid, { profilesDir: dir, minSid: 6 });
            assert.equal(r.kept, false, `Round ${round} (mode=${mode}): bad state must NOT overwrite good state`);
        }

        // Invariant at every single step: goodPath holds exact latestExpectedGoodRaw
        assert.equal(
            fs.readFileSync(goodPath, 'utf8'),
            latestExpectedGoodRaw,
            `Round ${round}: storage-state.good.json diverged from latest known good generation ${goodGenCounter}`
        );

        // Simulate intermittent restart recovery every 4 rounds
        if (round % 4 === 3) {
            restoreGoodStorageState(pid, { profilesDir: dir, minSid: 6 });
            assert.equal(
                fs.readFileSync(curPath, 'utf8'),
                latestExpectedGoodRaw,
                `Round ${round}: after restoreGoodStorageState, cur must equal latest known good generation ${goodGenCounter}`
            );
        }
    }
    assert.ok(goodGenCounter >= 15, 'Randomized storm must exercise multiple good generations');
});

// ---------------------------------------------------------------------------
// Suite 3C: saveLoginState Zero-Popup Contract, Path Isolation & Concurrency Race Chaos
// ---------------------------------------------------------------------------
test(`Chaos Suite 3C (seed=${CHAOS_SEED}): saveLoginState opens 0 temporary tabs, honours session storageStatePath/profilesDir, degrades on mid-navigation pages, and survives 24x concurrent read/write contention without ENOENT or corruption`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x3c05);
    const customProfilesDir = path.join(tmpRoot, `suite-3c-concurrent-${CHAOS_SEED}`);
    const pid = `prof-concurrent-${CHAOS_SEED}`;
    const profDir = path.join(customProfilesDir, pid);
    fs.mkdirSync(profDir, { recursive: true, mode: 0o700 });
    const expectedStatePath = path.join(profDir, 'storage-state.json');

    // Missing context must reject cleanly
    await assert.rejects(() => saveLoginState(null), /浏览器上下文不存在/);
    await assert.rejects(() => saveLoginState({ profileId: pid }), /浏览器上下文不存在/);

    let newPageCalls = 0;
    let contextStorageStateCalls = 0;
    let activeGen = 1;

    const closedPage = {
        url: () => 'https://mail.google.com/mail/u/0/',
        isClosed: () => true,
        evaluate: async () => {
            throw new Error('Closed page must never be evaluated');
        }
    };
    const blankPage = {
        url: () => 'about:blank',
        isClosed: () => false,
        evaluate: async () => {
            throw new Error('about:blank page must never be evaluated');
        }
    };
    const liveMailPage = {
        url: () => 'https://mail.google.com/mail/u/0/#inbox',
        isClosed: () => false,
        evaluate: async () => {
            // Simulate realistic async IPC latency to expose concurrent .tmp file races!
            await new Promise((r) => setTimeout(r, randInt(rng, 2, 14)));
            return [
                { name: 'gm_gen', value: String(activeGen) },
                { name: 'gm_view', value: 'priority_inbox' }
            ];
        }
    };
    const navigatingPage = {
        url: () => 'https://accounts.google.com/ServiceLogin',
        isClosed: () => false,
        evaluate: async () => {
            await new Promise((r) => setTimeout(r, 3));
            throw new Error('Execution context was destroyed, most likely because of a navigation');
        }
    };

    let currentCookies = buildGoogleLoginCookies({ count: 10, generation: 'init' });

    const mockSession = {
        profileId: pid,
        storageStatePath: expectedStatePath,
        options: { profilesDir: customProfilesDir },
        context: {
            cookies: async () => {
                await new Promise((r) => setTimeout(r, randInt(rng, 1, 10)));
                return currentCookies;
            },
            pages: () => [closedPage, blankPage, liveMailPage],
            newPage: async () => {
                newPageCalls += 1;
                throw new Error('saveLoginState MUST NOT open any temporary tab (flash-window regression)!');
            },
            storageState: async () => {
                contextStorageStateCalls += 1;
                throw new Error('saveLoginState MUST NOT call Playwright context.storageState()!');
            }
        }
    };

    // 0. First prove multi-thread/multi-process OS-level concurrent .tmp race resilience on saveLoginState + trackGoodStorageState + restoreGoodStorageState
    const defaultPid = `prof-default-race-${CHAOS_SEED}`;
    const defaultProfDir = path.join(isolatedProfilesDir, defaultPid);
    fs.mkdirSync(defaultProfDir, { recursive: true, mode: 0o700 });
    const accountProfileUrl = new URL('../farm/core/account-profile.mjs', import.meta.url).href;

    const runWorkerSaves = (workerTag) => new Promise((resolve, reject) => {
        const w = new Worker(
            `
            import { workerData, parentPort } from 'node:worker_threads';
            const mod = await import(workerData.modUrl);
            const names = ['SID','HSID','SSID','APISID','SAPISID','__Secure-1PSID','__Secure-3PSID','__Secure-1PSIDTS','LSID'];
            const session = {
                profileId: workerData.pid,
                storageStatePath: workerData.statePath,
                options: { profilesDir: workerData.profilesDir },
                context: {
                    cookies: async () => names.map((n, i) => ({
                        name: n,
                        value: workerData.tag + '_' + i + '_' + 'v'.repeat(400),
                        domain: n === 'LSID' ? 'accounts.google.com' : '.google.com',
                        path: '/'
                    })),
                    pages: () => []
                }
            };
            for (let i = 0; i < 30; i += 1) {
                await mod.saveLoginState(session);
                mod.trackGoodStorageState(workerData.pid, { profilesDir: workerData.profilesDir, minSid: 6 });
                mod.restoreGoodStorageState(workerData.pid, { profilesDir: workerData.profilesDir, minSid: 6 });
            }
            parentPort.postMessage({ ok: true });
            `,
            {
                eval: true,
                workerData: {
                    modUrl: accountProfileUrl,
                    pid: defaultPid,
                    profilesDir: isolatedProfilesDir,
                    statePath: path.join(defaultProfDir, 'storage-state.json'),
                    tag: workerTag
                }
            }
        );
        w.once('message', (msg) => resolve(msg));
        w.once('error', (err) => reject(err));
        w.once('exit', (code) => {
            if (code !== 0) reject(new Error(`Worker ${workerTag} exited with code ${code}`));
        });
    });

    await assert.doesNotReject(
        () => Promise.all([runWorkerSaves('W1'), runWorkerSaves('W2'), runWorkerSaves('W3')]),
        '3 parallel OS worker threads x 30 rounds of saveLoginState/trackGood/restoreGood must never throw ENOENT on shared .tmp rename or corrupt JSON'
    );
    assert.ok(countLoginCookies(path.join(defaultProfDir, 'storage-state.json')) >= 8);
    assert.ok(countLoginCookies(path.join(defaultProfDir, 'storage-state.good.json')) >= 8);

    // 1. Single save with custom session.storageStatePath (without relying on global CAMOUFOX_PROFILES_DIR)
    const single = await saveLoginState(mockSession);
    assert.equal(newPageCalls, 0, 'Zero newPage() calls allowed');
    assert.equal(contextStorageStateCalls, 0, 'Zero context.storageState() calls allowed');
    assert.equal(
        single.path,
        expectedStatePath,
        `saveLoginState must write to session's isolated storageStatePath (${expectedStatePath}), got ${single.path}`
    );
    assert.equal(single.cookies, currentCookies.length);
    assert.equal(single.origins, 1);
    const savedDoc = JSON.parse(fs.readFileSync(expectedStatePath, 'utf8'));
    assert.equal(savedDoc.origins[0].origin, 'https://mail.google.com');
    assert.deepEqual(savedDoc.origins[0].localStorage, [
        { name: 'gm_gen', value: '1' },
        { name: 'gm_view', value: 'priority_inbox' }
    ]);

    // 2. Mid-navigation page evaluate error must degrade gracefully (still saving all cookies with origins: [])
    const navSave = await saveLoginState(mockSession, { page: navigatingPage });
    assert.equal(navSave.cookies, currentCookies.length);
    assert.equal(navSave.origins, 0);
    assert.equal(countLoginCookies(expectedStatePath), 10);

    // 3. Seed golden backup, then fire 24 concurrent overlapping saveLoginState + trackGoodStorageState + restoreGoodStorageState tasks
    trackGoodStorageState(pid, { profilesDir: customProfilesDir });

    const concurrentTasks = Array.from({ length: 24 }, async (_, workerIdx) => {
        // Alternate between logged-in cookie snapshots and transient logged-out cookie snapshots during contention
        const isGoodWave = workerIdx % 3 !== 1;
        activeGen = workerIdx + 2;
        currentCookies = isGoodWave
            ? buildGoogleLoginCookies({ count: 9 + (workerIdx % 4), generation: `conc-${workerIdx}` })
            : [{ name: 'NID', value: `logged_out_${workerIdx}`, domain: '.google.com', path: '/' }];

        const saveRes = await saveLoginState(mockSession, {
            page: workerIdx % 5 === 0 ? navigatingPage : liveMailPage
        });
        assert.equal(saveRes.path, expectedStatePath);

        const trackRes = trackGoodStorageState(pid, { profilesDir: customProfilesDir, minSid: 6 });
        if (!trackRes.kept) {
            restoreGoodStorageState(pid, { profilesDir: customProfilesDir, minSid: 6 });
        }
        return saveRes;
    });

    await assert.doesNotReject(
        () => Promise.all(concurrentTasks),
        'Concurrent saveLoginState + trackGoodStorageState + restoreGoodStorageState must never throw ENOENT or corrupt JSON'
    );

    assert.equal(newPageCalls, 0);
    assert.equal(contextStorageStateCalls, 0);

    // Final disk verification: both storage-state.json and storage-state.good.json must parse cleanly,
    // hold >= 6 valid Google login cookies, and leave zero orphan .tmp* files behind!
    restoreGoodStorageState(pid, { profilesDir: customProfilesDir, minSid: 6 });
    const finalCur = JSON.parse(fs.readFileSync(expectedStatePath, 'utf8'));
    const finalGood = JSON.parse(fs.readFileSync(path.join(profDir, 'storage-state.good.json'), 'utf8'));
    assert.ok(Array.isArray(finalCur.cookies) && countLoginCookies(expectedStatePath) >= 6);
    assert.ok(Array.isArray(finalGood.cookies) && countLoginCookies(path.join(profDir, 'storage-state.good.json')) >= 6);

    const leftoverTmpFiles = fs.readdirSync(profDir).filter((name) => name.includes('.tmp'));
    assert.deepEqual(leftoverTmpFiles, [], `Leftover temp files after concurrent saves: ${JSON.stringify(leftoverTmpFiles)}`);
});

// ---------------------------------------------------------------------------
// Suite 4: Red-Team Regression Guards ([P0-4], [P1-12], [P2-7a])
// ---------------------------------------------------------------------------
test(`Chaos Suite 4 (seed=${CHAOS_SEED}): [P0-4/P1-12/P2-7a] explicit profilesDir lease isolation, zero live-lease forceClear nuke, netd close on failure, CA/SG/zh-Hant-TW/q=1.0 idempotency, split-brain country heal, symlink escape block & expired/SIDCC cookie filter`, async (t) => {
    const suiteDir = path.join(tmpRoot, `suite-4-redteam-${CHAOS_SEED}`);
    const wsA = path.join(suiteDir, 'ws-a');
    const wsGlobal = isolatedProfilesDir;
    fs.mkdirSync(wsA, { recursive: true, mode: 0o700 });
    const harness = createMockCamoufoxHarness();

    t.after(async () => {
        await client.stopAllActiveProfiles('suite-4-cleanup');
        client.setCamoufoxModule(null);
    });

    // 1. [P0-4a] Explicit profilesDir MUST NEVER cross-delete stale or live leases in CAMOUFOX_STORAGE_DIR / global roots
    const sharedLeasePid = `cross-root-prof-${CHAOS_SEED}`;
    const globalLeaseDir = path.join(wsGlobal, '.camoufox-leases~', sharedLeasePid);
    const wsALeaseDir = path.join(wsA, '.camoufox-leases~', sharedLeasePid);
    fs.mkdirSync(globalLeaseDir, { recursive: true });
    fs.mkdirSync(wsALeaseDir, { recursive: true });
    const globalCanaryLease = path.join(globalLeaseDir, '999991-global-lease.lock');
    const wsAStaleLease = path.join(wsALeaseDir, '999991-wsa-stale.lock');
    fs.writeFileSync(globalCanaryLease, 'global-must-survive\n');
    fs.writeFileSync(wsAStaleLease, 'wsa-stale\n');

    const esrchKill = () => { throw Object.assign(new Error('No such process'), { code: 'ESRCH' }); };
    assert.equal(clearStaleLease(sharedLeasePid, () => {}, { profilesDir: wsA, killFn: esrchKill }), true);
    assert.equal(fs.existsSync(wsALeaseDir), false, 'Target wsA stale lease must be cleaned');
    assert.equal(
        fs.existsSync(globalCanaryLease),
        true,
        '[P0-4] Explicit profilesDir clearStaleLease MUST NEVER touch global CAMOUFOX_STORAGE_DIR lease!'
    );
    assert.equal(forceClearLeaseDir(sharedLeasePid, () => {}, { profilesDir: wsA }), false);
    assert.equal(
        fs.existsSync(globalCanaryLease),
        true,
        '[P0-4] Explicit profilesDir forceClearLeaseDir MUST NEVER touch global CAMOUFOX_STORAGE_DIR lease!'
    );
    fs.rmSync(globalLeaseDir, { recursive: true, force: true });

    // 2. [P0-4b & P0-4c] TOCTOU live lease appearing before clearStaleLease MUST NOT trigger forceClearLeaseDir,
    //    AND any reuse failure MUST close started netd networkEngine (zero child process leak!)
    const netdPid = `netd-live-guard-${CHAOS_SEED}`;
    await client.createProfile('netd-guard', 'socks5://u:p@198.51.100.77:1080', {
        profilesDir: wsA,
        profileId: netdPid,
        country: 'US',
        os: 'windows',
        headless: true
    });
    const netdLeaseDir = path.join(wsA, '.camoufox-leases~', netdPid);
    fs.mkdirSync(netdLeaseDir, { recursive: true });
    const liveSelfMarker = path.join(netdLeaseDir, `${process.pid}-active-owner.lock`);
    fs.writeFileSync(liveSelfMarker, `pid=${process.pid}\n`);

    let netdCloseCount = 0;
    await assert.rejects(
        () => openAccountProfile({
            key: 'netd-guard@gmail.com',
            proxy: 'socks5://u:p@198.51.100.77:1080',
            skipProbe: true,
            options: {
                profileId: netdPid,
                profilesDir: wsA,
                os: 'windows',
                headless: true,
                useNetdEncryptedDns: true,
                _detectNetdAvailability: () => ({ available: true }),
                _startNetworkEngine: async () => ({
                    engine: 'xfrpc-netd',
                    kind: 'socks5',
                    host: '127.0.0.1',
                    port: 29876,
                    close: async () => { netdCloseCount += 1; }
                }),
                _profileModule: {
                    createAndStartProfile: async () => {
                        throw Object.assign(new Error('already exists'), { code: 'EEXIST' });
                    },
                    CamoufoxProfile: class {
                        async start() {
                            throw new Error('Camoufox profile is in use by an active owner');
                        }
                    }
                }
            }
        }),
        /in use by an active owner/
    );
    assert.equal(fs.existsSync(liveSelfMarker), true, '[P0-4] Live PID lease MUST NEVER be nuked on reuse failure!');
    assert.equal(netdCloseCount, 1, '[P0-4] networkEngine.close() MUST be called when reuse launch fails!');
    fs.rmSync(netdLeaseDir, { recursive: true, force: true });

    // Even if hasLiveLeaseOwner initially saw no marker (TOCTOU) and a live PID marker appeared right before clearStaleLease:
    let startCall = 0;
    let toctouNetdClosed = 0;
    await assert.rejects(
        () => openAccountProfile({
            key: 'netd-guard@gmail.com',
            proxy: 'socks5://u:p@198.51.100.77:1080',
            skipProbe: true,
            options: {
                profileId: netdPid,
                profilesDir: wsA,
                os: 'windows',
                headless: true,
                useNetdEncryptedDns: true,
                _detectNetdAvailability: () => ({ available: true }),
                _startNetworkEngine: async () => ({
                    engine: 'xfrpc-netd',
                    kind: 'socks5',
                    host: '127.0.0.1',
                    port: 29877,
                    close: async () => { toctouNetdClosed += 1; }
                }),
                _profileModule: {
                    createAndStartProfile: async () => {
                        throw Object.assign(new Error('already exists'), { code: 'EEXIST' });
                    },
                    CamoufoxProfile: class {
                        async start() {
                            startCall += 1;
                            fs.mkdirSync(netdLeaseDir, { recursive: true });
                            fs.writeFileSync(liveSelfMarker, `pid=${process.pid}\n`);
                            throw Object.assign(new Error('native browser exit is unconfirmed'), {
                                code: 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED'
                            });
                        }
                    }
                }
            }
        }),
        /native browser exit is unconfirmed/
    );
    assert.equal(startCall, 1, '[P0-4] Must NOT retry when clearStaleLease detects a live lease owner');
    assert.equal(fs.existsSync(liveSelfMarker), true, '[P0-4] clearStaleLease -> false MUST NOT fall into forceClearLeaseDir!');
    assert.equal(toctouNetdClosed, 1, '[P0-4] networkEngine.close() MUST run on TOCTOU abort');
    fs.rmSync(netdLeaseDir, { recursive: true, force: true });

    // 3. [P1-12a] openAccountProfile country switch + updateProfileProxy split-brain healing
    const switchPid = `switch-us-jp-${CHAOS_SEED}`;
    const createdUs = await openAccountProfile({
        key: 'switch-us-jp@gmail.com',
        proxy: 'socks5://1.1.1.1:1080',
        skipProbe: true,
        options: {
            profileId: switchPid,
            profilesDir: wsA,
            os: 'windows',
            headless: true,
            country: 'US',
            useNetdEncryptedDns: false
        }
    });
    await createdUs.session.stop();

    const reusedJp = await openAccountProfile({
        key: 'switch-us-jp@gmail.com',
        proxy: 'socks5://2.2.2.2:1080',
        skipProbe: true,
        options: {
            profileId: switchPid,
            profilesDir: wsA,
            os: 'windows',
            headless: true,
            country: 'JP',
            allowIdentityMigration: true,
            useNetdEncryptedDns: false
        }
    });
    assert.equal(reusedJp.reused, true);
    await reusedJp.session.stop();
    const switchedMeta = JSON.parse(fs.readFileSync(client.getProfileMetadataPath(switchPid, wsA), 'utf8'));
    assert.equal(switchedMeta.country, 'JP');
    assert.equal(switchedMeta.timezoneId, 'Asia/Tokyo', '[P1-12] openAccountProfile reuse country switch must update timezoneId');
    assert.ok(switchedMeta.acceptLanguage.startsWith('ja-JP,ja;q=0.9'), `[P1-12] acceptLanguage must sync to ja-JP, got ${switchedMeta.acceptLanguage}`);

    // Direct updateProfileProxy(..., { country: 'DE' }) followed by syncReusedProfileGeoMetadata(..., { country: 'DE' })
    await client.updateProfileProxy([switchPid], 'socks5://3.3.3.3:1080', { profilesDir: wsA, country: 'DE' });
    const healSplit = await syncReusedProfileGeoMetadata(switchPid, {
        profilesDir: wsA,
        country: 'DE',
        proxy: 'socks5://3.3.3.3:1080'
    }, client);
    assert.equal(healSplit.updated, true, '[P1-12] Split-brain country overwrite must still trigger timezone/locale sync');
    const healedDe = JSON.parse(fs.readFileSync(client.getProfileMetadataPath(switchPid, wsA), 'utf8'));
    assert.equal(healedDe.country, 'DE');
    assert.equal(healedDe.timezoneId, 'Europe/Berlin');
    assert.ok(healedDe.acceptLanguage.startsWith('de-DE,de;q=0.9'));

    // 4. [P1-12b] CA / SG createProfile -> 10x same-param syncReusedProfileGeoMetadata 100% byte-level idempotency
    for (const cc of ['CA', 'SG', 'DE', 'IT']) {
        const id = `idem-create-${cc}-${CHAOS_SEED}`;
        const langs = COUNTRY_MATRIX[cc]?.languages || COUNTRY_GEO_PROFILE_CATALOG[cc].primaryLang;
        const createdMeta = await client.createProfile(`create-${cc}`, null, {
            profilesDir: wsA,
            profileId: id,
            country: cc,
            locale: langs,
            os: 'windows',
            headless: true
        });
        const mPath = client.getProfileMetadataPath(id, wsA);
        const beforeBytes = fs.readFileSync(mPath);
        for (let r = 0; r < 10; r += 1) {
            const syncRes = await syncReusedProfileGeoMetadata(id, {
                profilesDir: wsA,
                country: cc,
                locale: langs
            }, client);
            assert.equal(syncRes.updated, false, `[P1-12] ${cc} createProfile -> reuse round ${r} must be updated=false`);
        }
        const afterBytes = fs.readFileSync(mPath);
        assert.equal(Buffer.compare(beforeBytes, afterBytes), 0, `[P1-12] ${cc} profile.json bytes must remain 100% identical!`);
        assert.equal(JSON.parse(afterBytes.toString('utf8')).acceptLanguage, createdMeta.acceptLanguage);
    }

    // 5. [P1-12c] BCP-47 4-letter script subtag TitleCase ('zh-hant-tw' -> 'zh-Hant-TW') & explicit q=1 / q=1.0 preservation
    assert.equal(canonicalizeBcp47Tag('zh-hant-tw'), 'zh-Hant-TW');
    assert.equal(canonicalizeBcp47Tag('sr-latn-rs'), 'sr-Latn-RS');
    assert.deepEqual(canonicalizeLocaleList('zh-hant-tw'), ['zh-Hant-TW', 'zh']);

    const scriptPid = `script-tag-${CHAOS_SEED}`;
    fs.mkdirSync(path.join(wsA, scriptPid), { recursive: true });
    const scriptMetaPath = path.join(wsA, scriptPid, 'profile.json');
    const scriptDoc = JSON.stringify({
        id: scriptPid,
        profileId: scriptPid,
        country: 'TW',
        timezoneId: 'Asia/Taipei',
        resolvedTimezoneId: 'Asia/Taipei',
        locale: ['zh-Hant-TW', 'zh'],
        resolvedLocale: 'zh-Hant-TW',
        resolvedLanguages: ['zh-Hant-TW', 'zh'],
        acceptLanguage: 'zh-Hant-TW;q=1.0,zh;q=1'
    }, null, 4) + '\n';
    fs.writeFileSync(scriptMetaPath, scriptDoc);
    const scriptRes = await syncReusedProfileGeoMetadata(scriptPid, {
        profilesDir: wsA,
        country: 'TW',
        timezoneId: 'Asia/Taipei',
        locale: 'zh-hant-tw'
    });
    assert.equal(scriptRes.updated, false, '[P1-12] Lowercase zh-hant-tw reuse against canonical zh-Hant-TW + q=1.0/q=1 must be idempotent');
    assert.equal(fs.readFileSync(scriptMetaPath, 'utf8'), scriptDoc);

    // 6. [P2-7a] Symlink subdirectory escape inside profilesDir & expired / SIDCC / empty-domain cookie filtering
    const outsideTarget = path.join(suiteDir, 'outside-symlink-victim');
    fs.mkdirSync(outsideTarget, { recursive: true });
    fs.writeFileSync(
        path.join(outsideTarget, 'profile.json'),
        JSON.stringify({ id: 'sym-prof', title: `acct-sym-${CHAOS_SEED}`, createdAt: '2026-12-01T00:00:00Z' })
    );
    const outsideCur = path.join(outsideTarget, 'storage-state.json');
    fs.writeFileSync(outsideCur, '{"cookies":[],"origins":[]}');
    const outsideGood = path.join(outsideTarget, 'storage-state.good.json');
    fs.writeFileSync(
        outsideGood,
        JSON.stringify({ cookies: buildGoogleLoginCookies({ count: 10, generation: 'outside' }), origins: [] })
    );
    const symlinkInsideWsA = path.join(wsA, 'sym-prof');
    fs.symlinkSync(outsideTarget, symlinkInsideWsA);
    const danglingSymlinkInsideWsA = path.join(wsA, 'dangling-sym-prof');
    fs.symlinkSync(path.join(suiteDir, 'nonexistent-outside-target'), danglingSymlinkInsideWsA);

    assert.equal(restoreGoodStorageState('sym-prof', { profilesDir: wsA }), false, '[P2-7a] Symlink profile escape must be rejected');
    assert.deepEqual(trackGoodStorageState('sym-prof', { profilesDir: wsA }), { kept: false, sid: 0 });
    assert.equal(restoreGoodStorageState('dangling-sym-prof', { profilesDir: wsA }), false);
    assert.deepEqual(listNativeProfiles(`acct-sym-${CHAOS_SEED}`, { profilesDir: wsA }), [], '[P2-7a] listNativeProfiles must skip symlinked external profiles');
    assert.equal(fs.readFileSync(outsideCur, 'utf8'), '{"cookies":[],"origins":[]}', 'External target file behind symlink must remain untouched');

    // Expired SID cookies, SIDCC logged-out cookies, and empty-domain cookies must NOT count as live Google login cookies
    const spoofCookiePath = path.join(suiteDir, 'expired-sidcc-state.json');
    const pastEpochSec = Math.floor(Date.now() / 1000) - 3600;
    fs.writeFileSync(
        spoofCookiePath,
        JSON.stringify({
            cookies: [
                ...buildGoogleLoginCookies({ count: 8, generation: 'expired' }).map((c) => ({ ...c, expires: pastEpochSec })),
                { name: 'SIDCC', value: 'logged-out-sidcc-1', domain: '.google.com', path: '/', expires: -1 },
                { name: '__Secure-1PSIDCC', value: 'logged-out-sidcc-2', domain: '.google.com', path: '/', expires: -1 },
                { name: 'SID', value: 'domainless-sid', domain: '', path: '/', expires: -1 },
                { name: 'HSID', value: 'missing-domain-hsid', path: '/', expires: -1 },
                { name: 'SID', value: 'evil-suffix', domain: 'evilgoogle.com', path: '/', expires: -1 }
            ],
            origins: []
        })
    );
    assert.equal(countLoginCookies(spoofCookiePath), 0, '[P2-7a] Expired SID, SIDCC, domainless, and evilgoogle.com cookies must all count as 0');
    assert.ok(harness);
});
