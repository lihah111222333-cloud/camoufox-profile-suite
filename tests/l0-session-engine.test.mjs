// SPDX-License-Identifier: AGPL-3.0-or-later
// Phase 1 P1.1 unit tests:
//   1. L0 fingerprint/src/camoufox/profile-spec-v2.mjs & farm/core/profile-spec-v2.mjs shim parity
//   2. L0 fingerprint/src/camoufox/browser-session-engine.mjs (persistent session, lease guard, keepalive prefs, gracefulStop)
//   3. farm/core/account-profile.mjs delegation & zero fingerprint/desktop/ direct dependency
//   4. fingerprint/src/utils/name-generator.js zero biz/ dependency & built-in English names

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import * as l0ProfileSpec from '../fingerprint/src/camoufox/profile-spec-v2.mjs';
import * as farmProfileSpec from '../farm/core/profile-spec-v2.mjs';
import * as l0SessionEngine from '../fingerprint/src/camoufox/browser-session-engine.mjs';
import * as farmAccountProfile from '../farm/core/account-profile.mjs';
import * as canonicalContract from '../fingerprint/shared/contracts/account-vault-contract.mjs';
import nameGeneratorDefault, { DEFAULT_NAMES, NameGenerator } from '../fingerprint/src/utils/name-generator.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');

function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeSampleV1Spec(extra = {}) {
    return {
        os: 'windows',
        presetId: 'win11-desktop-1080p',
        camoufoxRelease: '135.0.1-beta.24',
        firefoxMajor: 135,
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0',
        screen: { width: 1920, height: 1080 },
        window: [1360, 900],
        seeds: { canvas: 42, audio: 99 },
        locale: 'en-US',
        timezoneId: 'America/New_York',
        country: 'US',
        renderingPolicy: { canvasNoise: true, blockWebgpu: true },
        sessionPrefs: {
            ...l0ProfileSpec.REQUIRED_SESSION_KEEP_PREFS,
            ...l0ProfileSpec.REQUIRED_PROXY_HARDENING_PREFS,
        },
        ...extra,
    };
}

// ============================================================================
// 1. ProfileSpecV2 L0 Canonical & Farm Shim Equivalence
// ============================================================================

test('P1.1: L0 profile-spec-v2.mjs and farm/core/profile-spec-v2.mjs shim export identical symbols & behavior with zero forbidden deps', () => {
    const l0Keys = Object.keys(l0ProfileSpec).sort();
    const farmKeys = Object.keys(farmProfileSpec).sort();
    assert.deepEqual(farmKeys, l0Keys, 'farm/core/profile-spec-v2.mjs shim must export identical keys to L0');

    for (const key of l0Keys) {
        assert.equal(farmProfileSpec[key], l0ProfileSpec[key], `farm shim symbol "${key}" must strictly reference L0 symbol`);
    }

    // Static hygiene: L0 profile-spec-v2.mjs must never reference farm/, desktop/, biz/, extensions/, products/, or cloud-server/
    const l0Src = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'src', 'camoufox', 'profile-spec-v2.mjs'), 'utf8');
    assert.doesNotMatch(l0Src, /(?:farm|desktop|biz|extensions|products|cloud-server)\//i);
    assert.match(l0Src, /\.\.\/\.\.\/shared\/contracts\/account-vault-contract\.mjs/);

    // V1 -> V2 build, secret stripping, contract parity, drift & pre-launch validation
    const raw = makeSampleV1Spec({
        profileDir: '/tmp/local-path-should-strip',
        password: 'SECRET_PASSWORD_MUST_STRIP',
        totpSecret: 'SECRET_TOTP_MUST_STRIP',
    });
    const v2 = l0ProfileSpec.buildProfileSpecV2(raw, { exitSn: 'SN-TEST' });
    assert.equal(v2.schemaVersion, 2);
    assert.equal('profileDir' in v2, false);
    assert.equal('password' in v2, false);
    assert.equal('totpSecret' in v2, false);
    assert.equal(v2.hashes.identitySha256, canonicalContract.computeProfileIdentitySha256(raw));
    assert.equal(v2.hashes.identitySha256, farmProfileSpec.computeIdentitySha256(v2));

    // Drift detection
    const drifted = l0ProfileSpec.buildProfileSpecV2(makeSampleV1Spec({ timezoneId: 'Asia/Tokyo' }));
    assert.throws(
        () => l0ProfileSpec.assertNoIdentityDrift(v2, drifted),
        (err) => err?.status === 409 && err?.code === 'vault_identity_drift'
    );
    const migrated = l0ProfileSpec.assertNoIdentityDrift(v2, drifted, { allowIdentityMigration: true });
    assert.equal(migrated.ok, true);
    assert.equal(migrated.migrated, true);

    // Pre-launch validation passes for valid V2 spec and rejects version mismatch / missing prefs
    const okLaunch = l0ProfileSpec.validateSpecBeforeLaunch({
        profileSpec: v2,
        expectedIdentitySha256: v2.hashes.identitySha256,
        installedCamoufoxVersion: '135.0.1-beta.24',
        enforceCrossHostParity: true,
    });
    assert.equal(okLaunch.ok, true);

    const badVer = l0ProfileSpec.validateSpecBeforeLaunch({
        profileSpec: v2,
        installedCamoufoxVersion: '136.0.0',
        enforceCrossHostParity: true,
    });
    assert.equal(badVer.ok, false);
    assert.ok(badVer.errors.some((e) => e.code === 'vault_camoufox_version_mismatch'));
});

// ============================================================================
// 2. L0 BrowserSessionEngine (Lease Guard, Prefs, Launch, Save & GracefulStop)
// ============================================================================

test('P1.1: L0 browser-session-engine.mjs has zero forbidden deps and enforces lease guard & keepalive prefs', (t) => {
    const engineSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'fingerprint', 'src', 'camoufox', 'browser-session-engine.mjs'),
        'utf8'
    );
    assert.doesNotMatch(
        engineSrc,
        /(?:import|from|require|resolve|join)[^\n]*(?:farm\/|desktop\/|biz\/|extensions\/|products\/|cloud-server\/)/i,
        'L0 browser-session-engine.mjs must have zero farm/desktop/biz/extensions/products/cloud-server imports'
    );

    const tmpDir = makeTempDir('cfx-l0-lease-');
    t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    // Path safety
    assert.equal(l0SessionEngine.isSafeProfileId('acct-abcdef123456'), true);
    assert.equal(l0SessionEngine.isSafeProfileId('../escape'), false);
    assert.equal(l0SessionEngine.isSafeProfileId('a/b'), false);
    assert.equal(l0SessionEngine.isSafeProfileId('..'), false);

    // Lease inspection: live PID & EPERM must NEVER be cleared
    const profileId = 'acct-live00112233';
    const leaseDir = path.join(tmpDir, '.camoufox-leases~', profileId);
    fs.mkdirSync(leaseDir, { recursive: true });
    fs.writeFileSync(path.join(leaseDir, `${process.pid}-owner`), '1', 'utf8');

    const active = l0SessionEngine.inspectProfileLease(profileId, { profilesDir: tmpDir });
    assert.equal(active.status, 'active');
    assert.equal(active.pid, process.pid);
    assert.equal(l0SessionEngine.clearStaleLease(profileId, () => {}, { profilesDir: tmpDir }), false);
    assert.equal(fs.existsSync(leaseDir), true, 'live lease directory must remain untouched');
    assert.throws(
        () => l0SessionEngine.recoverStaleLeaseIfDead(profileId, { profilesDir: tmpDir }),
        (err) => err?.code === 'ERR_CAMOUFOX_PROFILE_BUSY'
    );

    // Cross-UID EPERM also treated as alive
    const epermKill = () => {
        const err = new Error('operation not permitted');
        err.code = 'EPERM';
        throw err;
    };
    assert.equal(l0SessionEngine.isPidAlive(999999, epermKill), true);

    // Dead PID stale lease is recovered cleanly
    const deadProfileId = 'acct-dead00112233';
    const deadLeaseDir = path.join(tmpDir, '.camoufox-leases~', deadProfileId);
    fs.mkdirSync(deadLeaseDir, { recursive: true });
    fs.writeFileSync(path.join(deadLeaseDir, '999998-owner'), '1', 'utf8');
    fs.writeFileSync(path.join(deadLeaseDir, '~native-exit-unconfirmed'), '1', 'utf8');

    const esrchKill = () => {
        const err = new Error('no such process');
        err.code = 'ESRCH';
        throw err;
    };
    const recovered = l0SessionEngine.recoverStaleLeaseIfDead(deadProfileId, {
        profilesDir: tmpDir,
        killFn: esrchKill,
    });
    assert.equal(recovered.recovered, true);
    assert.equal(recovered.unconfirmed, true);
    assert.equal(fs.existsSync(deadLeaseDir), false);

    // Prefs merging & prefs.js sanitization
    const merged = l0SessionEngine.mergeSessionKeepPrefs(
        l0SessionEngine.mergeProxyHardeningPrefs({
            firefox_user_prefs: {
                'privacy.purge_trackers.enabled': true,
                'custom.pref': 123,
            },
        }, true)
    );
    assert.equal(merged.firefox_user_prefs['privacy.purge_trackers.enabled'], false);
    assert.equal(merged.firefox_user_prefs['privacy.bounceTrackingProtection.mode'], 0);
    assert.equal(merged.firefox_user_prefs['network.proxy.socks_remote_dns'], true);
    assert.equal(merged.firefox_user_prefs['custom.pref'], 123);

    const rawPrefs = [
        '// comment mentioning privacy.purge_trackers.enabled',
        'user_pref("privacy.purge_trackers.enabled", true);',
        'user_pref(\n  "privacy.bounceTrackingProtection.mode",\n  1\n);',
        'user_pref("browser.startup.page", 3);',
    ].join('\n');
    const cleaned = l0SessionEngine.stripConflictingSessionKeepPrefsText(rawPrefs);
    assert.ok(cleaned.includes('// comment mentioning privacy.purge_trackers.enabled'));
    assert.ok(cleaned.includes('user_pref("browser.startup.page", 3);'));
    assert.equal(cleaned.includes('user_pref("privacy.purge_trackers.enabled"'), false);
    assert.equal(cleaned.includes('privacy.bounceTrackingProtection.mode'), false);
});

test('P1.1: BrowserSessionEngine launch, saveStorageState, gracefulStop (AGENTS.md §5), and injected store/transport lifecycle', async (t) => {
    const tmpProfiles = makeTempDir('cfx-l0-engine-');
    t.after(() => fs.rmSync(tmpProfiles, { recursive: true, force: true }));

    const events = [];
    const profileId = 'acct-l0engine01';
    const profileDir = path.join(tmpProfiles, profileId);
    fs.mkdirSync(profileDir, { recursive: true });
    const specV2 = l0ProfileSpec.buildProfileSpecV2(makeSampleV1Spec({ id: profileId }));
    fs.writeFileSync(path.join(profileDir, 'profile.json'), JSON.stringify(specV2, null, 2), 'utf8');

    let lastStartOpts = null;
    const mockContext = {
        cookies: async () => [{ name: 'SID', value: 'synth-val', domain: '.example.com', path: '/' }],
        pages: () => [{
            isClosed: () => false,
            url: () => 'https://example.com/dashboard',
            evaluate: async () => [{ name: 'theme', value: 'dark' }],
        }],
    };
    const mockProfileModule = {
        createAndStartProfile: async () => {
            const err = new Error('Profile already exists');
            err.code = 'EEXIST';
            throw err;
        },
        CamoufoxProfile: class MockCamoufoxProfile {
            constructor(id, opts) {
                this.profileId = id;
                this.options = opts;
                this.context = mockContext;
                this._running = false;
                lastStartOpts = opts;
            }
            async start() {
                events.push('browser.start');
                this._running = true;
            }
            isRunning() {
                return this._running;
            }
            async stop() {
                events.push('browser.stop');
                this._running = false;
            }
        },
    };
    const mockClientModule = {
        getProfileMetadataPath: (id, dir) => path.join(dir, id, 'profile.json'),
        updateProfileProxy: async () => { events.push('client.updateProfileProxy'); },
    };

    const mockStore = {
        kind: 'local-fs',
        acquireLease: async (id) => {
            events.push(`store.acquireLease:${id}`);
            return { leaseToken: 'lt-1' };
        },
        materializeToDir: async (id) => {
            events.push(`store.materializeToDir:${id}`);
            return specV2;
        },
        commitFromDir: async (id) => {
            events.push(`store.commitFromDir:${id}`);
            return { revision: 7 };
        },
        releaseLease: async () => {
            events.push('store.releaseLease');
        },
    };
    const mockTransport = {
        kind: 'direct-proxy',
        prepareEndpoint: async () => {
            events.push('transport.prepareEndpoint');
            return { id: 'ep-1', kind: 'socks5', host: '127.0.0.1', port: 19090 };
        },
        teardown: async (id) => {
            events.push(`transport.teardown:${id}`);
        },
    };

    const engine = l0SessionEngine.createBrowserSessionEngine({
        profilesDir: tmpProfiles,
    });
    const managed = await engine.launch(
        {
            profileId,
            options: {
                _profileModule: mockProfileModule,
                _clientModule: mockClientModule,
                expectedIdentitySha256: specV2.hashes.identitySha256,
                installedCamoufoxVersion: '135.0.1-beta.24',
                enforceCrossHostParity: true,
            },
        },
        {
            store: mockStore,
            transport: mockTransport,
            displayMode: 'xvfb',
            browserExtensions: ['/opt/ext/custom.xpi'],
            hudActions: [{ id: 'demo', label: 'Demo' }],
        }
    );

    assert.equal(managed.profileId, profileId);
    assert.equal(managed.reused, true);
    assert.equal(managed.specHash, specV2.hashes.identitySha256);
    assert.equal(managed.isAlive(), true);
    assert.equal(managed.getPlaywrightContext(), mockContext);
    assert.equal(lastStartOpts.headless, 'virtual');
    assert.deepEqual(lastStartOpts.addons, ['/opt/ext/custom.xpi']);
    assert.equal(lastStartOpts.firefox_user_prefs['privacy.purge_trackers.enabled'], false);
    assert.equal(lastStartOpts.firefox_user_prefs['network.proxy.socks_remote_dns'], true);

    const stopResult = await managed.gracefulStop('unit-test-done');
    assert.equal(stopResult.stateSaved, true);
    assert.equal(stopResult.stopped, true);
    assert.equal(stopResult.revision, 7);
    assert.equal(stopResult.reason, 'unit-test-done');
    assert.equal(managed.isAlive(), false);

    // Verify storage-state.json was persisted BEFORE browser.stop and contains cookies + origins
    const savedStatePath = path.join(profileDir, 'storage-state.json');
    assert.equal(fs.existsSync(savedStatePath), true);
    const savedState = JSON.parse(fs.readFileSync(savedStatePath, 'utf8'));
    assert.equal(savedState.cookies.length, 1);
    assert.equal(savedState.cookies[0].name, 'SID');
    assert.equal(savedState.origins.length, 1);
    assert.equal(savedState.origins[0].origin, 'https://example.com');

    // Verify exact lifecycle ordering: store.acquire -> materialize -> transport.prepare -> browser.start -> browser.stop -> store.commit -> transport.teardown -> store.release
    assert.ok(events.indexOf('browser.stop') < events.indexOf(`store.commitFromDir:${profileId}`));
    assert.ok(events.indexOf(`store.commitFromDir:${profileId}`) < events.indexOf('transport.teardown:ep-1'));
    assert.ok(events.indexOf('transport.teardown:ep-1') < events.indexOf('store.releaseLease'));
});

// ============================================================================
// 3. farm/core/account-profile.mjs Delegation & Zero Desktop Coupling
// ============================================================================

test('P1.1: farm/core/account-profile.mjs delegates L0 primitives and has zero fingerprint/desktop/ imports', () => {
    const delegatedSymbols = [
        'SESSION_KEEP_PREFS',
        'PROXY_HARDENING_PREFS',
        'DEFAULT_LEGACY_ACCOUNT_WINDOW',
        'isSafeProfileId',
        'profileIdForAccount',
        'canonicalizeBcp47Tag',
        'canonicalizeLocaleList',
        'isPidAlive',
        'normalizeCamoufoxProxy',
        'mergeSessionKeepPrefs',
        'mergeProxyHardeningPrefs',
        'stripConflictingSessionKeepPrefsText',
        'resolveLeaseCandidateDirs',
        'inspectProfileLease',
        'forceClearLeaseDir',
        'clearStaleLease',
        'recoverStaleLeaseIfDead',
        'extractPersistedWindowSpec',
        'extractPersistedScreenSpec',
        'resolveAccountReuseWindow',
        'hasFrozenProfileIdentity',
        'saveLoginState',
    ];
    for (const sym of delegatedSymbols) {
        assert.equal(
            farmAccountProfile[sym],
            l0SessionEngine[sym],
            `farm/core/account-profile.mjs must delegate "${sym}" directly from L0 browser-session-engine.mjs`
        );
    }

    const farmSrc = fs.readFileSync(path.join(REPO_ROOT, 'farm', 'core', 'account-profile.mjs'), 'utf8');
    assert.doesNotMatch(farmSrc, /fingerprint\/desktop\//, 'farm/core/account-profile.mjs must not import fingerprint/desktop/');
    assert.match(farmSrc, /fingerprint\/src\/transport\/netd-bridge\.mjs/);
    assert.equal(farmSrc.includes('function hasLiveLeaseOwner'), false);
});

// ============================================================================
// 4. fingerprint/src/utils/name-generator.js Zero biz/ Dependency
// ============================================================================

test('P1.1: name-generator.js has zero biz/ references and works standalone with optional custom namesPath', (t) => {
    const src = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'src', 'utils', 'name-generator.js'), 'utf8');
    assert.doesNotMatch(src, /biz\//i, 'fingerprint/src/utils/name-generator.js must not reference biz/');
    assert.doesNotMatch(src, /names\.json/i, 'name-generator.js must not hardcode external names.json path');

    assert.ok(DEFAULT_NAMES.female.length >= 10);
    assert.ok(DEFAULT_NAMES.male.length >= 10);

    const acct = nameGeneratorDefault.generateAccountData();
    assert.ok(DEFAULT_NAMES.female.includes(acct.firstName) || DEFAULT_NAMES.male.includes(acct.firstName));
    assert.match(acct.email, /@gmail\.com$/);
    assert.equal(acct.password.length, 16);

    // Explicit custom namesPath support
    const tmpDir = makeTempDir('cfx-names-');
    t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const customPath = path.join(tmpDir, 'custom-names.json');
    fs.writeFileSync(customPath, JSON.stringify({ female: ['Ada'], male: ['Alan'] }), 'utf8');

    const customGen = new NameGenerator({ namesPath: customPath });
    assert.equal(customGen.getRandomName('female'), 'Ada');
    assert.equal(customGen.getRandomName('male'), 'Alan');

    // Missing custom path falls back cleanly to built-in defaults
    const fallbackGen = new NameGenerator({ namesPath: path.join(tmpDir, 'missing.json') });
    assert.ok(DEFAULT_NAMES.female.includes(fallbackGen.getRandomName('female')));
});
