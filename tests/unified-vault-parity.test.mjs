// SPDX-License-Identifier: AGPL-3.0-or-later
// Unified Account Vault, ProfileSpecV2, Cross-Host Parity, Outbox, Resource Locks,
// Vault Session, Line A Guardrails & Migration Dry-Run Verification Suite.
//
// Strictly isolated: sets temp directories BEFORE importing desktop/server.mjs,
// uses synthetic fake test fixtures only, and runs PostgreSQL E2E against either
// ACCOUNT_VAULT_TEST_PG_URL or an ephemeral disposable Docker PG 16 container on Linux (tp5).
// NEVER touches production ~/.local/state, /opt/camoufox-cloud, or live Vault DB rows.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------------------
// 0. Strict State/Profile Isolation BEFORE importing ../fingerprint/desktop/server.mjs
// ---------------------------------------------------------------------------
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-unified-parity-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
const isolatedFarmStateDir = path.join(tmpRoot, 'farm-state');
const isolatedLockDir = path.join(tmpRoot, 'locks');

for (const dir of [
    isolatedStateDir,
    isolatedStorageDir,
    isolatedProfilesDir,
    isolatedFarmStateDir,
    isolatedLockDir
]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_FARM_STATE_DIR = isolatedFarmStateDir;
process.env.CAMOUFOX_LOCK_DIR = isolatedLockDir;

const cloudContract = await import('../ops/cloud-server/account-vault-contract.mjs');
const desktopContract = await import('../fingerprint/desktop/account-vault-contract.mjs');
const {
    PROFILE_SPEC_V2_VERSION,
    REQUIRED_SESSION_KEEP_PREFS,
    REQUIRED_PROXY_HARDENING_PREFS,
    buildProfileSpecV2,
    extractImmutableIdentity,
    computeIdentitySha256,
    assertNoIdentityDrift,
    validateSpecBeforeLaunch
} = await import('../farm/core/profile-spec-v2.mjs');
const { resolveDefaultHeadless } = await import('../farm/core/env-matrix.js');
const {
    createAccountVaultClient,
    materializeDeviceBundle,
    packLocalDeviceForUpload,
    saveVaultClientConfig,
    sha256Hex,
    canonicalJsonStringify
} = await import('../fingerprint/desktop/account-vault-client.mjs');
const {
    resolveOutboxDir,
    resolveOutboxConflictsDir,
    enqueueOutboxItem,
    pushOrEnqueueIngest,
    pushOrEnqueueDeviceSnapshot,
    flushVaultOutbox,
    listOutboxItems
} = await import('../farm/core/vault-outbox.mjs');
const {
    resolveLockBackend,
    acquireResource,
    acquireResources,
    releaseResources,
    lockKeys
} = await import('../farm/core/resource-lock.mjs');
const { resolveLockDir } = await import('../farm/core/state-dir.mjs');
const { withVaultAccountSession } = await import('../farm/core/vault-session.mjs');
const {
    syncReusedProfileGeoMetadata,
    profileIdForAccount
} = await import('../farm/core/account-profile.mjs');
const serverMod = await import('../fingerprint/desktop/server.mjs');
const { __serverTestHooks: serverHooks } = serverMod;

const { createCloudGateway } = await import('../ops/cloud-server/gateway.mjs');
const { createVaultPgPool } = await import('../ops/cloud-server/account-vault-pg.mjs');
const { loadKekRing, writeKekRingFile } = await import('../ops/cloud-server/account-vault-crypto.mjs');
const { createAccountVaultBlobStore } = await import('../ops/cloud-server/account-vault-blobs.mjs');
const { createAccountVaultStore } = await import('../ops/cloud-server/account-vault-store.mjs');

test.after(async () => {
    try {
        serverHooks?.flushPendingStateSync?.();
    } catch {
        // ignore
    }
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
        // ignore
    }
});

// ---------------------------------------------------------------------------
// Synthetic Test Fixtures (zero real account data)
// ---------------------------------------------------------------------------
const GOOGLE_LOGIN_COOKIE_NAMES = [
    'SID',
    'HSID',
    'SSID',
    'APISID',
    'SAPISID',
    '__Secure-1PSID',
    '__Secure-3PSID',
    '__Secure-1PAPISID',
    '__Secure-3PAPISID',
    '__Secure-1PSIDTS',
    '__Secure-3PSIDTS',
    'SIDCC',
    '__Secure-1PSIDCC',
    '__Secure-3PSIDCC'
];

function makeGoogleStorageState(count = 15, prefix = 'SYNTH_UNI_') {
    const cookies = [];
    const exp = Math.floor(Date.now() / 1000) + 86400 * 30;
    for (let i = 0; i < Math.min(count, GOOGLE_LOGIN_COOKIE_NAMES.length); i += 1) {
        cookies.push({
            name: GOOGLE_LOGIN_COOKIE_NAMES[i],
            value: `${prefix}${String(i + 1).padStart(3, '0')}`,
            domain: '.google.com',
            path: '/',
            secure: true,
            httpOnly: true,
            expires: exp
        });
    }
    if (count > GOOGLE_LOGIN_COOKIE_NAMES.length) {
        cookies.push({
            name: 'SID',
            value: `${prefix}YT_001`,
            domain: '.youtube.com',
            path: '/',
            secure: true,
            httpOnly: true,
            expires: exp
        });
    }
    return {
        cookies,
        origins: [{ origin: 'https://accounts.google.com', localStorage: [] }]
    };
}

function makeSampleV1ProfileSpec(overrides = {}) {
    return {
        id: 'acct-synth000001',
        title: 'acct-synth000001',
        os: 'windows',
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        camoufoxRelease: '146.0.1-beta.24',
        firefoxMajor: 146,
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0',
        hardwareProfile: { model: 'Dell XPS 16 9640', cores: 16, ramGb: 32 },
        screen: { width: 1920, height: 1080, devicePixelRatio: 1 },
        window: [1366, 860],
        seeds: { canvas: 112233, audio: 445566, webgl: 778899 },
        renderingPolicy: { canvasNoise: true, blockWebgpu: true },
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'America/New_York',
        country: 'US',
        resolvedGeolocation: { latitude: 40.7128, longitude: -74.006 },
        firefox_user_prefs: {
            ...REQUIRED_SESSION_KEEP_PREFS,
            ...REQUIRED_PROXY_HARDENING_PREFS,
            'gfx.blacklist.webgpu': 4
        },
        profileDir: '/Users/dev/should-be-stripped/acct-synth000001',
        storageStatePath: '/Users/dev/should-be-stripped/acct-synth000001/storage-state.json',
        updatedAt: '2026-12-16T00:00:00.000Z',
        createdAt: '2026-12-15T00:00:00.000Z',
        ...overrides
    };
}

function makeTempSubdir(prefix) {
    return fs.mkdtempSync(path.join(tmpRoot, prefix));
}

function createNoopStreamManager() {
    return {
        getSession: () => null,
        listSessions: () => [],
        registerWsClient: () => false,
        disconnectUserSockets: () => {},
        startStreamSession: async () => ({}),
        stopStreamSession: async () => ({ stopped: false }),
        terminateUserSessions: async () => [],
        shutdownAll: async () => {}
    };
}

function getFreeLoopbackPort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            const port = typeof addr === 'object' && addr ? addr.port : 0;
            srv.close((err) => {
                if (err) reject(err);
                else resolve(port);
            });
        });
    });
}

function tryResolveCachedPgImage() {
    const candidates = [
        process.env.CAMOUFOX_E2E_PG_IMAGE,
        'f2f98726820d',
        'postgres:16'
    ].filter(Boolean);
    for (const img of candidates) {
        try {
            execFileSync('docker', ['image', 'inspect', img], { stdio: 'ignore', timeout: 5000 });
            return img;
        } catch {
            // try next
        }
    }
    return null;
}

async function waitForPostgresReady(pgUrl, timeoutMs = 45_000) {
    const pgMod = await import('pg');
    const PgClient = pgMod.Client || pgMod.default?.Client;
    const deadline = Date.now() + timeoutMs;
    let lastErr = null;
    while (Date.now() < deadline) {
        try {
            const client = new PgClient({
                connectionString: pgUrl,
                connectionTimeoutMillis: 2000,
                statement_timeout: 3000
            });
            await client.connect();
            try {
                const res = await client.query('SELECT 1 AS ok');
                if (res.rows?.[0]?.ok === 1) return;
            } finally {
                await client.end().catch(() => {});
            }
        } catch (err) {
            lastErr = err;
        }
        await new Promise((r) => setTimeout(r, 300));
    }
    throw new Error(`Timed out waiting for test PostgreSQL: ${lastErr?.message || 'unknown'}`);
}

async function acquireEphemeralPgContext() {
    const envUrl = String(process.env.ACCOUNT_VAULT_TEST_PG_URL || '').trim();
    if (envUrl) {
        // Create a dedicated disposable database inside the provided test PG server
        // so running alongside account-vault-e2e-pg.test.mjs never collides on rows.
        const parsed = new URL(envUrl);
        const testDbName = `cfx_unified_parity_${crypto.randomBytes(5).toString('hex')}`;
        const pgMod = await import('pg');
        const PgClient = pgMod.Client || pgMod.default?.Client;
        const adminClient = new PgClient({ connectionString: envUrl, connectionTimeoutMillis: 5000 });
        await adminClient.connect();
        try {
            await adminClient.query(`CREATE DATABASE "${testDbName}"`);
        } finally {
            await adminClient.end().catch(() => {});
        }
        parsed.pathname = `/${testDbName}`;
        const isolatedUrl = parsed.toString();
        return {
            pgUrl: isolatedUrl,
            cleanup: async () => {
                const dropClient = new PgClient({ connectionString: envUrl, connectionTimeoutMillis: 5000 });
                try {
                    await dropClient.connect();
                    await dropClient.query(
                        `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
                        [testDbName]
                    );
                    await dropClient.query(`DROP DATABASE IF EXISTS "${testDbName}"`);
                } catch {
                    // best effort
                } finally {
                    await dropClient.end().catch(() => {});
                }
            }
        };
    }

    if (process.platform !== 'linux') {
        return null;
    }
    const pgImage = tryResolveCachedPgImage();
    if (!pgImage) {
        return null;
    }

    const rand = crypto.randomBytes(6).toString('hex');
    const containerName = `camoufox-unified-pg-${rand}`;
    const port = await getFreeLoopbackPort();
    const pgUser = 'vault_parity_test';
    const pgPass = crypto.randomBytes(16).toString('hex');
    const pgDb = `vault_parity_${rand}`;
    const pgUrl = `postgres://${pgUser}:${pgPass}@127.0.0.1:${port}/${pgDb}`;

    execFileSync(
        'docker',
        [
            'run',
            '-d',
            '--rm',
            '--name',
            containerName,
            '-p',
            `127.0.0.1:${port}:5432`,
            '-e',
            `POSTGRES_USER=${pgUser}`,
            '-e',
            `POSTGRES_PASSWORD=${pgPass}`,
            '-e',
            `POSTGRES_DB=${pgDb}`,
            '-e',
            'POSTGRES_INITDB_ARGS=--encoding=UTF8 --locale=C.UTF-8',
            pgImage,
            '-c',
            'fsync=off',
            '-c',
            'synchronous_commit=off',
            '-c',
            'full_page_writes=off'
        ],
        { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    try {
        await waitForPostgresReady(pgUrl);
    } catch (err) {
        try { execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore', timeout: 10_000 }); } catch {}
        throw err;
    }

    return {
        pgUrl,
        cleanup: async () => {
            try {
                execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore', timeout: 15_000 });
            } catch {
                // ignore if already removed via --rm
            }
        }
    };
}

// ---------------------------------------------------------------------------
// 1. Acceptance Criterion (b): Contract Mirror Parity, ProfileSpecV2,
//    Immutable Identity, Drift Rejection, Version Gate & Headless Default
// ---------------------------------------------------------------------------
test('Criterion (b): Contract mirror parity, ProfileSpecV2 V1<->V2 equivalence, drift rejection, version & cross-host parity gates, and Linux Xvfb default', () => {
    // 1. Cloud-server & Desktop contract mirrors must stay identical
    assert.deepEqual(
        Object.keys(cloudContract).sort(),
        Object.keys(desktopContract).sort(),
        'ops/cloud-server and fingerprint/desktop account-vault-contract.mjs must export identical keys'
    );
    assert.equal(cloudContract.PROFILE_SPEC_SCHEMA_VERSION, 2);
    assert.equal(desktopContract.PROFILE_SPEC_SCHEMA_VERSION, 2);
    assert.equal(PROFILE_SPEC_V2_VERSION, 2);
    assert.deepEqual(cloudContract.VAULT_ERROR_CODES, desktopContract.VAULT_ERROR_CODES);
    assert.equal(cloudContract.VAULT_ERROR_CODES.IDENTITY_DRIFT, 'vault_identity_drift');
    assert.equal(cloudContract.VAULT_ERROR_CODES.CAMOUFOX_VERSION_MISMATCH, 'vault_camoufox_version_mismatch');
    assert.equal(cloudContract.VAULT_ERROR_CODES.RESOURCE_LEASE_CONFLICT, 'vault_resource_lease_conflict');
    assert.equal(cloudContract.VAULT_ERROR_CODES.GOOD_STATE_DOWNGRADE, 'vault_good_state_downgrade');

    // 2. V1 <-> V2 equivalence & non-mutation + secret/path stripping
    const v1Spec = makeSampleV1ProfileSpec({
        password: 'MUST_NOT_LEAK_PASSWORD',
        totpSecret: 'MUST_NOT_LEAK_TOTP'
    });
    const v1SnapshotBefore = JSON.stringify(v1Spec);
    const v1Sha = computeIdentitySha256(v1Spec);
    assert.match(v1Sha, /^[0-9a-f]{64}$/);
    assert.equal(v1Sha, cloudContract.computeProfileIdentitySha256(v1Spec));
    assert.equal(v1Sha, desktopContract.computeProfileIdentitySha256(v1Spec));

    const v2Spec = buildProfileSpecV2(v1Spec, { exitSn: 'SN01' });
    assert.equal(JSON.stringify(v1Spec), v1SnapshotBefore, 'buildProfileSpecV2 must not mutate rawSpec');
    assert.equal(v2Spec.schemaVersion, 2);
    assert.equal('profileDir' in v2Spec, false);
    assert.equal('storageStatePath' in v2Spec, false);
    assert.equal('password' in v2Spec, false);
    assert.equal('totpSecret' in v2Spec, false);
    assert.equal(v2Spec.hashes.identitySha256, v1Sha, 'V1 and V2 specs must produce identical identitySha256');
    assert.equal(computeIdentitySha256(v2Spec), v1Sha);
    assert.deepEqual(extractImmutableIdentity(v1Spec), extractImmutableIdentity(v2Spec));

    // Mutating volatile fields (proxy, updatedAt, profileDir) does NOT change identitySha256
    const volatileChanged = {
        ...v2Spec,
        profileDir: '/other/machine/path',
        updatedAt: '2026-12-17T00:00:00.000Z',
        proxy: { server: 'socks5://127.0.0.1:19999' }
    };
    assert.equal(computeIdentitySha256(volatileChanged), v1Sha);
    assert.equal(assertNoIdentityDrift(v1Sha, volatileChanged).drifted, false);

    // 3. Mutating any immutable field changes identitySha256 and triggers 409 vault_identity_drift
    const driftMutations = [
        ['timezoneId', { immutable: { ...v2Spec.immutable, timezoneId: 'Asia/Tokyo' } }],
        ['locale', { immutable: { ...v2Spec.immutable, locale: 'ja-JP' } }],
        ['presetId', { immutable: { ...v2Spec.immutable, presetId: 'win-lenovo-thinkpad-x1' } }],
        ['userAgent', { immutable: { ...v2Spec.immutable, userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0' } }],
        ['window', { immutable: { ...v2Spec.immutable, window: [1280, 720] } }]
    ];
    for (const [field, patch] of driftMutations) {
        const driftedSpec = { ...v2Spec, ...patch };
        delete driftedSpec.hashes;
        const driftedSha = computeIdentitySha256(driftedSpec);
        assert.notEqual(driftedSha, v1Sha, `Mutating ${field} must change identitySha256`);

        assert.throws(
            () => assertNoIdentityDrift(v1Sha, driftedSpec),
            (err) => err?.status === 409 && err?.code === 'vault_identity_drift',
            `assertNoIdentityDrift must reject ${field} mutation with 409 vault_identity_drift`
        );

        const migRes = assertNoIdentityDrift(v1Sha, driftedSpec, { allowIdentityMigration: true });
        assert.equal(migRes.ok, true);
        assert.equal(migRes.migrated, true);
        assert.equal(migRes.drifted, true);

        assert.throws(
            () => validateSpecBeforeLaunch({
                profileSpec: driftedSpec,
                expectedIdentitySha256: v1Sha,
                installedCamoufoxVersion: '146.0.1-beta.24',
                throwOnError: true
            }),
            (err) => err?.status === 409 && err?.code === 'vault_identity_drift',
            `validateSpecBeforeLaunch must reject ${field} mutation with 409 vault_identity_drift`
        );
    }

    // 4. Camoufox version mismatch fails closed with vault_camoufox_version_mismatch
    const exactMatch = validateSpecBeforeLaunch({
        profileSpec: v2Spec,
        expectedIdentitySha256: v1Sha,
        installedCamoufoxVersion: '146.0.1-beta.24'
    });
    assert.equal(exactMatch.ok, true, `Valid V2 spec should pass: ${JSON.stringify(exactMatch.errors)}`);

    assert.throws(
        () => validateSpecBeforeLaunch({
            profileSpec: v2Spec,
            expectedIdentitySha256: v1Sha,
            installedCamoufoxVersion: '146.0.2-beta.25',
            allowVersionMinorDrift: false,
            throwOnError: true
        }),
        (err) => err?.code === 'vault_camoufox_version_mismatch'
    );

    const minorAllowed = validateSpecBeforeLaunch({
        profileSpec: v2Spec,
        expectedIdentitySha256: v1Sha,
        installedCamoufoxVersion: '146.0.2-beta.25',
        allowVersionMinorDrift: true
    });
    assert.equal(minorAllowed.ok, true);
    assert.ok(minorAllowed.warnings.some((w) => w.code === 'vault_camoufox_version_mismatch'));

    const majorMismatch = validateSpecBeforeLaunch({
        profileSpec: v2Spec,
        expectedIdentitySha256: v1Sha,
        installedCamoufoxVersion: '147.0.0-beta.1',
        allowVersionMinorDrift: true
    });
    assert.equal(majorMismatch.ok, false);
    assert.ok(majorMismatch.errors.some((e) => e.code === 'vault_camoufox_version_mismatch'));

    // 5. Cross-host parity check rejects unsafe non-Windows/un-noised specs and missing prefs
    const unsafeMacSpec = buildProfileSpecV2(makeSampleV1ProfileSpec({
        os: 'macos',
        renderingPolicy: { canvasNoise: false, blockWebgpu: false }
    }));
    const parityFail = validateSpecBeforeLaunch({
        profileSpec: unsafeMacSpec,
        installedCamoufoxVersion: '146.0.1-beta.24',
        enforceCrossHostParity: true
    });
    assert.equal(parityFail.ok, false);
    assert.ok(parityFail.errors.some((e) => e.code === 'vault_cross_host_parity_failed'));

    const safeNoisedMacSpec = buildProfileSpecV2(makeSampleV1ProfileSpec({
        os: 'macos',
        renderingPolicy: { canvasNoise: true, blockWebgpu: true }
    }));
    const parityPassMac = validateSpecBeforeLaunch({
        profileSpec: safeNoisedMacSpec,
        installedCamoufoxVersion: '146.0.1-beta.24',
        enforceCrossHostParity: true
    });
    assert.equal(parityPassMac.ok, true);

    const missingPrefsSpec = buildProfileSpecV2(makeSampleV1ProfileSpec({
        firefox_user_prefs: { 'privacy.purge_trackers.enabled': true }
    }));
    const prefsFail = validateSpecBeforeLaunch({
        profileSpec: missingPrefsSpec,
        installedCamoufoxVersion: '146.0.1-beta.24',
        enforceCrossHostParity: true
    });
    assert.equal(prefsFail.ok, false);
    assert.ok(prefsFail.errors.length >= 4, 'Missing session-keep and proxy-hardening prefs must fail');

    // 6. env-matrix.js Linux without DISPLAY defaults to 'virtual' and respects overrides
    assert.equal(resolveDefaultHeadless(undefined, {}, 'linux'), 'virtual');
    assert.equal(resolveDefaultHeadless(undefined, { CAMOUFOX_NO_XVFB: '1' }, 'linux'), true);
    assert.equal(resolveDefaultHeadless(undefined, { FARM_HEADLESS_MODE: 'true' }, 'linux'), true);
    assert.equal(resolveDefaultHeadless(undefined, { CAMOUFOX_HEADLESS_MODE: 'true' }, 'linux'), true);
    assert.equal(resolveDefaultHeadless(undefined, { DISPLAY: ':0' }, 'linux'), false);
    assert.equal(resolveDefaultHeadless(undefined, { WAYLAND_DISPLAY: 'wayland-0' }, 'linux'), false);
    assert.equal(resolveDefaultHeadless('virtual', { DISPLAY: ':0' }, 'linux'), 'virtual');
});

// ---------------------------------------------------------------------------
// 2. Acceptance Criteria (a) & (f): Client materializeDeviceBundle Good-State
//    Guard + Outbox Offline Retry, 0600, Deterministic clientEventId & 409 Quarantine
// ---------------------------------------------------------------------------
test('Criteria (a)+(f): Client materializeDeviceBundle & vault-outbox protect good state, queue offline at 0600, replay idempotently, and quarantine 409 conflicts', async () => {
    const subDir = makeTempSubdir('outbox-mat-');
    const stateDir = path.join(subDir, 'vault-state');
    const profilesDir = path.join(subDir, 'profiles');
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });

    const deviceId = 'acct-outbox0001';
    const devDir = path.join(profilesDir, deviceId);
    fs.mkdirSync(devDir, { recursive: true, mode: 0o700 });

    const strongGood = makeGoogleStorageState(14, 'STRONG_GOOD_');
    const emptyState = { cookies: [], origins: [] };
    const weakState = makeGoogleStorageState(2, 'WEAK_');
    const v2Spec = buildProfileSpecV2(makeSampleV1ProfileSpec({ id: deviceId }));

    // 1. Seed strong local storage-state.good.json (14 cookies)
    fs.writeFileSync(path.join(devDir, 'profile.json'), JSON.stringify(v2Spec, null, 2));
    fs.writeFileSync(path.join(devDir, 'storage-state.good.json'), JSON.stringify(strongGood));

    // materializeDeviceBundle refuses to downgrade local 14-cookie good file with remote 2-cookie goodStorageState
    const weakBundle = {
        revision: 3,
        etag: '"acct-outbox0001:3"',
        profileSpec: v2Spec,
        specSha256: sha256Hex(canonicalJsonStringify(v2Spec)),
        identitySha256: v2Spec.hashes.identitySha256,
        specSchemaVersion: 2,
        camoufoxVersion: '146.0.1-beta.24',
        storageState: weakState,
        snapshotSha256: sha256Hex(JSON.stringify(weakState)),
        goodStorageState: weakState,
        goodSnapshotSha256: sha256Hex(JSON.stringify(weakState))
    };
    const matRes = materializeDeviceBundle({ profilesDir, deviceId, bundle: weakBundle });
    assert.equal(matRes.preservedLocalGoodState, true);
    const diskGoodAfterMat = JSON.parse(fs.readFileSync(path.join(devDir, 'storage-state.good.json'), 'utf8'));
    assert.equal(diskGoodAfterMat.cookies.length, 14, 'Local 14-cookie storage-state.good.json must remain intact');
    const vaultMeta = JSON.parse(fs.readFileSync(path.join(devDir, '.vault-meta.json'), 'utf8'));
    assert.equal(vaultMeta.identitySha256, v2Spec.hashes.identitySha256);
    assert.equal(vaultMeta.specSchemaVersion, 2);

    // 2. vault-outbox refuses empty-cookie goodStorageState when stronger local storage-state.good.json exists
    const downgradeAttempt = await pushOrEnqueueDeviceSnapshot(
        {
            deviceId,
            email: 'outbox-test@example.test',
            profileDir: devDir,
            profileSpec: v2Spec,
            storageState: emptyState,
            goodStorageState: emptyState
        },
        { stateDir, vaultClient: { pushDeviceBundle: async () => { throw new Error('should not call'); } } }
    );
    assert.equal(downgradeAttempt.ok, false);
    assert.equal(downgradeAttempt.refused, true);
    assert.equal(downgradeAttempt.conflict, true);
    assert.equal(downgradeAttempt.code, 'vault_good_state_downgrade');

    // 3. Offline ingest queues atomically at 0600 with deterministic idempotencyKey & clientEventId
    let offlineMode = true;
    const deliveredIngests = [];
    const mockClient = {
        ingestAccount: async (req) => {
            if (offlineMode) {
                throw new Error('ECONNREFUSED Authorization: Bearer secret_token_should_redact');
            }
            deliveredIngests.push(req);
            return { ok: true, accountId: 'acc-synth-1' };
        },
        pushDeviceBundle: async () => {
            throw Object.assign(new Error('identity drifted'), {
                status: 409,
                code: 'vault_identity_drift'
            });
        }
    };

    const ingestPayload = {
        email: 'Outbox-User@Example.Test',
        accountPatch: { stage: 'ready', exitSn: 'SN99' },
        events: [
            { eventType: 'signup-ok', stage: 'ready', occurredAt: '2026-12-16T10:00:00Z', payload: { ok: true } },
            { eventType: 'gmail-ok', stage: 'ready', occurredAt: '2026-12-16T10:05:00Z', payload: { ok: true } }
        ],
        phoneUsage: [
            { phone: '+14155550100', kind: 'sms', deviceId: 'DEV1', occurredAt: '2026-12-16T10:01:00Z' }
        ]
    };
    const res1 = await pushOrEnqueueIngest(ingestPayload, { stateDir, vaultClient: mockClient });
    assert.equal(res1.ok, false);
    assert.equal(res1.pushed, false);
    assert.equal(res1.queued, true);
    assert.doesNotMatch(String(res1.error || ''), /secret_token_should_redact/);

    // Duplicate enqueue of identical payload produces identical idempotencyKey & clientEventIds
    const dupEnq = enqueueOutboxItem({ kind: 'ingest', payload: ingestPayload }, { stateDir });
    assert.equal(dupEnq.duplicate, true);
    assert.equal(dupEnq.idempotencyKey, res1.idempotencyKey);
    assert.equal(fs.statSync(dupEnq.filePath).mode & 0o777, 0o600, 'Outbox file must be mode 0600');
    assert.equal(fs.statSync(resolveOutboxDir(stateDir)).mode & 0o777, 0o700, 'Outbox dir must be mode 0700');
    assert.match(dupEnq.record.payload.events[0].clientEventId, /^obx_evt_[0-9a-f]{32}$/);
    assert.match(dupEnq.record.payload.phoneUsage[0].clientEventId, /^obx_phone_[0-9a-f]{32}$/);

    // 4. flushVaultOutbox({ dryRun: true }) does not mutate pending files or call client
    offlineMode = false;
    const dryRes = await flushVaultOutbox({ stateDir, vaultClient: mockClient, dryRun: true });
    assert.equal(dryRes.dryRun, true);
    assert.equal(dryRes.pending, 1);
    assert.equal(dryRes.flushed, 0);
    assert.equal(deliveredIngests.length, 0);
    assert.equal(listOutboxItems({ stateDir }).pending.length, 1);

    // 5. flushVaultOutbox() replays pending ingest and removes file on success
    const flushRes = await flushVaultOutbox({ stateDir, vaultClient: mockClient });
    assert.equal(flushRes.flushed, 1);
    assert.equal(flushRes.pending, 0);
    assert.equal(deliveredIngests.length, 2, 'Primary ingest + 2nd event replay');
    assert.equal(deliveredIngests[0].event.clientEventId, dupEnq.record.payload.events[0].clientEventId);
    assert.equal(deliveredIngests[1].event.clientEventId, dupEnq.record.payload.events[1].clientEventId);
    assert.equal(listOutboxItems({ stateDir }).pending.length, 0);

    // 6. 409 error quarantines item into conflicts/ without deleting it
    const conflictPush = await pushOrEnqueueDeviceSnapshot(
        {
            deviceId,
            email: 'outbox-user@example.test',
            profileSpec: v2Spec,
            storageState: strongGood
        },
        { stateDir, vaultClient: mockClient }
    );
    assert.equal(conflictPush.ok, false);
    assert.equal(conflictPush.conflict, true);
    assert.equal(conflictPush.code, 'vault_identity_drift');
    assert.ok(conflictPush.conflictFile && fs.existsSync(conflictPush.conflictFile));
    assert.equal(path.dirname(conflictPush.conflictFile), resolveOutboxConflictsDir(stateDir));
    assert.equal(fs.statSync(conflictPush.conflictFile).mode & 0o777, 0o600);

    const listedAfterConflict = listOutboxItems({ stateDir });
    assert.equal(listedAfterConflict.pending.length, 0);
    assert.equal(listedAfterConflict.conflicts.length, 1);
    assert.equal(listedAfterConflict.conflicts[0].conflictCode, 'vault_identity_drift');

    // Subsequent flush preserves quarantined conflict without deleting it
    const flushAfterConflict = await flushVaultOutbox({ stateDir, vaultClient: mockClient });
    assert.equal(flushAfterConflict.conflicts, 1);
    assert.equal(fs.existsSync(conflictPush.conflictFile), true);
});

// ---------------------------------------------------------------------------
// 3. Acceptance Criterion (e) unit/mock: resource-lock.mjs Vault & File Backends
// ---------------------------------------------------------------------------
test('Criterion (e) client-side: resource-lock.mjs exercises injectable vaultClient (acquire/heartbeat/409-wait/release) and file backend fallback', async () => {
    const subLockDir = makeTempSubdir('reslock-file-');
    const customEnv = { ...process.env, CAMOUFOX_LOCK_BACKEND: 'file', CAMOUFOX_LOCK_DIR: subLockDir };
    assert.equal(resolveLockDir(customEnv), path.resolve(subLockDir));
    assert.equal(resolveLockBackend({ env: customEnv }), 'file');

    // 1. File backend: multi-key acquire, contention, rollback on partial conflict, release
    const fileHandlesA = await acquireResources(
        [lockKeys.tunnel('SN_FILE_1'), lockKeys.exitIp('198.51.100.11')],
        { env: customEnv, ttlMs: 30_000, waitMs: 0 }
    );
    assert.equal(fileHandlesA.length, 2);
    assert.equal(fileHandlesA[0].backend, 'file');
    assert.equal(path.dirname(fileHandlesA[0].path), path.resolve(subLockDir));

    // Contending acquire on [free-key, held-key] must return null AND roll back free-key
    const fileContend = await acquireResources(
        [lockKeys.exitIp('198.51.100.99'), lockKeys.tunnel('SN_FILE_1')],
        { env: customEnv, ttlMs: 30_000, waitMs: 0 }
    );
    assert.equal(fileContend, null);

    // Verify free-key was rolled back and can be acquired immediately
    const freeKeyHandle = await acquireResource(lockKeys.exitIp('198.51.100.99'), {
        env: customEnv,
        ttlMs: 30_000,
        waitMs: 0
    });
    assert.ok(freeKeyHandle, 'Rolled-back file lock key must be immediately acquirable');
    await releaseResources([freeKeyHandle]);
    await releaseResources(fileHandlesA);

    const fileReacquire = await acquireResource(lockKeys.tunnel('SN_FILE_1'), {
        env: customEnv,
        ttlMs: 30_000,
        waitMs: 0
    });
    assert.ok(fileReacquire);
    await fileReacquire.release();

    // 2. Vault backend with injectable vaultClient: acquire, heartbeat, 409 wait-retry, release
    const heldMap = new Map();
    let fencingSeq = 0;
    let heartbeatCalls = 0;
    let releaseCalls = 0;

    const fakeVaultClient = {
        acquireResourceLeases: async ({ keys, ttlSec }) => {
            for (const k of keys) {
                if (heldMap.has(k)) {
                    throw Object.assign(new Error(`conflict on ${k}`), {
                        status: 409,
                        code: 'vault_resource_lease_conflict',
                        conflictKey: k
                    });
                }
            }
            const leases = keys.map((k) => {
                fencingSeq += 1;
                const entry = {
                    resourceKey: k,
                    leaseToken: `lt_${k}_${fencingSeq}`,
                    fencingToken: fencingSeq,
                    expiresAt: new Date(Date.now() + ttlSec * 1000).toISOString(),
                    holderMachineId: 'mock-host'
                };
                heldMap.set(k, entry);
                return entry;
            });
            return { ok: true, leases };
        },
        heartbeatResourceLeases: async ({ leases }) => {
            heartbeatCalls += 1;
            return { ok: true, leases };
        },
        releaseResourceLeases: async ({ leases }) => {
            releaseCalls += 1;
            for (const l of leases) {
                const cur = heldMap.get(l.resourceKey);
                if (cur && cur.leaseToken === l.leaseToken) {
                    heldMap.delete(l.resourceKey);
                }
            }
            return { ok: true, released: leases.length };
        }
    };

    assert.equal(resolveLockBackend({ vaultClient: fakeVaultClient }), 'vault');

    const vaultHandlesA = await acquireResources(
        [lockKeys.tunnel('SN_V1'), lockKeys.exitIp('203.0.113.5')],
        { vaultClient: fakeVaultClient, ttlMs: 10_000, heartbeatMs: 60 }
    );
    assert.equal(vaultHandlesA.length, 2);
    assert.equal(vaultHandlesA[0].backend, 'vault');

    // Immediate waitMs=0 contention returns null
    const immediateConflict = await acquireResource(lockKeys.tunnel('SN_V1'), {
        vaultClient: fakeVaultClient,
        waitMs: 0
    });
    assert.equal(immediateConflict, null);

    // Wait for at least one heartbeat tick
    await new Promise((r) => setTimeout(r, 140));
    assert.ok(heartbeatCalls >= 1, `Expected >= 1 resource heartbeat call, got ${heartbeatCalls}`);

    // Contending waiter with waitMs=1500 succeeds after holder A releases at 120ms
    const releaseTimer = setTimeout(() => {
        void releaseResources(vaultHandlesA);
    }, 120);
    const vaultHandleB = await acquireResource(lockKeys.tunnel('SN_V1'), {
        vaultClient: fakeVaultClient,
        waitMs: 1500,
        heartbeatMs: 500
    });
    clearTimeout(releaseTimer);
    assert.ok(vaultHandleB, 'Contending vault lock waiter must succeed after holder releases');
    assert.ok(vaultHandleB.fencingToken > vaultHandlesA[0].fencingToken);
    assert.equal(releaseCalls, 1, 'releaseResources must batch releaseResourceLeases');
    await vaultHandleB.release();
    assert.equal(heldMap.size, 0);
});

// ---------------------------------------------------------------------------
// 4. Acceptance Criterion (g): withVaultAccountSession, syncReusedProfileGeoMetadata
//    Immutability & server.mjs Line A Guardrails
// ---------------------------------------------------------------------------
test('Criterion (g): vault-session lifecycle & revocation, account-profile V2 freeze, and server.mjs Line A guardrails', async () => {
    const subDir = makeTempSubdir('session-linea-');
    const stateDir = path.join(subDir, 'vault-state');
    const profilesDir = path.join(subDir, 'profiles');
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });

    const email = 'session-parity@example.test';
    const deviceId = profileIdForAccount(email);
    const v2Spec = buildProfileSpecV2(makeSampleV1ProfileSpec({ id: deviceId, title: deviceId }));
    const initialState = makeGoogleStorageState(10, 'SESS_INIT_');
    const updatedState = makeGoogleStorageState(14, 'SESS_AFTER_');

    // --- 4a. withVaultAccountSession full happy path ---
    const callOrder = [];
    let pushedPayload = null;
    const happyClient = {
        machineId: 'test-machine-a',
        getAccount: async () => {
            callOrder.push('getAccount');
            return { id: 'acc-sess-1', email, primary_device_id: deviceId };
        },
        acquireLease: async () => {
            callOrder.push('acquireLease');
            return {
                accountId: 'acc-sess-1',
                deviceId,
                leaseToken: 'lt_sess_1',
                fencingToken: 1,
                expiresAt: new Date(Date.now() + 60_000).toISOString()
            };
        },
        pullDeviceBundle: async () => {
            callOrder.push('pullDeviceBundle');
            return {
                notModified: false,
                revision: 2,
                etag: '"acct:2"',
                profileSpec: v2Spec,
                specSha256: sha256Hex(canonicalJsonStringify(v2Spec)),
                identitySha256: v2Spec.hashes.identitySha256,
                specSchemaVersion: 2,
                camoufoxVersion: '146.0.1-beta.24',
                storageState: initialState,
                snapshotSha256: sha256Hex(JSON.stringify(initialState)),
                goodStorageState: initialState,
                goodSnapshotSha256: sha256Hex(JSON.stringify(initialState))
            };
        },
        heartbeatLease: async () => ({ expiresAt: new Date(Date.now() + 60_000).toISOString() }),
        pushDeviceBundle: async (devId, body) => {
            callOrder.push('pushDeviceBundle');
            pushedPayload = { devId, body };
            return {
                ok: true,
                revision: 3,
                etag: '"acct:3"',
                identitySha256: body.identitySha256,
                specSchemaVersion: 2,
                camoufoxVersion: body.camoufoxVersion
            };
        },
        releaseLease: async () => {
            callOrder.push('releaseLease');
            return { ok: true };
        }
    };

    const sessionRes = await withVaultAccountSession(
        {
            email,
            actor: 'unit-test',
            stateDir,
            profilesDir,
            vaultClient: happyClient,
            heartbeatMs: 5000,
            log: () => {}
        },
        async (ctx) => {
            callOrder.push('callback');
            assert.equal(ctx.serverMode, true);
            assert.equal(ctx.deviceId, deviceId);
            assert.equal(ctx.expectedIdentitySha256, v2Spec.hashes.identitySha256);
            assert.equal(ctx.lease.fencingToken, 1);
            assert.equal(fs.existsSync(path.join(ctx.profileDir, 'profile.json')), true);
            // Simulate browser updating cookies (without mutating immutable profile identity)
            fs.writeFileSync(path.join(ctx.profileDir, 'storage-state.json'), JSON.stringify(updatedState));
            fs.writeFileSync(path.join(ctx.profileDir, 'storage-state.good.json'), JSON.stringify(updatedState));
            return 'SESSION_OK';
        }
    );
    assert.equal(sessionRes, 'SESSION_OK');
    assert.deepEqual(callOrder, [
        'getAccount',
        'acquireLease',
        'pullDeviceBundle',
        'callback',
        'pushDeviceBundle',
        'releaseLease'
    ]);
    assert.equal(pushedPayload.devId, deviceId);
    assert.equal(pushedPayload.body.identitySha256, v2Spec.hashes.identitySha256);
    assert.equal(pushedPayload.body.fencingToken, 1);
    assert.equal(pushedPayload.body.storageState.cookies.length, 14);

    // --- 4b. Post-run identity drift inside callback rejects with 409 vault_identity_drift & still releases lease ---
    let driftReleased = false;
    let driftPushed = false;
    const driftClient = {
        ...happyClient,
        pushDeviceBundle: async () => { driftPushed = true; return { ok: true }; },
        releaseLease: async () => { driftReleased = true; return { ok: true }; }
    };
    await assert.rejects(
        () => withVaultAccountSession(
            {
                email,
                stateDir,
                profilesDir,
                vaultClient: driftClient,
                heartbeatMs: 5000,
                log: () => {}
            },
            async (ctx) => {
                const pPath = path.join(ctx.profileDir, 'profile.json');
                const spec = JSON.parse(fs.readFileSync(pPath, 'utf8'));
                spec.immutable.timezoneId = 'Europe/Berlin';
                fs.writeFileSync(pPath, JSON.stringify(spec, null, 2));
                return 'done';
            }
        ),
        (err) => err?.status === 409 && err?.code === 'vault_identity_drift'
    );
    assert.equal(driftPushed, false, 'Drifted profile must NOT be uploaded');
    assert.equal(driftReleased, true, 'Lease must still be released after drift error');

    // --- 4c. Heartbeat 409 triggers onLeaseRevoked and skips upload ---
    let revokedCallbackErr = null;
    let revokedPushCount = 0;
    const revokingClient = {
        ...happyClient,
        heartbeatLease: async () => {
            throw Object.assign(new Error('lease stolen'), { status: 409, code: 'vault_lease_revoked' });
        },
        pushDeviceBundle: async () => { revokedPushCount += 1; return { ok: true }; },
        releaseLease: async () => ({ ok: true })
    };
    await withVaultAccountSession(
        {
            email,
            stateDir,
            profilesDir,
            vaultClient: revokingClient,
            heartbeatMs: 50,
            log: () => {},
            onLeaseRevoked: (err) => { revokedCallbackErr = err; }
        },
        async () => {
            await new Promise((r) => setTimeout(r, 150));
            return 'ok';
        }
    );
    assert.ok(revokedCallbackErr, 'onLeaseRevoked must fire on 409 heartbeat');
    assert.equal(revokedCallbackErr.code, 'vault_lease_revoked');
    assert.equal(revokedPushCount, 0, 'Revoked session must NOT push snapshot in finally');

    // --- 4d. CAMOUFOX_VAULT_LEASE_GUARD_FILE skips remote double-leasing ---
    let guardedAcquireCount = 0;
    const guardedClient = {
        ...happyClient,
        acquireLease: async () => { guardedAcquireCount += 1; return {}; }
    };
    const prevGuardEnv = process.env.CAMOUFOX_VAULT_LEASE_GUARD_FILE;
    process.env.CAMOUFOX_VAULT_LEASE_GUARD_FILE = path.join(subDir, 'external-guard.json');
    try {
        await withVaultAccountSession(
            {
                email,
                stateDir,
                profilesDir,
                vaultClient: guardedClient,
                skipLeaseIfGuarded: true,
                log: () => {}
            },
            async (ctx) => {
                assert.equal(ctx.serverMode, false);
                assert.equal(ctx.lease, null);
                assert.equal(ctx.vaultClient, null);
            }
        );
        assert.equal(guardedAcquireCount, 0, 'Externally guarded session must NOT call acquireLease');
    } finally {
        if (prevGuardEnv === undefined) delete process.env.CAMOUFOX_VAULT_LEASE_GUARD_FILE;
        else process.env.CAMOUFOX_VAULT_LEASE_GUARD_FILE = prevGuardEnv;
    }

    // --- 4e. account-profile.mjs syncReusedProfileGeoMetadata refuses to overwrite frozen V2 ---
    const frozenId = 'acct-frozen0001';
    const frozenDir = path.join(profilesDir, frozenId);
    fs.mkdirSync(frozenDir, { recursive: true, mode: 0o700 });
    const frozenSpec = buildProfileSpecV2(makeSampleV1ProfileSpec({
        id: frozenId,
        resolvedTimezoneId: 'America/New_York',
        resolvedLocale: 'en-US',
        country: 'US'
    }));
    fs.writeFileSync(path.join(frozenDir, 'profile.json'), JSON.stringify(frozenSpec, null, 2));

    const blockedSync = await syncReusedProfileGeoMetadata(frozenId, {
        profilesDir,
        timezoneId: 'Asia/Tokyo',
        locale: ['ja-JP', 'ja'],
        country: 'JP'
    });
    assert.equal(blockedSync.updated, false);
    assert.equal(blockedSync.frozen, true);
    const diskStillFrozen = JSON.parse(fs.readFileSync(path.join(frozenDir, 'profile.json'), 'utf8'));
    assert.equal(diskStillFrozen.resolvedTimezoneId, 'America/New_York');
    assert.equal(diskStillFrozen.immutable.timezoneId, 'America/New_York');

    const migratedSync = await syncReusedProfileGeoMetadata(frozenId, {
        profilesDir,
        timezoneId: 'Asia/Tokyo',
        locale: ['ja-JP', 'ja'],
        country: 'JP',
        allowIdentityMigration: true
    });
    assert.equal(migratedSync.updated, true);
    const diskAfterMigrate = JSON.parse(fs.readFileSync(path.join(frozenDir, 'profile.json'), 'utf8'));
    assert.equal(diskAfterMigrate.timezoneId, 'Asia/Tokyo');
    assert.equal(diskAfterMigrate.country, 'JP');

    // --- 4f. server.mjs Line A guardrails ---
    // (1) Prefs: bounceTrackingProtection=0 & purge_trackers=false
    const preset = serverHooks.findPreset('win-dell-xps16-9640-rtx4070-32g');
    assert.ok(preset, 'Expected valid Windows preset from serverHooks.findPreset');
    const lineAProfile = {
        id: 'line-a-test-prof',
        name: 'Line A Prefs Check',
        presetId: preset.presetId,
        country: 'US',
        timezone: 'America/New_York',
        languages: ['en-US', 'en']
    };
    const geoLocale = serverHooks.resolveProfileGeoAndLocale(lineAProfile, preset, null, { allowUnverifiedProxyGeo: true });
    const bundle = await serverHooks.buildCamoufoxLaunchBundle({
        profile: lineAProfile,
        preset,
        geoLocale,
        proxy: null,
        relay: null,
        profileDir: path.join(isolatedProfilesDir, 'line-a-test-prof'),
        executablePath: '/nonexistent/firefox',
        browserMajor: '159',
        browserKind: 'firefox',
        headless: true
    });
    assert.equal(bundle.firefoxUserPrefs['privacy.bounceTrackingProtection.mode'], 0);
    assert.equal(bundle.firefoxUserPrefs['privacy.purge_trackers.enabled'], false);

    // (2) launchLocalBrowserWindowImpl blocks `acct-*` and `vaultManaged: true` with 409
    await assert.rejects(
        () => serverHooks.launchLocalBrowserWindowImpl(
            { id: 'acct-blocked001', name: 'Blocked Acct' },
            preset,
            null,
            isolatedProfilesDir
        ),
        (err) => err?.status === 409 && err?.code === 'vault_managed_profile_blocked'
    );
    await assert.rejects(
        () => serverHooks.launchLocalBrowserWindowImpl(
            { id: 'custom-vault-prof', name: 'Blocked VaultManaged', vaultManaged: true },
            preset,
            null,
            isolatedProfilesDir
        ),
        (err) => err?.status === 409 && err?.code === 'vault_managed_profile_blocked'
    );
    const diskManagedDir = path.join(isolatedProfilesDir, 'disk-managed-prof');
    fs.mkdirSync(diskManagedDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(diskManagedDir, 'profile.json'), JSON.stringify({ id: 'disk-managed-prof', vaultManaged: true }));
    await assert.rejects(
        () => serverHooks.launchLocalBrowserWindowImpl(
            { id: 'disk-managed-prof', name: 'Disk Managed' },
            preset,
            null,
            isolatedProfilesDir
        ),
        (err) => err?.status === 409 && err?.code === 'vault_managed_profile_blocked'
    );

    // (3) syncDiskProfileMetadata skips overwriting immutable V2 profile.json on save_profile update
    const immId = 'imm-linea-prof-1';
    const immDir = path.join(isolatedStorageDir, immId);
    fs.mkdirSync(immDir, { recursive: true, mode: 0o700 });
    const initialImmDisk = buildProfileSpecV2(makeSampleV1ProfileSpec({
        id: immId,
        os: 'windows',
        presetId: preset.presetId,
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'America/New_York'
    }));
    fs.writeFileSync(path.join(immDir, 'profile.json'), JSON.stringify(initialImmDisk, null, 2));

    const state = serverHooks.loadState();
    state.profiles.push({
        id: immId,
        serial_number: 999,
        name: 'Immutable Disk Test',
        presetId: preset.presetId,
        os: 'windows',
        country: 'US',
        timezone: 'America/New_York',
        languages: ['en-US', 'en']
    });
    serverHooks.saveState(state);

    // Trigger profile update via handleRpc('save_profile', ...) attempting to change country/timezone/locale
    await serverHooks.handleRpc('save_profile', {
        id: immId,
        name: 'Immutable Disk Test Updated',
        presetId: 'mac-mbp14-m3-pro-12c-18g',
        country: 'JP',
        timezone: 'Asia/Tokyo',
        languages: ['ja-JP', 'ja']
    });
    const immDiskAfterRpc = JSON.parse(fs.readFileSync(path.join(immDir, 'profile.json'), 'utf8'));
    assert.equal(immDiskAfterRpc.os, 'windows', 'syncDiskProfileMetadata must NOT overwrite immutable os');
    assert.equal(immDiskAfterRpc.presetId, preset.presetId, 'syncDiskProfileMetadata must NOT overwrite immutable presetId');
    assert.equal(immDiskAfterRpc.resolvedTimezoneId, 'America/New_York', 'syncDiskProfileMetadata must NOT overwrite immutable timezone');
    assert.equal(immDiskAfterRpc.immutable.timezoneId, 'America/New_York');
});

// ---------------------------------------------------------------------------
// 5. Acceptance Criterion (h): Migration Dry-Run Smoke
// ---------------------------------------------------------------------------
test('Criterion (h): ops/scripts/migrate-to-server.mjs --dry-run reports identitySha256 and flags missing presetId/profile.json without writing', () => {
    const subDir = makeTempSubdir('migrate-dryrun-');
    const stateDir = path.join(subDir, 'farm-state');
    const profilesDir = path.join(subDir, 'profiles');
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });

    const completeEmail = 'complete-v1@example.test';
    const noPresetEmail = 'legacy-nopreset@example.test';
    const noProfileEmail = 'legacy-noprofile@example.test';
    const completeId = profileIdForAccount(completeEmail);
    const noPresetId = profileIdForAccount(noPresetEmail);
    const noProfileId = profileIdForAccount(noProfileEmail);

    const synthSecretPwd = 'SynthMigPass!998877';
    const synthSecretTotp = 'JBSWY3DPEHPK3PXP';

    fs.writeFileSync(
        path.join(stateDir, 'accounts-2fa.jsonl'),
        [
            JSON.stringify({ email: completeEmail, password: synthSecretPwd, totpSecret: synthSecretTotp }),
            JSON.stringify({ email: noPresetEmail, password: synthSecretPwd }),
            JSON.stringify({ email: noProfileEmail, password: synthSecretPwd })
        ].join('\n') + '\n'
    );
    fs.writeFileSync(
        path.join(stateDir, 'accounts-qr.jsonl'),
        [
            JSON.stringify({ email: completeEmail, stage: 'ready', event: 'final', gmailOk: true, exit: 'SN10', ts: '2026-12-16T01:00:00Z' }),
            JSON.stringify({ email: noPresetEmail, stage: 'ready', event: 'final', exit: 'SN11', ts: '2026-12-16T02:00:00Z' }),
            JSON.stringify({ email: noProfileEmail, stage: 'ready', event: 'final', exit: 'SN12', ts: '2026-12-16T03:00:00Z' })
        ].join('\n') + '\n'
    );

    // Account 1: Complete V1 profile with presetId + good cookies
    const completeDir = path.join(profilesDir, completeId);
    fs.mkdirSync(completeDir, { recursive: true });
    const completeSpec = makeSampleV1ProfileSpec({ id: completeId, title: completeId });
    fs.writeFileSync(path.join(completeDir, 'profile.json'), JSON.stringify(completeSpec, null, 2));
    fs.writeFileSync(path.join(completeDir, 'storage-state.json'), JSON.stringify(makeGoogleStorageState(10)));
    fs.writeFileSync(path.join(completeDir, 'storage-state.good.json'), JSON.stringify(makeGoogleStorageState(12)));

    // Account 2: Legacy profile.json missing presetId
    const noPresetDir = path.join(profilesDir, noPresetId);
    fs.mkdirSync(noPresetDir, { recursive: true });
    fs.writeFileSync(
        path.join(noPresetDir, 'profile.json'),
        JSON.stringify({ id: noPresetId, title: noPresetId, os: 'windows', resolvedLocale: 'en-US', resolvedTimezoneId: 'America/New_York' })
    );
    fs.writeFileSync(path.join(noPresetDir, 'storage-state.json'), JSON.stringify(makeGoogleStorageState(6)));

    // Account 3: Legacy profile dir missing profile.json completely (only storage-state.json)
    const noProfileDir = path.join(profilesDir, noProfileId);
    fs.mkdirSync(noProfileDir, { recursive: true });
    fs.writeFileSync(path.join(noProfileDir, 'storage-state.json'), JSON.stringify(makeGoogleStorageState(6)));

    const snapshotDirTree = (root) => {
        const entries = [];
        const walk = (d) => {
            for (const ent of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
                const full = path.join(d, ent.name);
                const rel = path.relative(root, full);
                if (ent.isDirectory()) {
                    entries.push(`D:${rel}`);
                    walk(full);
                } else {
                    const st = fs.statSync(full);
                    entries.push(`F:${rel}:${st.size}:${Math.trunc(st.mtimeMs)}`);
                }
            }
        };
        walk(root);
        return entries;
    };
    const beforeTree = snapshotDirTree(subDir);

    const run = spawnSync(
        process.execPath,
        [
            path.join(REPO_ROOT, 'ops', 'scripts', 'migrate-to-server.mjs'),
            '--dry-run',
            '--json',
            '--state-dir',
            stateDir,
            '--profiles-dir',
            profilesDir
        ],
        {
            cwd: REPO_ROOT,
            encoding: 'utf8',
            timeout: 30_000
        }
    );

    assert.equal(run.status, 0, `migrate-to-server --dry-run failed: stderr=${run.stderr}`);
    assert.equal(run.stdout.includes(synthSecretPwd), false, 'Dry-run stdout must never leak passwords');
    assert.equal(run.stdout.includes(synthSecretTotp), false, 'Dry-run stdout must never leak TOTP secrets');

    const parsed = JSON.parse(run.stdout);
    assert.equal(parsed.summary.totalAccounts, 3);
    assert.equal(parsed.summary.missingPresetIdCount, 1);
    assert.equal(parsed.summary.missingProfileJsonCount, 1);
    assert.equal(parsed.summary.legacyProfileGaps.length, 2);

    const acctComplete = parsed.accounts.find((a) => a.email === completeEmail);
    const acctNoPreset = parsed.accounts.find((a) => a.email === noPresetEmail);
    const acctNoProfile = parsed.accounts.find((a) => a.email === noProfileEmail);

    assert.ok(acctComplete && /^[0-9a-f]{64}$/.test(acctComplete.identitySha256));
    assert.equal(acctComplete.missingPresetId, false);
    assert.equal(acctComplete.missingProfileJson, false);

    assert.ok(acctNoPreset);
    assert.equal(acctNoPreset.missingPresetId, true);
    assert.equal(acctNoPreset.missingProfileJson, false);

    assert.ok(acctNoProfile);
    assert.equal(acctNoProfile.missingProfileJson, true);
    assert.equal(acctNoProfile.identitySha256, null);

    // Verify ZERO mutations to stateDir or profilesDir
    assert.deepEqual(snapshotDirTree(subDir), beforeTree, 'Dry-run must not write or mutate any file');
});

// ---------------------------------------------------------------------------
// 6. Acceptance Criteria (a), (b), (c), (d), (e) against REAL PostgreSQL 16
//    + Cloud Gateway HTTP + Account Vault Store & Client
// ---------------------------------------------------------------------------
test('Criteria (a)+(b)+(c)+(d)+(e) Real PostgreSQL 16 + Gateway E2E: good-state guard, identity drift, idempotency, fencing anti-split-brain, and atomic resource leases', async (t) => {
    const pgCtx = await acquireEphemeralPgContext();
    if (!pgCtx) {
        t.skip('No ACCOUNT_VAULT_TEST_PG_URL or Linux Docker PG 16 image available');
        return;
    }

    const e2eDir = makeTempSubdir('pg-e2e-');
    const blobDir = path.join(e2eDir, 'blobs');
    const keyFile = path.join(e2eDir, 'kek-ring.json');
    const gwDbPath = path.join(e2eDir, 'gateway.sqlite');
    const gwCredsPath = path.join(e2eDir, 'gateway-owner.json');
    const stateA = path.join(e2eDir, 'state-a');
    const stateB = path.join(e2eDir, 'state-b');
    for (const d of [blobDir, stateA, stateB]) {
        fs.mkdirSync(d, { recursive: true, mode: 0o700 });
    }

    writeKekRingFile(keyFile, {
        activeVersion: 1,
        keys: { 1: crypto.randomBytes(32).toString('hex') }
    });
    const kekRing = loadKekRing(keyFile);
    const db = createVaultPgPool({ pgUrl: pgCtx.pgUrl, max: 6 });
    let gateway = null;

    try {
        const blobStore = createAccountVaultBlobStore({ blobDir });
        const vaultStore = createAccountVaultStore({ db, kekRing, blobStore });

        // Run migrations twice to verify 002-device-identity-and-resource-leases.sql idempotency
        await vaultStore.runMigrations();
        await vaultStore.runMigrations();

        const { rows: schemaCols } = await db.query(
            `SELECT column_name FROM information_schema.columns
             WHERE table_schema = 'vault' AND table_name = 'devices'
               AND column_name IN ('identity_sha256', 'spec_schema_version')`
        );
        assert.equal(schemaCols.length, 2, 'vault.devices must have identity_sha256 and spec_schema_version');

        const { rows: resLeaseTbl } = await db.query(
            `SELECT to_regclass('vault.resource_leases') AS tbl`
        );
        assert.equal(resLeaseTbl[0]?.tbl, 'vault.resource_leases');

        gateway = createCloudGateway({
            dbPath: gwDbPath,
            credentialsFile: gwCredsPath,
            useTls: false,
            disableDirectEgress: true,
            streamManager: createNoopStreamManager(),
            accountVaultStore: vaultStore,
            backendRpc: async () => ({ ok: true })
        });
        await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
        const gwBase = `http://127.0.0.1:${gateway.server.address().port}`;

        const savedCreds = JSON.parse(fs.readFileSync(gwCredsPath, 'utf8'));
        const loginRes = await fetch(`${gwBase}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: savedCreds.username, password: savedCreds.password })
        });
        assert.equal(loginRes.status, 200);
        const adminCookie = loginRes.headers.get('set-cookie').split(';')[0];

        const makeToken = async (machineId) => {
            const res = await fetch(`${gwBase}/api/v1/admin/machine-tokens`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Cookie: adminCookie },
                body: JSON.stringify({
                    name: `${machineId}-tok`,
                    machineId,
                    scopes: [
                        'accounts:read',
                        'accounts:write',
                        'credentials:write',
                        'credentials:reveal',
                        'leases:acquire',
                        'devices:pull',
                        'devices:push'
                    ]
                })
            });
            assert.equal(res.status, 201);
            return (await res.json()).token;
        };

        const tokA = await makeToken('machine-a-parity');
        const tokB = await makeToken('machine-b-parity');

        saveVaultClientConfig(stateA, { mode: 'server', serverUrl: gwBase, machineId: 'machine-a-parity', machineToken: tokA });
        saveVaultClientConfig(stateB, { mode: 'server', serverUrl: gwBase, machineId: 'machine-b-parity', machineToken: tokB });
        const clientA = createAccountVaultClient({ stateDir: stateA });
        const clientB = createAccountVaultClient({ stateDir: stateB });

        // ------------------------------------------------------------------
        // (c) Duplicate Sync Idempotency (ingestAccount & pushDeviceBundle)
        // ------------------------------------------------------------------
        const email = 'pg-parity@example.test';
        const deviceId = profileIdForAccount(email);
        const ingestBody = {
            email,
            acctId: deviceId,
            credentials: {
                password: 'SynthPgPass!112233',
                totpSecret: 'JBSWY3DPEHPK3PXP',
                via: 'parity-e2e'
            },
            oauthToken: {
                refreshToken: '1//0gSynthPgRt001',
                accessToken: 'ya29.SynthPgAt001',
                eligibility: 'ready',
                projectId: 'proj-parity'
            },
            accountPatch: { stage: 'ready', gmailOk: true, exitSn: 'SN01', exitIp: '198.51.100.1' },
            event: {
                clientEventId: 'evt-idemp-fixed-001',
                eventType: 'signup-complete',
                stage: 'ready',
                payload: { ok: true }
            }
        };

        const ing1 = await clientA.ingestAccount(ingestBody);
        const ing2 = await clientA.ingestAccount(ingestBody);
        assert.equal(ing1.ok, true);
        assert.equal(ing2.ok, true);
        assert.equal(ing2.accountId, ing1.accountId);

        const { rows: evCount } = await db.query(
            `SELECT COUNT(*)::int AS cnt FROM vault.account_events WHERE client_event_id = 'evt-idemp-fixed-001'`
        );
        assert.equal(evCount[0].cnt, 1, 'Duplicate clientEventId must not insert duplicate account_events');

        const { rows: credRows } = await db.query(
            `SELECT cred_type, COUNT(*)::int AS cnt, MAX(version)::int AS max_ver
             FROM vault.account_credentials
             WHERE account_id = $1::uuid
             GROUP BY cred_type`,
            [ing1.accountId]
        );
        for (const r of credRows) {
            assert.equal(r.cnt, 1, `Duplicate credential ${r.cred_type} must not create extra rows`);
            assert.equal(r.max_ver, 1, `Duplicate credential ${r.cred_type} must not bump version`);
        }

        const { rows: oauthRows } = await db.query(
            `SELECT COUNT(*)::int AS cnt, MAX(version)::int AS max_ver
             FROM vault.account_oauth_tokens
             WHERE account_id = $1::uuid`,
            [ing1.accountId]
        );
        assert.equal(oauthRows[0].cnt, 1, 'Duplicate OAuth token must not create extra rows');
        assert.equal(oauthRows[0].max_ver, 1, 'Duplicate OAuth token must not bump version');

        // Push initial V2 device bundle with 15 login cookies
        const v2Spec = buildProfileSpecV2(makeSampleV1ProfileSpec({ id: deviceId, title: deviceId }));
        const good15 = makeGoogleStorageState(15, 'PG_GOOD_');

        const push1 = await clientA.pushDeviceBundle(deviceId, {
            accountIdOrEmail: email,
            profileSpec: v2Spec,
            identitySha256: v2Spec.hashes.identitySha256,
            camoufoxVersion: '146.0.1-beta.24',
            storageState: good15,
            goodStorageState: good15,
            storageMode: 'snapshot'
        });
        assert.equal(push1.ok, true);
        assert.equal(push1.goodPromoted, true);
        assert.equal(push1.goodCookieCount, 15);
        assert.equal(push1.identitySha256, v2Spec.hashes.identitySha256);
        assert.equal(push1.specSchemaVersion, 2);

        // Repeat identical pushDeviceBundle -> deduplicated, revision unchanged, no new snapshot rows
        const pushDup = await clientA.pushDeviceBundle(deviceId, {
            accountIdOrEmail: email,
            profileSpec: v2Spec,
            identitySha256: v2Spec.hashes.identitySha256,
            camoufoxVersion: '146.0.1-beta.24',
            storageState: good15,
            goodStorageState: good15,
            storageMode: 'snapshot'
        });
        assert.equal(pushDup.ok, true);
        assert.equal(pushDup.deduplicated, true);
        assert.equal(pushDup.revision, push1.revision);

        const { rows: snapCountAfterDup } = await db.query(
            `SELECT COUNT(*)::int AS cnt FROM vault.device_snapshots WHERE device_id = $1`,
            [deviceId]
        );
        assert.equal(snapCountAfterDup[0].cnt, 1, 'Identical pushDeviceBundle must not create duplicate snapshot rows');

        // Pull verifies identitySha256, specSchemaVersion, camoufoxVersion
        const pulled1 = await clientA.pullDeviceBundle(deviceId, { accountIdOrEmail: email });
        assert.equal(pulled1.identitySha256, v2Spec.hashes.identitySha256);
        assert.equal(pulled1.specSchemaVersion, 2);
        assert.equal(pulled1.camoufoxVersion, '146.0.1-beta.24');

        // ------------------------------------------------------------------
        // (a) Store Good-State Downgrade Protection
        // ------------------------------------------------------------------
        // Empty-cookie upload preserves good_snapshot_id & returns preservedGoodSnapshot: true
        const emptyPush = await clientA.pushDeviceBundle(deviceId, {
            accountIdOrEmail: email,
            storageState: { cookies: [], origins: [] }
        });
        assert.equal(emptyPush.ok, true);
        assert.equal(emptyPush.preservedGoodSnapshot, true);
        assert.equal(emptyPush.goodCookieCount, 15);
        assert.equal(emptyPush.loginCookieCount, 0);

        // With rejectOnGoodDowngrade: true -> rejected 409 vault_good_state_downgrade
        await assert.rejects(
            () => clientA.pushDeviceBundle(deviceId, {
                accountIdOrEmail: email,
                storageState: makeGoogleStorageState(1, 'WEAK_'),
                rejectOnGoodDowngrade: true
            }),
            (err) => {
                assert.equal(err?.status, 409);
                assert.equal(err?.code, 'vault_good_state_downgrade');
                assert.equal(err?.existingGoodCookieCount, 15);
                assert.equal(err?.incomingCookieCount, 1);
                return true;
            }
        );

        // ------------------------------------------------------------------
        // (b) Store Identity Drift Rejection & Explicit Migration
        // ------------------------------------------------------------------
        const driftedV2 = buildProfileSpecV2(makeSampleV1ProfileSpec({
            id: deviceId,
            title: deviceId,
            resolvedTimezoneId: 'Europe/London',
            resolvedLocale: 'en-GB'
        }));
        await assert.rejects(
            () => clientA.pushDeviceBundle(deviceId, {
                accountIdOrEmail: email,
                profileSpec: driftedV2,
                identitySha256: driftedV2.hashes.identitySha256
            }),
            (err) => {
                assert.equal(err?.status, 409);
                assert.equal(err?.code, 'vault_identity_drift');
                assert.equal(err?.expectedIdentitySha256, v2Spec.hashes.identitySha256);
                assert.equal(err?.incomingIdentitySha256, driftedV2.hashes.identitySha256);
                return true;
            }
        );

        // Explicit allowIdentityMigration: true succeeds and updates identity_sha256
        const migratedPush = await clientA.pushDeviceBundle(deviceId, {
            accountIdOrEmail: email,
            profileSpec: driftedV2,
            identitySha256: driftedV2.hashes.identitySha256,
            allowIdentityMigration: true
        });
        assert.equal(migratedPush.ok, true);
        assert.equal(migratedPush.identitySha256, driftedV2.hashes.identitySha256);

        // ------------------------------------------------------------------
        // (d) Fencing Token Anti-Split-Brain
        // ------------------------------------------------------------------
        const leaseA = await clientA.acquireLease({
            accountIdOrEmail: email,
            deviceId,
            ttlSec: 1,
            hostname: 'host-a',
            pid: 1001
        });
        assert.equal(leaseA.fencingToken, 1);

        // Wait for Machine A's lease to expire
        await new Promise((r) => setTimeout(r, 1500));

        // Machine B acquires lease -> fencingToken = 2 and uploads a new snapshot
        const leaseB = await clientB.acquireLease({
            accountIdOrEmail: email,
            deviceId,
            ttlSec: 30,
            hostname: 'host-b',
            pid: 2002
        });
        assert.equal(leaseB.fencingToken, 2);

        const stateFromB = makeGoogleStorageState(15, 'MACHINE_B_WIN_');
        const pushB = await clientB.pushDeviceBundle(deviceId, {
            accountIdOrEmail: email,
            storageState: stateFromB,
            goodStorageState: stateFromB,
            leaseToken: leaseB.leaseToken,
            fencingToken: leaseB.fencingToken
        });
        assert.equal(pushB.ok, true);

        // Stale Machine A tries to upload with fencingToken = 1 -> rejected 409 vault_lease_revoked
        const staleStateA = makeGoogleStorageState(15, 'STALE_A_SHOULD_FAIL_');
        await assert.rejects(
            () => clientA.pushDeviceBundle(deviceId, {
                accountIdOrEmail: email,
                storageState: staleStateA,
                goodStorageState: staleStateA,
                leaseToken: leaseA.leaseToken,
                fencingToken: leaseA.fencingToken
            }),
            (err) => err?.status === 409 && err?.code === 'vault_lease_revoked'
        );

        // Verify Machine B's snapshot was NOT overwritten
        const verifyAfterStale = await clientB.pullDeviceBundle(deviceId, { accountIdOrEmail: email });
        assert.equal(verifyAfterStale.revision, pushB.revision);
        assert.ok(verifyAfterStale.storageState.cookies.every((c) => c.value.startsWith('MACHINE_B_WIN_')));

        await clientB.releaseLease(leaseB.accountId, {
            leaseToken: leaseB.leaseToken,
            fencingToken: leaseB.fencingToken
        });

        // ------------------------------------------------------------------
        // (e) Cross-Host Resource Lock Exclusivity in PG vault.resource_leases
        //     (via Gateway HTTP + clientA/clientB + resource-lock.mjs)
        // ------------------------------------------------------------------
        const resAcquireA = await clientA.acquireResourceLeases({
            keys: ['tunnel:SN1', 'exit-ip:1.2.3.4'],
            ttlSec: 10,
            holderHostname: 'host-a',
            holderPid: 1001,
            holderActor: 'batch_sms'
        });
        assert.equal(resAcquireA.ok, true);
        assert.equal(resAcquireA.leases.length, 2);
        const leaseAExit = resAcquireA.leases.find((l) => l.resourceKey === 'exit-ip:1.2.3.4');
        const leaseATunnel = resAcquireA.leases.find((l) => l.resourceKey === 'tunnel:SN1');
        assert.equal(leaseAExit.fencingToken, 1);
        assert.equal(leaseATunnel.fencingToken, 1);

        // Holder B blocked on both keys -> 409 vault_resource_lease_conflict + conflictKey
        await assert.rejects(
            () => clientB.acquireResourceLeases({
                keys: ['tunnel:SN1', 'exit-ip:1.2.3.4'],
                ttlSec: 10,
                holderHostname: 'host-b',
                holderPid: 2002
            }),
            (err) => {
                assert.equal(err?.status, 409);
                assert.equal(err?.code, 'vault_resource_lease_conflict');
                assert.ok(err?.conflictKey === 'exit-ip:1.2.3.4' || err?.conflictKey === 'tunnel:SN1');
                return true;
            }
        );

        // Atomic rollback test: Holder B requests ['exit-ip:9.9.9.9', 'tunnel:SN1'] (1 free + 1 held)
        // Must fail with 409 conflictKey='tunnel:SN1' AND leave 'exit-ip:9.9.9.9' unlocked!
        await assert.rejects(
            () => clientB.acquireResourceLeases({
                keys: ['exit-ip:9.9.9.9', 'tunnel:SN1'],
                ttlSec: 10,
                holderHostname: 'host-b',
                holderPid: 2002
            }),
            (err) => {
                assert.equal(err?.status, 409);
                assert.equal(err?.code, 'vault_resource_lease_conflict');
                assert.equal(err?.conflictKey, 'tunnel:SN1');
                return true;
            }
        );
        const { rows: rollbackCheck } = await db.query(
            `SELECT resource_key FROM vault.resource_leases WHERE resource_key = 'exit-ip:9.9.9.9'`
        );
        assert.equal(rollbackCheck.length, 0, 'Atomic rollback must leave free key exit-ip:9.9.9.9 unlocked');

        // Heartbeat extends TTL
        const prevExpiresMs = Date.parse(leaseATunnel.expiresAt);
        await new Promise((r) => setTimeout(r, 150));
        const hbRes = await clientA.heartbeatResourceLeases({
            leases: resAcquireA.leases.map((l) => ({
                resourceKey: l.resourceKey,
                leaseToken: l.leaseToken,
                fencingToken: l.fencingToken
            })),
            ttlSec: 60
        });
        assert.equal(hbRes.ok, true);
        const extendedTunnel = hbRes.leases.find((l) => l.resourceKey === 'tunnel:SN1');
        assert.ok(Date.parse(extendedTunnel.expiresAt) > prevExpiresMs, 'Heartbeat must extend expiresAt');

        // Release allows Holder B to acquire with incremented fencingToken = 2
        const relRes = await clientA.releaseResourceLeases({
            leases: resAcquireA.leases.map((l) => ({
                resourceKey: l.resourceKey,
                leaseToken: l.leaseToken,
                fencingToken: l.fencingToken
            }))
        });
        assert.equal(relRes.ok, true);
        assert.equal(relRes.released, 2);

        // End-to-end via resource-lock.mjs wired to real clientB!
        const realHandlesB = await acquireResources(
            [lockKeys.tunnel('SN1'), lockKeys.exitIp('1.2.3.4')],
            { vaultClient: clientB, ttlMs: 30_000, waitMs: 0, heartbeatMs: 10_000 }
        );
        assert.equal(realHandlesB.length, 2);
        assert.equal(realHandlesB[0].fencingToken, 2);
        assert.equal(realHandlesB[1].fencingToken, 2);
        await releaseResources(realHandlesB);
    } finally {
        if (gateway) {
            await gateway.close().catch(() => {});
        }
        await db.close().catch(() => {});
        await pgCtx.cleanup();
    }
});
