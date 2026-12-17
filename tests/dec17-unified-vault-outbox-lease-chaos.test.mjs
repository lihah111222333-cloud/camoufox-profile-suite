// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded (process.env.CHAOS_SEED, default 20261217) adversarial chaos test suite
// for Dec 16 Unified Account Vault Runtime, ProfileSpecV2, Resource Locks, Outbox, Vault Session,
// Fail-Closed Migration Probes, Phone Dedupe, and TOTP QR Seed Parsing (commits 8c6e27f & 818b39f).
//
// SAFETY & ISOLATION GUARANTEES (AGENTS.md):
//   - 100% isolated inside os.tmpdir() (mkdtempSync, cleaned in test.after).
//   - Sets all state/profile/lock/phone-usage environment overrides BEFORE importing production modules.
//   - 100% loopback HTTP (127.0.0.1:0) with PING0_GATE=off and zero external network access.
//   - Uses an ACID snapshot-isolated in-memory PG simulator + SQLSTATE fault injector (zero live DB touches).
//   - Zero leaked sockets, timers, child processes, or unhandled rejections.

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------------------
// 0. Strict Environment & Filesystem Isolation BEFORE Production Imports
// ---------------------------------------------------------------------------
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-dec17-vault-chaos-')));
const isolatedVaultStateDir = path.join(tmpRoot, 'vault-state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
const isolatedFarmStateDir = path.join(tmpRoot, 'farm-state');
const isolatedLockDir = path.join(tmpRoot, 'locks');
const isolatedPhoneUsageFile = path.join(isolatedFarmStateDir, 'phone-usage.jsonl');

for (const dir of [
    isolatedVaultStateDir,
    isolatedStorageDir,
    isolatedProfilesDir,
    isolatedFarmStateDir,
    isolatedLockDir,
]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedVaultStateDir;
process.env.CAMOUFOX_VAULT_STATE_DIR = isolatedVaultStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_FARM_STATE_DIR = isolatedFarmStateDir;
process.env.CAMOUFOX_LOCK_DIR = isolatedLockDir;
process.env.PHONE_USAGE_FILE = isolatedPhoneUsageFile;

// Import real production modules AFTER isolation overrides are installed
const stateDirMod = await import('../farm/core/state-dir.mjs');
const {
    resolveRepoRoot,
    resolveFarmStateDir,
    resolveFarmStateFile,
    resolveVaultClientStateDir,
    resolveAccountProfilesDir,
    resolveLockDir,
} = stateDirMod;

const resourceLockMod = await import('../farm/core/resource-lock.mjs');
const {
    resolveLockBackend,
    acquireResource,
    acquireResources,
    releaseResources,
    lockKeys,
} = resourceLockMod;

const profileSpecMod = await import('../farm/core/profile-spec-v2.mjs');
const {
    PROFILE_SPEC_V2_VERSION,
    VAULT_ERROR_CODES: SPEC_ERROR_CODES,
    REQUIRED_SESSION_KEEP_PREFS,
    REQUIRED_PROXY_HARDENING_PREFS,
    canonicalJsonStringify,
    extractImmutableIdentity,
    computeIdentitySha256,
    computeSpecSha256,
    buildProfileSpecV2,
    assertNoIdentityDrift,
    detectInstalledCamoufoxVersion,
    validateSpecBeforeLaunch,
} = profileSpecMod;

const vaultOutboxMod = await import('../farm/core/vault-outbox.mjs');
const {
    resolveOutboxDir,
    resolveOutboxConflictsDir,
    redactVaultOutboxError,
    enqueueOutboxItem,
    pushOrEnqueueIngest,
    pushOrEnqueueDeviceSnapshot,
    flushVaultOutbox,
    listOutboxItems,
} = vaultOutboxMod;

const vaultSessionMod = await import('../farm/core/vault-session.mjs');
const {
    isVaultServerMode,
    loadVaultClientIfConfigured,
    withVaultAccountSession,
} = vaultSessionMod;

const phoneDedupeMod = await import('../farm/core/phone-dedupe.mjs');
const {
    PHONE_USAGE_FILE,
    phoneKey,
    readPhoneUsage,
    recordPhoneUsage,
    isPhoneBlocked,
} = phoneDedupeMod;

const totpQrMod = await import('../scripts/totp-from-qr.mjs');
const {
    base32Decode,
    totp,
    parseSeed,
    main: runTotpFromQrCli,
} = totpQrMod;

const reconcileMod = await import('../ops/scripts/account-sync-reconcile.mjs');
const { reconcileAccounts, parseCliArgs: parseReconcileCliArgs } = reconcileMod;

const cloudContract = await import('../ops/cloud-server/account-vault-contract.mjs');
const desktopContract = await import('../fingerprint/desktop/account-vault-contract.mjs');

const {
    createAccountVaultClient,
    materializeDeviceBundle,
    packLocalDeviceForUpload,
    rewriteProfileSpecForLocalMachine,
    saveVaultClientConfig,
    sha256Hex,
    verifyBundleIntegrityOrThrow,
} = await import('../fingerprint/desktop/account-vault-client.mjs');

const {
    generateKekRing,
    generateTotpCode,
} = await import('../ops/cloud-server/account-vault-crypto.mjs');
const { createAccountVaultBlobStore } = await import('../ops/cloud-server/account-vault-blobs.mjs');
const { createAccountVaultStore } = await import('../ops/cloud-server/account-vault-store.mjs');
const { createAccountVaultRouteHandler } = await import('../ops/cloud-server/account-vault-routes.mjs');

// ---------------------------------------------------------------------------
// 1. Deterministic Seeded PRNG (CHAOS_SEED, default 20261217) & Safety Tracking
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

function deriveSubSeed(baseSeed, salt) {
    const h = crypto.createHash('sha256').update(`${baseSeed}:${salt}`).digest();
    return h.readUInt32BE(0) || 1;
}

function randInt(rng, min, max) {
    return min + Math.floor(rng() * (max - min + 1));
}

function pick(rng, list) {
    return list[Math.floor(rng() * list.length)];
}

function shuffle(rng, list) {
    const arr = [...list];
    for (let i = arr.length - 1; i > 0; i -= 1) {
        const j = Math.floor(rng() * (i + 1));
        [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
}

const unhandledRejections = [];
const uncaughtExceptions = [];
const onUnhandledRejection = (reason) => unhandledRejections.push(reason);
const onUncaughtException = (err) => uncaughtExceptions.push(err);
process.on('unhandledRejection', onUnhandledRejection);
process.on('uncaughtException', onUncaughtException);

const trackedChildPids = new Set();
const trackedServers = new Set();

function killPidBestEffort(pid) {
    const n = Number(pid);
    if (!Number.isInteger(n) || n <= 0 || n === process.pid) return;
    try {
        process.kill(n, 'SIGKILL');
    } catch {
        // already exited
    }
    trackedChildPids.delete(n);
}

test.after(async () => {
    process.off('unhandledRejection', onUnhandledRejection);
    process.off('uncaughtException', onUncaughtException);

    for (const pid of [...trackedChildPids]) {
        killPidBestEffort(pid);
    }
    for (const closeFn of [...trackedServers]) {
        await closeFn().catch(() => {});
    }
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
        // best-effort cleanup
    }

    assert.equal(
        unhandledRejections.length,
        0,
        `Unexpected unhandledRejections during chaos run (seed=${CHAOS_SEED}): ${unhandledRejections.map((e) => e?.message || String(e)).join(' | ')}`
    );
    assert.equal(
        uncaughtExceptions.length,
        0,
        `Unexpected uncaughtExceptions during chaos run (seed=${CHAOS_SEED}): ${uncaughtExceptions.map((e) => e?.message || String(e)).join(' | ')}`
    );
});

function makeTempSubdir(prefix) {
    const dir = fs.mkdtempSync(path.join(tmpRoot, prefix));
    try { fs.chmodSync(dir, 0o700); } catch { /* ignore */ }
    return dir;
}

function assertInsideTmpRoot(label, candidatePath) {
    const resolved = path.resolve(String(candidatePath));
    const rel = path.relative(tmpRoot, resolved);
    assert.ok(
        rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel)),
        `${label} (${resolved}) escaped isolated tmpRoot (${tmpRoot})`
    );
}

function listFilesRecursive(rootDir) {
    if (!fs.existsSync(rootDir)) return [];
    const out = [];
    for (const ent of fs.readdirSync(rootDir, { withFileTypes: true })) {
        const full = path.join(rootDir, ent.name);
        if (ent.isDirectory()) out.push(...listFilesRecursive(full));
        else if (ent.isFile()) out.push(full);
    }
    return out;
}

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
    '__Secure-3PSIDCC',
];

function makeGoogleStorageState(count = 12, prefix = 'SYNTH_DEC17_', expiresOffsetSec = 86400 * 14) {
    const exp = Math.floor(Date.now() / 1000) + expiresOffsetSec;
    const cookies = [];
    for (let i = 0; i < Math.min(count, GOOGLE_LOGIN_COOKIE_NAMES.length); i += 1) {
        cookies.push({
            name: GOOGLE_LOGIN_COOKIE_NAMES[i],
            value: `${prefix}${i}_${GOOGLE_LOGIN_COOKIE_NAMES[i]}`,
            domain: '.google.com',
            path: '/',
            secure: true,
            httpOnly: true,
            expires: exp,
        });
    }
    return {
        cookies,
        origins: [{ origin: 'https://accounts.google.com', localStorage: [] }],
    };
}

function makeBaseProfileSpec(overrides = {}) {
    return {
        id: 'acct-dec17000001',
        title: 'acct-dec17000001',
        os: 'windows',
        presetId: 'win-dell-xps16-9640-rtx4070-32g',
        camoufoxRelease: '146.0.1-beta.24',
        firefoxMajor: 146,
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0',
        hardwareProfile: { model: 'Dell XPS 16 9640', cores: 16, ramGb: 32 },
        screen: { width: 1920, height: 1080, devicePixelRatio: 1 },
        window: [1360, 900],
        seeds: { canvas: 202612, audio: 170001, webgl: 998877 },
        renderingPolicy: { canvasNoise: true, blockWebgpu: true },
        resolvedLocale: 'en-US',
        resolvedTimezoneId: 'America/New_York',
        country: 'US',
        resolvedGeolocation: { latitude: 40.7128, longitude: -74.006 },
        firefox_user_prefs: {
            ...REQUIRED_SESSION_KEEP_PREFS,
            ...REQUIRED_PROXY_HARDENING_PREFS,
            'gfx.blacklist.webgpu': 4,
        },
        profileDir: '/Users/synth/should-strip/acct-dec17000001',
        storageStatePath: '/Users/synth/should-strip/acct-dec17000001/storage-state.json',
        createdAt: '2026-12-16T00:00:00.000Z',
        updatedAt: '2026-12-16T12:00:00.000Z',
        ...overrides,
    };
}

async function spawnShortLivedDeadPid() {
    const child = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' });
    const pid = child.pid;
    await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.once('exit', () => resolve());
    });
    assert.ok(Number.isInteger(pid) && pid > 0);
    return pid;
}

async function spawnLiveSleeperProcess() {
    const child = spawn(
        process.execPath,
        ['-e', 'process.stdout.write("READY\\n"); setInterval(() => {}, 1000);'],
        { stdio: ['ignore', 'pipe', 'ignore'] }
    );
    trackedChildPids.add(child.pid);
    const exitPromise = new Promise((resolve) => {
        child.once('exit', () => {
            trackedChildPids.delete(child.pid);
            resolve();
        });
    });
    await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.stdout.once('data', () => resolve());
    });
    return {
        pid: child.pid,
        kill: async () => {
            if (child.exitCode !== null || child.signalCode !== null) {
                trackedChildPids.delete(child.pid);
                return;
            }
            killPidBestEffort(child.pid);
            await exitPromise;
        },
    };
}

// ---------------------------------------------------------------------------
// 2. ACID Snapshot-Isolated PG Simulator (v1..v4 migrations + resource_leases)
// ---------------------------------------------------------------------------
function makePgError(message, code) {
    const err = new Error(message);
    err.code = code;
    return err;
}

function cloneVal(val) {
    if (val === null || val === undefined) return val;
    if (Buffer.isBuffer(val)) return Buffer.from(val);
    if (val instanceof Date) return new Date(val.getTime());
    if (Array.isArray(val)) return val.map((v) => cloneVal(v));
    if (typeof val === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(val)) out[k] = cloneVal(v);
        return out;
    }
    return val;
}

function createVaultChaosPgSimulator({
    existingTables = [
        'vault.accounts',
        'vault.account_leases',
        'vault.audit_logs',
        'vault.machine_tokens',
        'vault.account_credentials',
        'vault.account_oauth_tokens',
        'vault.devices',
        'vault.device_snapshots',
        'vault.account_events',
        'vault.phone_usage_events',
        'vault.resource_leases',
        'vault.account_grants',
        'vault.cloud_stream_sessions',
    ],
    hasDeviceIdentityCol = true,
    hasDeviceSchemaVerCol = true,
    hasGrantProxyMetaCol = true,
    nowFn = () => new Date(),
    rng = null,
} = {}) {
    let committed = {
        tables: new Set(existingTables),
        cols: {
            deviceIdentitySha256: Boolean(hasDeviceIdentityCol),
            deviceSpecSchemaVersion: Boolean(hasDeviceSchemaVerCol),
            grantProxyOverrideMeta: Boolean(hasGrantProxyMetaCol),
        },
        accounts: [],
        account_credentials: [],
        account_oauth_tokens: [],
        devices: [],
        device_snapshots: [],
        account_events: [],
        phone_usage_events: [],
        account_leases: [],
        resource_leases: [],
        machine_tokens: [],
        audit_logs: [],
        seq: { audit: 1, events: 1, phone: 1 },
    };

    const stats = {
        queries: 0,
        begins: 0,
        commits: 0,
        rollbacks: 0,
        migrationsExecuted: [],
    };
    const faultRules = [];
    let txChain = Promise.resolve();

    function addFaultRule(predicate, errorFactory, { once = true } = {}) {
        const rule = { predicate, errorFactory, once, hits: 0, active: true };
        faultRules.push(rule);
        return rule;
    }

    function clearFaultRules() {
        faultRules.length = 0;
    }

    function checkFaults(normSql, params, inTx) {
        for (const rule of faultRules) {
            if (!rule.active) continue;
            if (rule.predicate(normSql, params, inTx)) {
                rule.hits += 1;
                if (rule.once) rule.active = false;
                throw rule.errorFactory(normSql, params);
            }
        }
    }

    function buildAccountListRows(state) {
        return state.accounts.map((a) => {
            const hasPassword = state.account_credentials.some(
                (c) => c.account_id === a.id && c.cred_type === 'password' && c.is_current === true
            );
            const has2fa = state.account_credentials.some(
                (c) =>
                    c.account_id === a.id
                    && (c.cred_type === 'totp_secret' || c.cred_type === 'otpauth_uri')
                    && c.is_current === true
            );
            const ot = state.account_oauth_tokens.find(
                (t) => t.account_id === a.id && t.provider === 'antigravity' && t.is_current === true
            ) || null;

            let effDev = null;
            if (a.primary_device_id) {
                effDev = state.devices.find(
                    (d) => d.device_id === a.primary_device_id && (!d.account_id || d.account_id === a.id)
                ) || null;
            }
            if (!effDev) {
                const candidates = state.devices
                    .filter((d) => d.account_id === a.id)
                    .sort((x, y) => String(y.updated_at).localeCompare(String(x.updated_at)));
                effDev = candidates[0] || null;
            }
            const ls = effDev?.latest_snapshot_id
                ? state.device_snapshots.find((s) => s.id === effDev.latest_snapshot_id) || null
                : null;
            const gs = effDev?.good_snapshot_id
                ? state.device_snapshots.find((s) => s.id === effDev.good_snapshot_id) || null
                : null;
            const lease = state.account_leases.find((l) => l.account_id === a.id) || null;

            return {
                ...cloneVal(a),
                eligibility: ot?.eligibility ?? a.eligibility ?? null,
                validation_required: Boolean(a.validation_required || ot?.validation_required),
                project_id: ot?.project_id ?? a.project_id ?? null,
                models_count: ot?.models_count ?? a.models_count ?? null,
                has_password: hasPassword,
                has_2fa: has2fa,
                has_rt: Boolean(ot),
                oauth_scope: ot?.scope ?? null,
                oauth_tier_id: ot?.tier_id ?? null,
                oauth_expires_at: ot?.expires_at ?? null,
                effective_device_id: effDev?.device_id ?? null,
                device_model: effDev?.device_model ?? null,
                latest_snapshot_id: effDev?.latest_snapshot_id ?? null,
                good_snapshot_id: effDev?.good_snapshot_id ?? null,
                latest_login_cookie_count: ls ? ls.login_cookie_count : null,
                good_login_cookie_count: gs ? gs.login_cookie_count : null,
                lease_status: lease?.status ?? null,
                lease_holder_machine_id: lease?.holder_machine_id ?? null,
                lease_holder_hostname: lease?.holder_hostname ?? null,
                lease_holder_pid: lease?.holder_pid ?? null,
                lease_holder_actor: lease?.holder_actor ?? null,
                lease_acquired_at: lease?.acquired_at ?? null,
                lease_last_heartbeat_at: lease?.last_heartbeat_at ?? null,
                lease_expires_at: lease?.expires_at ?? null,
                lease_fencing_token: lease?.fencing_token ?? null,
                lease_unclean_exit_flag: lease?.unclean_exit_flag ?? false,
            };
        });
    }

    async function executeSql(state, rawSql, params = [], inTx = false) {
        stats.queries += 1;
        const norm = String(rawSql || '').replace(/\s+/g, ' ').trim();
        if (rng && rng() < 0.35) {
            await new Promise((r) => setImmediate(r));
        } else {
            await Promise.resolve();
        }

        checkFaults(norm, params, inTx);

        for (const p of params) {
            if (typeof p === 'string' && p.includes('\0')) {
                throw makePgError('invalid byte sequence for encoding "UTF8": 0x00', '22021');
            }
        }

        if (norm === 'SELECT NOW() AS db_now') {
            return { rows: [{ db_now: nowFn() }] };
        }

        // Migration readiness probe (001..004)
        if (norm.includes('to_regclass(') && norm.includes('AS v1_ready')) {
            const v1Ready = [
                'vault.accounts',
                'vault.account_leases',
                'vault.audit_logs',
                'vault.machine_tokens',
            ].every((t) => state.tables.has(t));
            const v2Ready =
                state.tables.has('vault.resource_leases')
                && state.tables.has('vault.devices')
                && state.cols.deviceIdentitySha256
                && state.cols.deviceSpecSchemaVersion;
            const v3Ready =
                state.tables.has('vault.account_grants')
                && state.tables.has('vault.cloud_stream_sessions');
            const v4Ready =
                state.tables.has('vault.account_grants')
                && state.cols.grantProxyOverrideMeta;
            return {
                rows: [{
                    v1_ready: v1Ready,
                    v2_ready: v2Ready,
                    v3_ready: v3Ready,
                    v4_ready: v4Ready,
                }],
            };
        }

        if (norm === 'SELECT 1 FROM vault.accounts LIMIT 0') {
            if (!state.tables.has('vault.accounts')) throw makePgError('relation "vault.accounts" does not exist', '42P01');
            return { rows: [] };
        }
        if (norm === 'SELECT 1 FROM vault.resource_leases LIMIT 0') {
            if (!state.tables.has('vault.resource_leases')) throw makePgError('relation "vault.resource_leases" does not exist', '42P01');
            return { rows: [] };
        }
        if (norm === 'SELECT 1 FROM vault.account_grants LIMIT 0') {
            if (!state.tables.has('vault.account_grants')) throw makePgError('relation "vault.account_grants" does not exist', '42P01');
            return { rows: [] };
        }
        if (norm === 'SELECT proxy_override_meta_json FROM vault.account_grants LIMIT 0') {
            if (!state.tables.has('vault.account_grants')) throw makePgError('relation "vault.account_grants" does not exist', '42P01');
            if (!state.cols.grantProxyOverrideMeta) throw makePgError('column "proxy_override_meta_json" does not exist', '42703');
            return { rows: [] };
        }
        if (norm === 'SELECT 1 FROM vault.cloud_stream_sessions LIMIT 0') {
            if (!state.tables.has('vault.cloud_stream_sessions')) throw makePgError('relation "vault.cloud_stream_sessions" does not exist', '42P01');
            return { rows: [] };
        }

        // Migration DDL scripts 001..004
        if (norm.includes('CREATE SCHEMA IF NOT EXISTS vault')) {
            stats.migrationsExecuted.push('001');
            for (const tbl of [
                'vault.accounts',
                'vault.account_credentials',
                'vault.account_oauth_tokens',
                'vault.devices',
                'vault.device_snapshots',
                'vault.account_events',
                'vault.phone_usage_events',
                'vault.account_leases',
                'vault.machine_tokens',
                'vault.audit_logs',
            ]) {
                state.tables.add(tbl);
            }
            return { rows: [] };
        }
        if (norm.includes('CREATE TABLE IF NOT EXISTS vault.resource_leases')) {
            stats.migrationsExecuted.push('002');
            state.tables.add('vault.resource_leases');
            state.cols.deviceIdentitySha256 = true;
            state.cols.deviceSpecSchemaVersion = true;
            return { rows: [] };
        }
        if (norm.includes('CREATE TABLE IF NOT EXISTS vault.account_grants')) {
            stats.migrationsExecuted.push('003');
            state.tables.add('vault.account_grants');
            state.tables.add('vault.cloud_stream_sessions');
            return { rows: [] };
        }
        if (norm.includes('ADD COLUMN IF NOT EXISTS proxy_override_meta_json')) {
            stats.migrationsExecuted.push('004');
            state.cols.grantProxyOverrideMeta = true;
            return { rows: [] };
        }

        // Audit logs
        if (norm.startsWith('INSERT INTO vault.audit_logs')) {
            const row = {
                id: state.seq.audit++,
                action: params[0],
                actor: params[1],
                actor_type: params[2],
                token_id: params[3],
                machine_id: params[4],
                account_id: params[5],
                device_id: params[6],
                ip: params[7],
                ok: Boolean(params[8]),
                detail_json: typeof params[9] === 'string' ? JSON.parse(params[9]) : (params[9] || {}),
                created_at: nowFn().toISOString(),
            };
            state.audit_logs.push(row);
            return { rows: [cloneVal(row)] };
        }

        // Machine tokens
        if (norm.startsWith('INSERT INTO vault.machine_tokens')) {
            const [id, name, machineId, tokenPrefix, tokenHash, scopes, ownerUserId, allowedCidrs, expiresAt, createdAt] = params;
            const row = {
                id,
                name,
                machine_id: machineId,
                token_prefix: tokenPrefix,
                token_hash: tokenHash,
                scopes: Array.isArray(scopes) ? [...scopes] : [],
                owner_user_id: ownerUserId,
                allowed_cidrs: allowedCidrs ? [...allowedCidrs] : null,
                expires_at: expiresAt,
                revoked_at: null,
                last_used_at: null,
                last_used_ip: null,
                created_at: createdAt,
            };
            state.machine_tokens.push(row);
            return { rows: [cloneVal(row)] };
        }
        if (norm.includes('FROM vault.machine_tokens WHERE token_hash = $1')) {
            const found = state.machine_tokens.find((t) => t.token_hash === params[0]);
            return { rows: found ? [cloneVal(found)] : [] };
        }
        if (norm.startsWith('UPDATE vault.machine_tokens SET last_used_at =')) {
            const found = state.machine_tokens.find((t) => t.id === params[0]);
            if (found) {
                found.last_used_at = params[1];
                found.last_used_ip = params[2];
            }
            return { rows: [] };
        }

        // Account queries
        if (norm.includes('FROM vault.accounts a LEFT JOIN vault.account_oauth_tokens ot')) {
            let rows = buildAccountListRows(state);
            if (norm.includes('WHERE a.id = $1::uuid')) {
                rows = rows.filter((r) => r.id === params[0]);
            } else if (norm.includes('WHERE lower(a.email) = $1 OR a.acct_id = $2')) {
                rows = rows.filter((r) => r.email.toLowerCase() === params[0] || r.acct_id === params[1]);
            }
            return { rows };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE id = $1::uuid')) {
            const row = state.accounts.find((a) => a.id === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE lower(email) = $1')) {
            const row = state.accounts.find((a) => a.email.toLowerCase() === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE acct_id = $1 OR lower(email) = $2')) {
            const row = state.accounts.find((a) => a.acct_id === params[0] || a.email.toLowerCase() === params[1]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.accounts (')) {
            const [id, email, acctId, stage, lastEvent, nowIso] = params;
            if (state.accounts.some((a) => a.email.toLowerCase() === String(email).toLowerCase() || a.acct_id === acctId)) {
                throw makePgError('duplicate key value violates unique constraint "vault_accounts_email_lower_uq"', '23505');
            }
            const row = {
                id,
                email,
                acct_id: acctId,
                stage,
                last_event: lastEvent,
                gmail_ok: null,
                primary_device_id: null,
                exit_sn: null,
                exit_ip: null,
                exit_org: null,
                exit_city: null,
                exit_country: null,
                exit_carrier: null,
                tunnel_lost_since: null,
                recovery_phone_enc: null,
                recovery_phone_iv: null,
                recovery_phone_auth_tag: null,
                recovery_phone_wrapped_dek: null,
                recovery_phone_kek_version: null,
                recovery_phone_mask: null,
                recovery_email: null,
                eligibility: null,
                validation_required: false,
                project_id: null,
                models_count: null,
                risk: null,
                risk_flags: [],
                cooldown_until: null,
                last_checked_at: null,
                row_version: 1,
                created_at: nowIso,
                updated_at: nowIso,
            };
            state.accounts.push(row);
            return { rows: [cloneVal(row)] };
        }
        if (norm.startsWith('UPDATE vault.accounts SET stage = $2,')) {
            const row = state.accounts.find((a) => a.id === params[0]);
            if (row) {
                row.stage = params[1];
                row.last_event = params[2];
                row.gmail_ok = params[3];
                row.primary_device_id = params[4];
                row.exit_sn = params[5];
                row.exit_ip = params[6];
                row.exit_org = params[7];
                row.exit_city = params[8];
                row.exit_country = params[9];
                row.exit_carrier = params[10];
                row.tunnel_lost_since = params[11];
                row.recovery_phone_enc = cloneVal(params[12]);
                row.recovery_phone_iv = cloneVal(params[13]);
                row.recovery_phone_auth_tag = cloneVal(params[14]);
                row.recovery_phone_wrapped_dek = cloneVal(params[15]);
                row.recovery_phone_kek_version = params[16];
                row.recovery_phone_mask = params[17];
                row.recovery_email = params[18];
                row.eligibility = params[19];
                row.validation_required = Boolean(params[20]);
                row.project_id = params[21];
                row.models_count = params[22];
                row.risk = params[23];
                row.risk_flags = typeof params[24] === 'string' ? JSON.parse(params[24]) : params[24];
                row.cooldown_until = params[25];
                row.last_checked_at = params[26];
                row.row_version = Number(row.row_version || 1) + 1;
                row.updated_at = params[27];
            }
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.accounts SET primary_device_id = COALESCE(')) {
            const row = state.accounts.find((a) => a.id === params[0]);
            if (row) {
                if (!row.primary_device_id) row.primary_device_id = params[1];
                row.updated_at = params[2];
            }
            return { rows: [] };
        }

        // Credentials & OAuth tokens
        if (norm.includes('FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = $2 AND is_current = TRUE')) {
            const row = state.account_credentials.find(
                (c) => c.account_id === params[0] && c.cred_type === params[1] && c.is_current === true
            );
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('UPDATE vault.account_credentials SET is_current = FALSE WHERE id = $1::uuid')) {
            const row = state.account_credentials.find((c) => c.id === params[0]);
            if (row) row.is_current = false;
            return { rows: [] };
        }
        if (norm.includes('MAX(version), 0) AS max_v FROM vault.account_credentials')) {
            const matching = state.account_credentials.filter((c) => c.account_id === params[0] && c.cred_type === params[1]);
            const maxV = matching.reduce((m, c) => Math.max(m, Number(c.version || 0)), 0);
            return { rows: [{ max_v: maxV }] };
        }
        if (norm.startsWith('INSERT INTO vault.account_credentials (')) {
            state.account_credentials.push({
                id: params[0],
                account_id: params[1],
                cred_type: params[2],
                version: Number(params[3]),
                is_current: true,
                ciphertext: cloneVal(params[4]),
                iv: cloneVal(params[5]),
                auth_tag: cloneVal(params[6]),
                wrapped_dek: cloneVal(params[7]),
                kek_version: Number(params[8]),
                fingerprint_sha256: params[9],
                source_via: params[10],
                created_at: params[11],
            });
            return { rows: [] };
        }

        if (norm.includes('FROM vault.account_oauth_tokens WHERE account_id = $1::uuid AND provider = $2 AND is_current = TRUE')) {
            const row = state.account_oauth_tokens.find(
                (t) => t.account_id === params[0] && t.provider === params[1] && t.is_current === true
            );
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('UPDATE vault.account_oauth_tokens SET scope = COALESCE')) {
            const row = state.account_oauth_tokens.find((t) => t.id === params[0]);
            if (row) {
                row.scope = params[1] ?? row.scope;
                row.tier_id = params[2] ?? row.tier_id;
                row.project_id = params[3] ?? row.project_id;
                row.eligibility = params[4] ?? row.eligibility;
                row.validation_required = Boolean(params[5]);
                row.models_count = params[6] ?? row.models_count;
                row.expires_at = params[7] ?? row.expires_at;
                row.updated_at = params[8];
            }
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.account_oauth_tokens SET is_current = FALSE')) {
            const row = state.account_oauth_tokens.find((t) => t.id === params[0]);
            if (row) row.is_current = false;
            return { rows: [] };
        }
        if (norm.includes('MAX(version), 0) AS max_v FROM vault.account_oauth_tokens')) {
            const matching = state.account_oauth_tokens.filter((t) => t.account_id === params[0] && t.provider === params[1]);
            const maxV = matching.reduce((m, t) => Math.max(m, Number(t.version || 0)), 0);
            return { rows: [{ max_v: maxV }] };
        }
        if (norm.startsWith('INSERT INTO vault.account_oauth_tokens (')) {
            state.account_oauth_tokens.push({
                id: params[0],
                account_id: params[1],
                provider: params[2],
                version: Number(params[3]),
                is_current: true,
                payload_enc: cloneVal(params[4]),
                iv: cloneVal(params[5]),
                auth_tag: cloneVal(params[6]),
                wrapped_dek: cloneVal(params[7]),
                kek_version: Number(params[8]),
                fingerprint_sha256: params[9],
                scope: params[10],
                tier_id: params[11],
                project_id: params[12],
                eligibility: params[13],
                validation_required: Boolean(params[14]),
                models_count: params[15],
                expires_at: params[16],
                created_at: params[17],
                updated_at: params[17],
            });
            return { rows: [] };
        }

        // Events & phone usage
        if (norm.startsWith('INSERT INTO vault.account_events')) {
            if (norm.includes('client_event_id')) {
                const clientEventId = params[1];
                if (state.account_events.some((e) => e.client_event_id === clientEventId)) {
                    return { rows: [] };
                }
                const id = state.seq.events++;
                state.account_events.push({
                    id,
                    account_id: params[0],
                    client_event_id: clientEventId,
                    event_type: params[2],
                    stage: params[3],
                    payload_json: JSON.parse(params[4]),
                    machine_id: params[5],
                    occurred_at: params[6],
                    ingested_at: params[7],
                });
                return { rows: [{ id }] };
            }
            const id = state.seq.events++;
            state.account_events.push({
                id,
                account_id: params[0],
                client_event_id: null,
                event_type: params[1],
                stage: params[2],
                payload_json: JSON.parse(params[3]),
                machine_id: params[4],
                occurred_at: params[5],
                ingested_at: params[6],
            });
            return { rows: [] };
        }

        if (norm.startsWith('INSERT INTO vault.phone_usage_events')) {
            if (norm.includes('client_event_id')) {
                if (state.phone_usage_events.some((e) => e.client_event_id === params[0])) {
                    return { rows: [] };
                }
                state.phone_usage_events.push({
                    id: state.seq.phone++,
                    client_event_id: params[0],
                    phone_e164: params[1],
                    account_id: params[2],
                    kind: params[3],
                    device_id: params[4],
                    carrier: params[5],
                    ok: Boolean(params[6]),
                    detail_json: JSON.parse(params[7]),
                    occurred_at: params[8],
                    ingested_at: params[9],
                });
                return { rows: [] };
            }
            state.phone_usage_events.push({
                id: state.seq.phone++,
                client_event_id: null,
                phone_e164: params[0],
                account_id: params[1],
                kind: params[2],
                device_id: params[3],
                carrier: params[4],
                ok: Boolean(params[5]),
                detail_json: JSON.parse(params[6]),
                occurred_at: params[7],
                ingested_at: params[8],
            });
            return { rows: [] };
        }

        // Account leases
        if (norm.startsWith('SELECT * FROM vault.account_leases WHERE account_id = $1::uuid')) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('UPDATE vault.account_leases SET last_heartbeat_at =')) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            if (row) {
                row.last_heartbeat_at = params[1];
                row.expires_at = params[2];
                if (params[3] !== null && params[3] !== undefined) row.holder_pid = params[3];
            }
            return { rows: [] };
        }
        if (norm.startsWith('INSERT INTO vault.account_leases (')) {
            if (norm.includes("'force_released'")) {
                const [accountId, deviceId, nextFencing, actor, nowIso] = params;
                const existing = state.account_leases.find((l) => l.account_id === accountId);
                if (existing) {
                    existing.status = 'force_released';
                    existing.fencing_token = Number(nextFencing);
                    existing.lease_token_hash = null;
                    existing.released_at = nowIso;
                    existing.unclean_exit_flag = false;
                } else {
                    state.account_leases.push({
                        account_id: accountId,
                        device_id: deviceId,
                        lease_token_hash: null,
                        fencing_token: Number(nextFencing),
                        holder_machine_id: 'admin-force-release',
                        holder_hostname: null,
                        holder_pid: null,
                        holder_actor: actor,
                        status: 'force_released',
                        acquired_at: nowIso,
                        last_heartbeat_at: nowIso,
                        expires_at: nowIso,
                        released_at: nowIso,
                        unclean_exit_flag: false,
                    });
                }
                return { rows: [] };
            }
            const [
                accountId,
                deviceId,
                tokenHash,
                fencingToken,
                machineId,
                hostname,
                pid,
                actor,
                nowIso,
                expiresIso,
                uncleanFlag,
            ] = params;
            const nextRow = {
                account_id: accountId,
                device_id: deviceId,
                lease_token_hash: tokenHash,
                fencing_token: Number(fencingToken),
                holder_machine_id: machineId,
                holder_hostname: hostname,
                holder_pid: pid,
                holder_actor: actor,
                status: 'active',
                acquired_at: nowIso,
                last_heartbeat_at: nowIso,
                expires_at: expiresIso,
                released_at: null,
                unclean_exit_flag: Boolean(uncleanFlag),
            };
            const existing = state.account_leases.find((l) => l.account_id === accountId);
            if (existing) Object.assign(existing, nextRow);
            else state.account_leases.push(nextRow);
            return { rows: [] };
        }
        if (norm.startsWith("UPDATE vault.account_leases SET status = 'released'")) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            if (row) {
                row.status = 'released';
                row.lease_token_hash = null;
                row.released_at = params[1];
                row.unclean_exit_flag = false;
            }
            return { rows: [] };
        }

        // Resource leases (vault.resource_leases — 8c6e27f)
        if (norm.startsWith('INSERT INTO vault.resource_leases (')) {
            const [key, tokenHash, machineId, hostname, pid, actor, metaJson, nowArg, expiresArg] = params;
            const nowMs = typeof expiresArg === 'string' ? Date.parse(nowArg) : nowFn().getTime();
            const nowIso = typeof expiresArg === 'string' ? nowArg : new Date(nowMs).toISOString();
            const expIso = typeof expiresArg === 'string'
                ? expiresArg
                : new Date(nowMs + Number(nowArg) * 1000).toISOString();
            const existing = state.resource_leases.find((r) => r.resource_key === key);
            if (!existing) {
                const created = {
                    resource_key: key,
                    lease_token_hash: tokenHash,
                    fencing_token: 1,
                    holder_machine_id: machineId,
                    holder_hostname: hostname,
                    holder_pid: pid,
                    holder_actor: actor,
                    meta_json: typeof metaJson === 'string' ? JSON.parse(metaJson) : (metaJson || {}),
                    acquired_at: nowIso,
                    last_heartbeat_at: nowIso,
                    expires_at: expIso,
                };
                state.resource_leases.push(created);
                return {
                    rows: [{
                        resource_key: created.resource_key,
                        fencing_token: created.fencing_token,
                        expires_at: created.expires_at,
                        holder_machine_id: created.holder_machine_id,
                    }],
                };
            }
            if (Date.parse(existing.expires_at) <= nowMs) {
                existing.lease_token_hash = tokenHash;
                existing.fencing_token = Number(existing.fencing_token || 0) + 1;
                existing.holder_machine_id = machineId;
                existing.holder_hostname = hostname;
                existing.holder_pid = pid;
                existing.holder_actor = actor;
                existing.meta_json = typeof metaJson === 'string' ? JSON.parse(metaJson) : (metaJson || {});
                existing.acquired_at = nowIso;
                existing.last_heartbeat_at = nowIso;
                existing.expires_at = expIso;
                return {
                    rows: [{
                        resource_key: existing.resource_key,
                        fencing_token: existing.fencing_token,
                        expires_at: existing.expires_at,
                        holder_machine_id: existing.holder_machine_id,
                    }],
                };
            }
            return { rows: [] };
        }
        if (norm === 'SELECT * FROM vault.resource_leases WHERE resource_key = $1') {
            const row = state.resource_leases.find((r) => r.resource_key === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('UPDATE vault.resource_leases SET last_heartbeat_at =')) {
            const [resourceKey, tokenHash, fencingToken, machineId, arg5, arg6] = params;
            const nowMs = typeof arg6 === 'string' ? Date.parse(arg5) : nowFn().getTime();
            const nowIso = typeof arg6 === 'string' ? arg5 : new Date(nowMs).toISOString();
            const expIso = typeof arg6 === 'string' ? arg6 : new Date(nowMs + Number(arg5) * 1000).toISOString();
            const row = state.resource_leases.find((r) => r.resource_key === resourceKey);
            if (
                row
                && row.lease_token_hash === tokenHash
                && Date.parse(row.expires_at) > nowMs
                && (fencingToken === null || fencingToken === undefined || Number(row.fencing_token) === Number(fencingToken))
                && (machineId === null || machineId === undefined || row.holder_machine_id === machineId)
            ) {
                row.last_heartbeat_at = nowIso;
                row.expires_at = expIso;
                return {
                    rows: [{
                        resource_key: row.resource_key,
                        fencing_token: row.fencing_token,
                        expires_at: row.expires_at,
                        holder_machine_id: row.holder_machine_id,
                    }],
                };
            }
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.resource_leases SET lease_token_hash = $5')) {
            const [resourceKey, tokenHash, fencingToken, machineId, scrubbedHash, pastIso] = params;
            const row = state.resource_leases.find((r) => r.resource_key === resourceKey);
            if (
                row
                && row.lease_token_hash === tokenHash
                && (fencingToken === null || fencingToken === undefined || Number(row.fencing_token) === Number(fencingToken))
                && (machineId === null || machineId === undefined || row.holder_machine_id === machineId)
            ) {
                row.lease_token_hash = scrubbedHash;
                row.expires_at = pastIso || '1970-01-01T00:00:00.000Z';
                return { rows: [{ resource_key: row.resource_key }] };
            }
            return { rows: [] };
        }

        // Devices & snapshots (including v2 identity_sha256 & spec_schema_version)
        if (norm.startsWith('SELECT device_id') && norm.includes('FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [{ device_id: row.device_id, account_id: row.account_id }] : [] };
        }
        if (norm.startsWith('SELECT account_id FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [{ account_id: row.account_id }] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE device_id = $1 AND (account_id IS NULL OR account_id = $2::uuid)')) {
            const row = state.devices.find((d) => d.device_id === params[0] && (!d.account_id || d.account_id === params[1]));
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE account_id = $1::uuid ORDER BY updated_at DESC LIMIT 1')) {
            const rows = state.devices
                .filter((d) => d.account_id === params[0])
                .sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at)));
            return { rows: rows[0] ? [cloneVal(rows[0])] : [] };
        }
        if (norm.startsWith('UPDATE vault.devices SET account_id = COALESCE')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            if (row) {
                row.account_id = row.account_id ?? params[1];
                row.storage_mode = params[2];
                row.device_model = params[3] ?? row.device_model;
                row.os = params[4] ?? row.os;
                row.resolved_locale = params[5] ?? row.resolved_locale;
                row.resolved_timezone = params[6] ?? row.resolved_timezone;
                row.exit_sn_origin = params[7] ?? row.exit_sn_origin;
                row.camoufox_version = params[8] ?? row.camoufox_version;
                row.profile_spec_enc = cloneVal(params[9]);
                row.iv = cloneVal(params[10]);
                row.auth_tag = cloneVal(params[11]);
                row.wrapped_dek = cloneVal(params[12]);
                row.kek_version = Number(params[13]);
                row.spec_sha256 = params[14];
                row.spec_version = Number(row.spec_version || 1) + 1;
                row.updated_at = params[15];
                row.identity_sha256 = params[16] ?? row.identity_sha256 ?? null;
                row.spec_schema_version = Number(params[17] || row.spec_schema_version || 1);
            }
            return { rows: [] };
        }
        if (norm.startsWith('INSERT INTO vault.devices (')) {
            state.devices.push({
                device_id: params[0],
                account_id: params[1],
                storage_mode: params[2],
                device_model: params[3],
                os: params[4],
                resolved_locale: params[5],
                resolved_timezone: params[6],
                exit_sn_origin: params[7],
                camoufox_version: params[8],
                profile_spec_enc: cloneVal(params[9]),
                iv: cloneVal(params[10]),
                auth_tag: cloneVal(params[11]),
                wrapped_dek: cloneVal(params[12]),
                kek_version: Number(params[13]),
                spec_sha256: params[14],
                spec_version: 1,
                identity_sha256: params[16] ?? null,
                spec_schema_version: Number(params[17] || 1),
                latest_snapshot_id: null,
                good_snapshot_id: null,
                created_at: params[15],
                updated_at: params[15],
            });
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.devices SET latest_snapshot_id =')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            if (row) {
                row.latest_snapshot_id = params[1];
                row.good_snapshot_id = params[2];
                row.updated_at = params[3];
                if (params[4] !== undefined && params[4] !== null) row.identity_sha256 = params[4];
                if (params[5] !== undefined && params[5] !== null) row.camoufox_version = params[5];
            }
            return { rows: [] };
        }

        if (norm.includes('MAX(revision), 0) AS max_rev FROM vault.device_snapshots WHERE device_id = $1')) {
            const snaps = state.device_snapshots.filter((s) => s.device_id === params[0]);
            const maxRev = snaps.reduce((m, s) => Math.max(m, Number(s.revision || 0)), 0);
            return { rows: [{ max_rev: maxRev }] };
        }
        if (norm.startsWith('SELECT id, content_sha256, login_cookie_count FROM vault.device_snapshots WHERE id = $1::uuid')) {
            const row = state.device_snapshots.find((s) => s.id === params[0]);
            return {
                rows: row ? [{ id: row.id, content_sha256: row.content_sha256, login_cookie_count: row.login_cookie_count }] : [],
            };
        }
        if (norm.startsWith('SELECT * FROM vault.device_snapshots WHERE id = $1::uuid')) {
            const row = state.device_snapshots.find((s) => s.id === params[0]);
            return { rows: row ? [cloneVal(row)] : [] };
        }
        if (norm.startsWith('INSERT INTO vault.device_snapshots (')) {
            if (state.device_snapshots.some((s) => s.device_id === params[1] && s.revision === Number(params[2]))) {
                throw makePgError('duplicate key value violates unique constraint "device_snapshots_device_id_revision_key"', '23505');
            }
            state.device_snapshots.push({
                id: params[0],
                device_id: params[1],
                revision: Number(params[2]),
                snapshot_kind: params[3],
                blob_key: params[4],
                content_sha256: params[5],
                raw_bytes: Number(params[6]),
                cipher_bytes: Number(params[7]),
                wrapped_dek: cloneVal(params[8]),
                iv: cloneVal(params[9]),
                auth_tag: cloneVal(params[10]),
                kek_version: Number(params[11]),
                total_cookie_count: Number(params[12]),
                login_cookie_count: Number(params[13]),
                uploaded_by_machine_id: params[14],
                lease_fencing_token: params[15],
                created_at: params[16],
            });
            return { rows: [] };
        }

        // reconcileDigest
        if (norm.includes('AS password_fp') && norm.includes('AS latest_revision')) {
            const sorted = [...state.accounts].sort((a, b) => a.email.toLowerCase().localeCompare(b.email.toLowerCase()));
            const rows = sorted.map((a) => {
                const pw = state.account_credentials.find((c) => c.account_id === a.id && c.cred_type === 'password' && c.is_current);
                const totpRow = state.account_credentials.find((c) => c.account_id === a.id && c.cred_type === 'totp_secret' && c.is_current);
                const otpRow = state.account_credentials.find((c) => c.account_id === a.id && c.cred_type === 'otpauth_uri' && c.is_current);
                const ot = state.account_oauth_tokens.find((t) => t.account_id === a.id && t.provider === 'antigravity' && t.is_current);
                const latestRev = a.primary_device_id
                    ? state.device_snapshots
                        .filter((s) => s.device_id === a.primary_device_id)
                        .reduce((m, s) => Math.max(m, Number(s.revision || 0)), 0)
                    : 0;
                return {
                    account_id: a.id,
                    email: a.email.toLowerCase(),
                    primary_device_id: a.primary_device_id,
                    last_checked_at: a.last_checked_at,
                    password_fp: pw?.fingerprint_sha256 || null,
                    totp_fp: totpRow?.fingerprint_sha256 || otpRow?.fingerprint_sha256 || null,
                    rt_fp: ot?.fingerprint_sha256 || null,
                    latest_revision: latestRev,
                };
            });
            return { rows };
        }

        throw new Error(`Unhandled SQL in VaultChaosPgSimulator: ${norm}`);
    }

    function snapshotState(src) {
        return {
            tables: new Set(src.tables),
            cols: { ...src.cols },
            accounts: cloneVal(src.accounts),
            account_credentials: cloneVal(src.account_credentials),
            account_oauth_tokens: cloneVal(src.account_oauth_tokens),
            devices: cloneVal(src.devices),
            device_snapshots: cloneVal(src.device_snapshots),
            account_events: cloneVal(src.account_events),
            phone_usage_events: cloneVal(src.phone_usage_events),
            account_leases: cloneVal(src.account_leases),
            resource_leases: cloneVal(src.resource_leases),
            machine_tokens: cloneVal(src.machine_tokens),
            audit_logs: cloneVal(src.audit_logs),
            seq: { ...src.seq },
        };
    }

    async function query(sql, params = []) {
        return executeSql(committed, sql, params, false);
    }

    async function withTransaction(fn) {
        let unlock;
        const prev = txChain;
        txChain = new Promise((resolve) => { unlock = resolve; });
        await prev;
        try {
            checkFaults('BEGIN', [], true);
            stats.begins += 1;
            const draft = snapshotState(committed);
            const txClient = {
                query: (sql, params = []) => executeSql(draft, sql, params, true),
            };
            try {
                const res = await fn(txClient);
                checkFaults('COMMIT', [], true);
                committed = draft;
                stats.commits += 1;
                return res;
            } catch (err) {
                stats.rollbacks += 1;
                throw err;
            }
        } finally {
            unlock();
        }
    }

    return {
        query,
        withTransaction,
        close: async () => {},
        addFaultRule,
        clearFaultRules,
        getState: () => snapshotState(committed),
        stats,
    };
}

// Loopback 127.0.0.1 HTTP harness hosting real createAccountVaultRouteHandler + fault interceptor
async function startLoopbackVaultServer({ vaultStore, interceptor = null }) {
    const sockets = new Set();
    const sendJson = (res, status, payload, extraHeaders = {}) => {
        if (res.writableEnded || res.destroyed) return;
        const body = JSON.stringify(payload);
        res.writeHead(status, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': Buffer.byteLength(body),
            ...extraHeaders,
        });
        res.end(body);
    };
    const readJsonBody = (req, maxBytes = 4 * 1024 * 1024) => new Promise((resolve, reject) => {
        const chunks = [];
        let bytes = 0;
        req.on('data', (chunk) => {
            bytes += chunk.length;
            if (bytes > maxBytes) {
                const err = new Error('Payload too large');
                err.statusCode = 413;
                reject(err);
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('error', reject);
        req.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8').trim();
            if (!raw) {
                resolve({});
                return;
            }
            try {
                resolve(JSON.parse(raw));
            } catch {
                const err = new Error('Invalid JSON body');
                err.statusCode = 400;
                err.code = cloudContract.VAULT_ERROR_CODES.INVALID_INPUT;
                reject(err);
            }
        });
    });

    const routeHandler = createAccountVaultRouteHandler({
        vaultStore,
        cloudDb: null,
        sendJson,
        readJsonBody,
        extractSessionToken: () => null,
    });

    const server = http.createServer(async (req, res) => {
        try {
            const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
            if (typeof interceptor === 'function') {
                const handled = await interceptor({ req, res, pathname: reqUrl.pathname, sendJson });
                if (handled) return;
            }
            const handled = await routeHandler(req, res, reqUrl.pathname, '127.0.0.1');
            if (!handled && !res.writableEnded) {
                sendJson(res, 404, { error: 'Not found', code: 'not_found' });
            }
        } catch (err) {
            if (!res.writableEnded && !res.destroyed) {
                sendJson(res, 500, { error: err?.message || 'server_error', code: 'vault_internal_error' });
            }
        }
    });

    server.on('connection', (sock) => {
        sockets.add(sock);
        sock.on('close', () => sockets.delete(sock));
    });

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => resolve());
    });

    const close = async () => {
        for (const s of [...sockets]) {
            try { s.destroy(); } catch { /* ignore */ }
        }
        sockets.clear();
        await new Promise((resolve) => server.close(() => resolve()));
        trackedServers.delete(close);
    };
    trackedServers.add(close);

    const addr = server.address();
    return {
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close,
    };
}

// ===========================================================================
// SUBTEST 0: state-dir.mjs Isolation & Precedence Chaos
// ===========================================================================
test(`Chaos 0 (seed=${CHAOS_SEED}): state-dir.mjs strict isolation guard & env override precedence matrix`, () => {
    assert.equal(resolveRepoRoot(), REPO_ROOT);
    assertInsideTmpRoot('resolveFarmStateDir()', resolveFarmStateDir());
    assertInsideTmpRoot('resolveVaultClientStateDir()', resolveVaultClientStateDir());
    assertInsideTmpRoot('resolveAccountProfilesDir()', resolveAccountProfilesDir());
    assertInsideTmpRoot('resolveLockDir()', resolveLockDir());
    assertInsideTmpRoot('PHONE_USAGE_FILE', PHONE_USAGE_FILE);

    const rng = createRng(deriveSubSeed(CHAOS_SEED, 'state-dir'));
    for (let i = 0; i < 40; i += 1) {
        const useCreator = rng() < 0.5;
        const useVault = rng() < 0.5;
        const useStorage = rng() < 0.5;
        const useProfiles = rng() < 0.5;
        const useFarm = rng() < 0.5;
        const useLock = rng() < 0.5;

        const cDir = path.join(tmpRoot, `sd-creator-${i}`);
        const vDir = path.join(tmpRoot, `sd-vault-${i}`);
        const sDir = path.join(tmpRoot, `sd-storage-${i}`);
        const pDir = path.join(tmpRoot, `sd-profiles-${i}`);
        const fDir = path.join(tmpRoot, `sd-farm-${i}`);
        const lDir = path.join(tmpRoot, `sd-lock-${i}`);

        const synthEnv = {
            GMAIL_CREATOR_STATE_DIR: useCreator ? `  ${cDir}  ` : '   ',
            CAMOUFOX_VAULT_STATE_DIR: useVault ? vDir : '',
            CAMOUFOX_STORAGE_DIR: useStorage ? sDir : undefined,
            CAMOUFOX_PROFILES_DIR: useProfiles ? pDir : null,
            CAMOUFOX_FARM_STATE_DIR: useFarm ? fDir : '',
            CAMOUFOX_LOCK_DIR: useLock ? lDir : '  ',
        };

        const gotVault = resolveVaultClientStateDir(synthEnv);
        if (useCreator) assert.equal(gotVault, path.resolve(cDir));
        else if (useVault) assert.equal(gotVault, path.resolve(vDir));
        else assert.equal(gotVault, path.join(os.homedir(), '.local', 'state', 'gmail-account-creator'));

        const gotProfiles = resolveAccountProfilesDir(synthEnv);
        if (useStorage) assert.equal(gotProfiles, path.resolve(sDir));
        else if (useProfiles) assert.equal(gotProfiles, path.resolve(pDir));
        else assert.equal(gotProfiles, path.join(gotVault, 'profiles'));

        const gotFarm = resolveFarmStateDir(synthEnv);
        if (useFarm) assert.equal(gotFarm, path.resolve(fDir));
        else assert.equal(gotFarm, path.join(REPO_ROOT, 'farm', 'state'));

        assert.equal(resolveFarmStateFile('', synthEnv), gotFarm);
        assert.equal(resolveFarmStateFile('accounts-2fa.jsonl', synthEnv), path.join(gotFarm, 'accounts-2fa.jsonl'));

        const gotLock = resolveLockDir(synthEnv);
        if (useLock) assert.equal(gotLock, path.resolve(lDir));
        else assert.equal(gotLock, path.join(gotFarm, 'locks'));
    }
});

// ===========================================================================
// SUBTEST 1: resource-lock.mjs File Backend High-Contention Lease Storm (§10)
// ===========================================================================
test(`Chaos 1 (seed=${CHAOS_SEED}): resource-lock.mjs file backend deadlock-free multi-resource storm, TTL takeover, dead-PID reclamation & live-PID rejection`, async () => {
    const rng = createRng(deriveSubSeed(CHAOS_SEED, 'reslock-file-storm'));
    const stormLockDir = makeTempSubdir('file-lock-storm-');
    const fileEnv = {
        ...process.env,
        CAMOUFOX_LOCK_BACKEND: 'file',
        CAMOUFOX_LOCK_DIR: stormLockDir,
    };

    assert.equal(resolveLockBackend({ env: fileEnv }), 'file');

    // --- 1A. Dead-PID stale lock reclamation vs Cross-Host PID preservation vs Live-PID rejection ---
    const deadPid = await spawnShortLivedDeadPid();
    const liveChild = await spawnLiveSleeperProcess();
    try {
        const keyDeadSameHost = lockKeys.smsDevice('DEV_DEAD_LOCAL');
        const hashDeadSame = crypto.createHash('sha1').update(keyDeadSameHost).digest('hex');
        const fileDeadSame = path.join(stormLockDir, `${hashDeadSame}.lock`);
        fs.writeFileSync(
            fileDeadSame,
            JSON.stringify({
                key: keyDeadSameHost,
                token: 'stale-dead-pid-token',
                pid: deadPid,
                host: os.hostname(),
                createdAt: Date.now() - 1000,
                expiresAt: Date.now() + 600_000, // Unexpired TTL, but PID is dead on same host!
            }),
            { mode: 0o600 }
        );

        const reclaimedDead = await acquireResource(keyDeadSameHost, {
            lockDir: stormLockDir,
            env: fileEnv,
            waitMs: 0,
            ttlMs: 30_000,
        });
        assert.ok(reclaimedDead, 'Dead local PID lock must be immediately reclaimed even before TTL expiry');
        assert.notEqual(reclaimedDead.token, 'stale-dead-pid-token');
        await reclaimedDead.release();

        // Cross-host lock with the same dead PID number must NOT be reclaimed while TTL is unexpired
        const keyRemoteHost = lockKeys.tunnel('SN_REMOTE_HOST_LIVE_TTL');
        const hashRemote = crypto.createHash('sha1').update(keyRemoteHost).digest('hex');
        const fileRemote = path.join(stormLockDir, `${hashRemote}.lock`);
        fs.writeFileSync(
            fileRemote,
            JSON.stringify({
                key: keyRemoteHost,
                token: 'remote-host-active-token',
                pid: deadPid,
                host: 'other-tp5-node.internal',
                createdAt: Date.now(),
                expiresAt: Date.now() + 60_000,
            }),
            { mode: 0o600 }
        );
        const remoteContend = await acquireResource(keyRemoteHost, {
            lockDir: stormLockDir,
            env: fileEnv,
            waitMs: 0,
        });
        assert.equal(remoteContend, null, 'Unexpired lock from another hostname must not be reclaimed via local PID check');
        fs.rmSync(fileRemote, { force: true });

        // Live local PID with unexpired TTL must reject contenders
        const keyLiveLocal = lockKeys.exitIp('198.51.100.200');
        const hashLive = crypto.createHash('sha1').update(keyLiveLocal).digest('hex');
        const fileLive = path.join(stormLockDir, `${hashLive}.lock`);
        fs.writeFileSync(
            fileLive,
            JSON.stringify({
                key: keyLiveLocal,
                token: 'live-child-token',
                pid: liveChild.pid,
                host: os.hostname(),
                createdAt: Date.now(),
                expiresAt: Date.now() + 60_000,
            }),
            { mode: 0o600 }
        );
        const liveRejected = await acquireResource(keyLiveLocal, {
            lockDir: stormLockDir,
            env: fileEnv,
            waitMs: 50,
        });
        assert.equal(liveRejected, null, 'Live local PID lock must reject contenders');

        // Kill live child -> immediate dead-PID reclamation without waiting 60s TTL!
        await liveChild.kill();
        const afterKillReclaimed = await acquireResource(keyLiveLocal, {
            lockDir: stormLockDir,
            env: fileEnv,
            waitMs: 0,
        });
        assert.ok(afterKillReclaimed, 'Lock must be immediately reclaimable once holding child process exits');
        await afterKillReclaimed.release();

        // TTL expiry takeover & stale release token fencing: old handle.release() must NOT delete new holder's lock!
        const keyTtl = lockKeys.smsDevice('DEV_TTL_FENCE');
        const expiredHolder = await acquireResource(keyTtl, {
            lockDir: stormLockDir,
            env: fileEnv,
            ttlMs: 1000,
            waitMs: 0,
        });
        assert.ok(expiredHolder);
        // Fast-forward lock file expiresAt by rewriting expired timestamp to simulate TTL lapse deterministically,
        // AND also verify real wall-clock waitMs takeover on a 1000ms TTL lock.
        const recExpired = JSON.parse(fs.readFileSync(expiredHolder.path, 'utf8'));
        recExpired.expiresAt = Date.now() - 10;
        fs.writeFileSync(expiredHolder.path, JSON.stringify(recExpired), { mode: 0o600 });

        const takeoverHolder = await acquireResource(keyTtl, {
            lockDir: stormLockDir,
            env: fileEnv,
            ttlMs: 30_000,
            waitMs: 0,
        });
        assert.ok(takeoverHolder, 'Expired TTL lock must be taken over cleanly');
        assert.notEqual(takeoverHolder.token, expiredHolder.token);

        // Old holder runs late finally release() -> must NOT delete takeoverHolder's lock file!
        await expiredHolder.release();
        assert.equal(fs.existsSync(takeoverHolder.path), true, 'Stale handle release() must not delete new holder lock');
        const thirdAttempt = await acquireResource(keyTtl, {
            lockDir: stormLockDir,
            env: fileEnv,
            waitMs: 0,
        });
        assert.equal(thirdAttempt, null, 'New holder lock must remain exclusive after stale handle release()');
        await takeoverHolder.release();
        assert.equal(fs.existsSync(takeoverHolder.path), false);
    } finally {
        await liveChild.kill();
    }

    // --- 1B. High-Contention Multi-Resource Lease Storm (AGENTS.md §10) ---
    // Small pool of 4 tunnels, 3 exit IPs (note: 2 tunnels can share 1 exit IP!), and 4 SMS devices
    // (shared across 'send' and 'receive' tasks) to force heavy multi-resource overlap & contention.
    const tunnels = ['SN_T1', 'SN_T2', 'SN_T3', 'SN_T4'];
    const exitIps = ['203.0.113.10', '203.0.113.11', '203.0.113.12'];
    const smsDevices = ['F2MTV20PHG01', 'F2MTV20PHG02', 'F2MTV20PHG03', 'F2MTV20PHG04'];

    const activeOracle = new Map(); // resourceKey -> workerTag
    let totalAcquires = 0;
    let totalContended = 0;
    let maxConcurrentHolders = 0;
    const activeWorkerSet = new Set();

    const workerCount = 20;
    const iterationsPerWorker = 8;

    await Promise.all(
        Array.from({ length: workerCount }, async (_, wIdx) => {
            const wRng = createRng(deriveSubSeed(CHAOS_SEED, `file-worker-${wIdx}`));
            for (let iter = 0; iter < iterationsPerWorker; iter += 1) {
                const sn = pick(wRng, tunnels);
                const ip = pick(wRng, exitIps);
                const dev = pick(wRng, smsDevices);
                const smsRole = wRng() < 0.5 ? 'send-sms' : 'receive-otp';

                // Randomize input key order + occasional duplicate keys to prove deadlock-free canonical sorting
                const rawKeys = shuffle(wRng, [
                    lockKeys.tunnel(sn),
                    lockKeys.exitIp(ip),
                    lockKeys.smsDevice(dev),
                    ...(wRng() < 0.3 ? [lockKeys.smsDevice(dev)] : []),
                ]);

                const waitMs = wRng() < 0.75 ? 0 : 230;
                let handles = null;
                try {
                    handles = await acquireResources(rawKeys, {
                        lockDir: stormLockDir,
                        env: fileEnv,
                        ttlMs: 15_000,
                        waitMs,
                        meta: { worker: wIdx, iter, smsRole },
                    });

                    if (!handles) {
                        totalContended += 1;
                        continue;
                    }

                    totalAcquires += 1;
                    assert.equal(handles.length, 3, 'Must atomically acquire all 3 unique resource namespaces');

                    const workerTag = `w${wIdx}#${iter}(${smsRole})`;
                    for (const h of handles) {
                        assert.equal(
                            activeOracle.has(h.key),
                            false,
                            `EXCLUSIVITY VIOLATION on ${h.key}: held by ${activeOracle.get(h.key)} and ${workerTag}`
                        );
                        activeOracle.set(h.key, workerTag);
                    }
                    activeWorkerSet.add(workerTag);
                    if (activeWorkerSet.size > maxConcurrentHolders) {
                        maxConcurrentHolders = activeWorkerSet.size;
                    }

                    // Hold lock across async boundary to force real interleaving contention
                    await new Promise((r) => setTimeout(r, randInt(wRng, 1, 8)));

                    for (const h of handles) {
                        assert.equal(activeOracle.get(h.key), workerTag);
                    }
                } finally {
                    if (handles) {
                        const workerTag = `w${wIdx}#${iter}(${smsRole})`;
                        activeWorkerSet.delete(workerTag);
                        for (const h of handles) {
                            activeOracle.delete(h.key);
                        }
                        await releaseResources(handles);
                    }
                }
            }
        })
    );

    assert.ok(totalAcquires >= 15, `Expected meaningful successful acquires in storm, got ${totalAcquires}`);
    assert.ok(totalContended >= 10, `Expected real contention rejections in storm, got ${totalContended}`);
    assert.equal(activeOracle.size, 0);
    const remainingLockFiles = fs.readdirSync(stormLockDir).filter((f) => f.endsWith('.lock'));
    assert.equal(remainingLockFiles.length, 0, `Clean finally release must leave 0 .lock files, left: ${remainingLockFiles}`);
});

// ===========================================================================
// SUBTEST 2: Cross-Host PG Vault Resource Leases Storm via Loopback HTTP
// ===========================================================================
test(`Chaos 2 (seed=${CHAOS_SEED}): resource-lock.mjs <-> AccountVaultClient <-> HTTP Routes <-> AccountVaultStore PG resource_leases storm`, async () => {
    const rng = createRng(deriveSubSeed(CHAOS_SEED, 'reslock-vault-pg'));
    const subDir = makeTempSubdir('vault-pg-reslock-');
    let virtualNowMs = Date.parse('2026-12-17T01:00:00.000Z');
    const nowFn = () => new Date(virtualNowMs);

    const db = createVaultChaosPgSimulator({ nowFn, rng });
    const kekRing = generateKekRing();
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(subDir, 'blobs') });
    const vaultStore = createAccountVaultStore({ db, kekRing, blobStore, nowFn });
    await vaultStore.runMigrations();

    const srv = await startLoopbackVaultServer({ vaultStore });
    try {
        const scopes = [
            cloudContract.VAULT_SCOPES.LEASES_ACQUIRE,
            cloudContract.VAULT_SCOPES.ACCOUNTS_READ,
            cloudContract.VAULT_SCOPES.ACCOUNTS_WRITE,
        ];
        const tokMac = (await vaultStore.createMachineToken({
            name: 'mac-studio-lock',
            machineId: 'mac-studio-01',
            scopes,
        })).token;
        const tokTp5 = (await vaultStore.createMachineToken({
            name: 'tp5-worker-lock',
            machineId: 'tp5-worker-01',
            scopes,
        })).token;

        const stateMac = path.join(subDir, 'state-mac');
        const stateTp5 = path.join(subDir, 'state-tp5');
        saveVaultClientConfig(stateMac, { mode: 'server', serverUrl: srv.baseUrl, machineId: 'mac-studio-01', machineToken: tokMac });
        saveVaultClientConfig(stateTp5, { mode: 'server', serverUrl: srv.baseUrl, machineId: 'tp5-worker-01', machineToken: tokTp5 });

        const clientMac = createAccountVaultClient({ stateDir: stateMac });
        const clientTp5 = createAccountVaultClient({ stateDir: stateTp5 });

        // Auto-detection from stateDir vault-client.json selects 'vault' backend
        assert.equal(resolveLockBackend({ stateDir: stateMac, env: {} }), 'vault');

        // Secret keys in resource lease meta must be rejected fail-closed
        await assert.rejects(
            () => vaultStore.acquireResourceLeases({
                keys: ['tunnel:SN_SECRET_META'],
                ttlSec: 30,
                holderMachineId: 'mac-studio-01',
                meta: { password: 'MUST_REJECT_META_SECRET' },
            }),
            (err) => err?.code === cloudContract.VAULT_ERROR_CODES.SECRET_REJECTED || err?.statusCode === 400
        );

        // Cross-host concurrent storm across Mac & tp5 clients over real loopback HTTP
        const tunnels = ['SN_PG_1', 'SN_PG_2', 'SN_PG_3'];
        const ips = ['198.51.100.51', '198.51.100.52'];
        const smsDevs = ['SMS_PG_1', 'SMS_PG_2', 'SMS_PG_3'];
        const liveHeld = new Map();
        const lastFencingByKey = new Map();
        let vaultWins = 0;
        let vaultConflicts = 0;

        await Promise.all(
            Array.from({ length: 14 }, async (_, idx) => {
                const wRng = createRng(deriveSubSeed(CHAOS_SEED, `vault-lock-w-${idx}`));
                const client = idx % 2 === 0 ? clientMac : clientTp5;
                for (let step = 0; step < 5; step += 1) {
                    const reqKeys = shuffle(wRng, [
                        lockKeys.tunnel(pick(wRng, tunnels)),
                        lockKeys.exitIp(pick(wRng, ips)),
                        lockKeys.smsDevice(pick(wRng, smsDevs)),
                    ]);
                    let handles = null;
                    try {
                        handles = await acquireResources(reqKeys, {
                            vaultClient: client,
                            ttlMs: 30_000,
                            waitMs: 0,
                            heartbeatMs: 60_000,
                            actor: idx % 2 === 0 ? 'mac-runner' : 'tp5-batch',
                        });
                        if (!handles) {
                            vaultConflicts += 1;
                            continue;
                        }
                        vaultWins += 1;
                        assert.equal(handles.length, 3);
                        for (const h of handles) {
                            assert.equal(h.backend, 'vault');
                            assert.equal(liveHeld.has(h.key), false, `PG lease double-grant on ${h.key}`);
                            const prevFence = lastFencingByKey.get(h.key) || 0;
                            assert.ok(
                                h.fencingToken > prevFence,
                                `Fencing token for ${h.key} must increase monotonically (${prevFence} -> ${h.fencingToken})`
                            );
                            lastFencingByKey.set(h.key, h.fencingToken);
                            liveHeld.set(h.key, `w${idx}:${step}`);
                        }
                        await new Promise((r) => setTimeout(r, randInt(wRng, 1, 6)));
                    } finally {
                        if (handles) {
                            for (const h of handles) liveHeld.delete(h.key);
                            await releaseResources(handles);
                        }
                    }
                }
            })
        );

        assert.ok(vaultWins >= 8, `Expected >= 8 successful cross-host PG lease acquisitions, got ${vaultWins}`);
        assert.ok(vaultConflicts >= 5, `Expected >= 5 cross-host PG lease conflicts, got ${vaultConflicts}`);
        assert.equal(liveHeld.size, 0);

        // TTL expiry takeover + stale holder heartbeat revocation (409 vault_lease_revoked)
        const ttlKey = lockKeys.smsDevice('SMS_PG_EXPIRY');
        const macHandles = await acquireResources([ttlKey], {
            vaultClient: clientMac,
            ttlMs: 10_000,
            waitMs: 0,
            heartbeatMs: 60_000,
        });
        assert.equal(macHandles.length, 1);
        const fence1 = macHandles[0].fencingToken;

        // Advance virtual clock past 10s TTL -> tp5 takes over with fencingToken = fence1 + 1
        virtualNowMs += 15_000;
        const tp5Handles = await acquireResources([ttlKey], {
            vaultClient: clientTp5,
            ttlMs: 30_000,
            waitMs: 0,
            heartbeatMs: 60_000,
        });
        assert.equal(tp5Handles.length, 1);
        assert.equal(tp5Handles[0].fencingToken, fence1 + 1);

        // Stale Mac heartbeat must be rejected with 409 vault_lease_revoked
        await assert.rejects(
            () => clientMac.heartbeatResourceLeases({
                leases: [{
                    resourceKey: ttlKey,
                    leaseToken: macHandles[0].leaseToken,
                    fencingToken: fence1,
                }],
                ttlSec: 30,
            }),
            (err) => err?.status === 409 && err?.code === cloudContract.VAULT_ERROR_CODES.LEASE_REVOKED
        );

        // Stale Mac release must NOT release tp5's active lease
        await releaseResources(macHandles);
        const tp5Hb = await clientTp5.heartbeatResourceLeases({
            leases: [{
                resourceKey: ttlKey,
                leaseToken: tp5Handles[0].leaseToken,
                fencingToken: tp5Handles[0].fencingToken,
            }],
            ttlSec: 30,
        });
        assert.equal(tp5Hb.ok, true);
        await releaseResources(tp5Handles);
    } finally {
        await srv.close();
    }
});

// ===========================================================================
// SUBTEST 3: ProfileSpecV2 Canonical Digest, Mac <-> tp5 Parity & Migration Fuzzing
// ===========================================================================
test(`Chaos 3 (seed=${CHAOS_SEED}): ProfileSpecV2 canonical digest stability, Mac<->tp5 parity & corrupted/legacy spec migration fuzzing`, () => {
    const rng = createRng(deriveSubSeed(CHAOS_SEED, 'profile-spec-v2-fuzz'));
    const subDir = makeTempSubdir('profile-spec-fuzz-');

    // Deep recursive key-shuffler to prove canonical digest invariance
    function permuteObjectKeysDeep(val) {
        if (Array.isArray(val)) return val.map((item) => permuteObjectKeysDeep(item));
        if (val && typeof val === 'object' && !(val instanceof Date)) {
            const out = {};
            for (const k of shuffle(rng, Object.keys(val))) {
                out[k] = permuteObjectKeysDeep(val[k]);
            }
            return out;
        }
        return val;
    }

    const osAliasGroups = [
        { canonical: 'windows', aliases: ['win', 'WIN32', 'Windows', '  windows '] },
        { canonical: 'macos', aliases: ['mac', 'darwin', 'OSX', 'macOS'] },
        { canonical: 'linux', aliases: ['lin', 'ubuntu', 'Linux'] },
    ];
    const secretKeysPool = [
        'password', 'passwd', 'PASSWD', 'totpSecret', 'totp_secret', 'otpauthUri', 'otpauth_uri',
        'refresh_token', 'refreshToken', 'access_token', 'accessToken', 'id_token', 'idToken',
        'token', 'cookies', 'storageState', 'storage_state', 'secret', 'apiKey', 'API_KEY',
        'leaseToken', 'lease_token', 'machineToken', 'knockToken', 'kek', 'dek',
        'proxyPassword', 'proxy_password', 'wireguardConfig', 'wireguard_config', 'privateKey', 'private_key',
    ];
    const localPathKeysPool = ['profileDir', 'storageStatePath', 'userDataDir', 'nativeDir', 'trafficDir'];

    // 200 seeded trials: key-order permutations, OS aliases, nested forbidden/local-path stripping,
    // legacy V1 -> V2 equivalence, and Mac <-> tp5 path rewriting across both contracts
    for (let trial = 0; trial < 200; trial += 1) {
        const osGroup = pick(rng, osAliasGroups);
        const aliasA = pick(rng, osGroup.aliases);
        const aliasB = pick(rng, osGroup.aliases);
        const major = randInt(rng, 135, 150);
        const winW = randInt(rng, 1200, 1920);
        const winH = randInt(rng, 760, 1080);
        const country = pick(rng, ['us', 'US', 'gb', 'de', 'jp']);
        const tz = pick(rng, ['America/New_York', 'Europe/London', 'Europe/Berlin', 'Asia/Tokyo']);
        const loc = pick(rng, ['en-US', 'en-GB', 'de-DE', 'ja-JP']);

        const nestedCanary = `NESTED_SECRET_CANARY_${trial}`;
        const nestedPathCanary = `/var/tmp/nested-local-only-${trial}`;

        // Clean baseline V1 spec (zero nested forbidden/local-path keys) as ground-truth digest oracle
        const cleanLegacyV1 = {
            id: `acct-fuzz${String(trial).padStart(6, '0')}`,
            os: aliasA,
            devicePreset: `preset-${osGroup.canonical}-${trial % 7}`,
            camoufoxVersion: `${major}.0.${trial % 5}-beta.24`,
            ff_version: `${major}.0`,
            config: { 'navigator.userAgent': `Mozilla/5.0 (rv:${major}.0) Trial/${trial}` },
            hardwareProfile: {
                cores: 8 + (trial % 8),
                ramGb: 16,
                model: `Model-${trial % 5}`,
                gpuMeta: { renderer: `ANGLE-${trial % 3}` },
                adapters: [{ slot: 0, vendor: '0x10de' }],
            },
            screen: { width: 1920, height: 1080, devicePixelRatio: osGroup.canonical === 'macos' ? 2 : 1 },
            window: [winW + 0.9, winH + 0.1], // fractional floats should truncate identically
            seeds: { canvas: trial * 17 + 1, audio: trial * 31 + 2, webgl: trial * 43 + 3 },
            ...(trial % 4 === 0
                ? { renderingPolicy: { canvasNoise: true, blockWebgpu: true } }
                : { canvas_noise: true }),
            firefox_user_prefs: {
                ...REQUIRED_SESSION_KEEP_PREFS,
                ...REQUIRED_PROXY_HARDENING_PREFS,
                'gfx.blacklist.webgpu': 4,
            },
            resolvedLanguages: [loc, 'en'],
            resolvedTimezoneId: `  ${tz} `,
            resolvedGeolocation: { latitude: 35.68 + (trial % 10), longitude: 139.76 },
            country,
        };
        const cleanSha = computeIdentitySha256(cleanLegacyV1);

        // Construct adversarial legacy V1 flat representation with top-level + multi-depth nested
        // forbidden secret keys and local host path keys across sub-objects
        const legacyV1 = {
            ...cleanLegacyV1,
            hardwareProfile: {
                ...cleanLegacyV1.hardwareProfile,
                [pick(rng, secretKeysPool)]: `${nestedCanary}_HW1`,
                [pick(rng, localPathKeysPool)]: `${nestedPathCanary}/hw`,
                gpuMeta: {
                    ...cleanLegacyV1.hardwareProfile.gpuMeta,
                    [pick(rng, secretKeysPool)]: `${nestedCanary}_GPU2`,
                    [pick(rng, localPathKeysPool)]: `${nestedPathCanary}/gpu`,
                },
                adapters: [
                    {
                        ...cleanLegacyV1.hardwareProfile.adapters[0],
                        [pick(rng, secretKeysPool)]: `${nestedCanary}_ARR3`,
                        [pick(rng, localPathKeysPool)]: `${nestedPathCanary}/arr`,
                    },
                ],
            },
            screen: {
                ...cleanLegacyV1.screen,
                [pick(rng, secretKeysPool)]: `${nestedCanary}_SCR`,
                [pick(rng, localPathKeysPool)]: `${nestedPathCanary}/screen`,
            },
            seeds: {
                ...cleanLegacyV1.seeds,
                [pick(rng, secretKeysPool)]: `${nestedCanary}_SEED`,
                [pick(rng, localPathKeysPool)]: `${nestedPathCanary}/seeds`,
            },
            ...(trial % 4 === 0
                ? {
                    renderingPolicy: {
                        canvasNoise: true,
                        blockWebgpu: true,
                        [pick(rng, secretKeysPool)]: `${nestedCanary}_RP`,
                        [pick(rng, localPathKeysPool)]: `${nestedPathCanary}/rp`,
                    },
                }
                : {}),
            resolvedGeolocation: {
                ...cleanLegacyV1.resolvedGeolocation,
                [pick(rng, secretKeysPool)]: `${nestedCanary}_GEO`,
                [pick(rng, localPathKeysPool)]: `${nestedPathCanary}/geo`,
            },
            profileDir: `/Users/mac-host/profiles/acct-fuzz-${trial}`,
            storageStatePath: `/Users/mac-host/profiles/acct-fuzz-${trial}/storage-state.json`,
            [pick(rng, localPathKeysPool)]: '/var/tmp/local-only',
            [pick(rng, secretKeysPool)]: `TOP_SECRET_CANARY_${trial}`,
            proxy: { server: `socks5://127.0.0.1:${10000 + trial}`, password: 'PROXY_SECRET_MUST_STRIP' },
            updatedAt: `2026-12-16T10:${String(trial % 60).padStart(2, '0')}:00.000Z`,
        };

        const permutedV1 = permuteObjectKeysDeep(legacyV1);
        permutedV1.os = aliasB;
        permutedV1.profileDir = `/root/.local/state/gmail-account-creator/profiles/acct-fuzz-${trial}`;
        permutedV1.storageStatePath = `/root/.local/state/gmail-account-creator/profiles/acct-fuzz-${trial}/storage-state.json`;
        permutedV1.hardwareProfile = {
            ...permutedV1.hardwareProfile,
            [pick(rng, secretKeysPool)]: `${nestedCanary}_TP5_ALT`,
            [pick(rng, localPathKeysPool)]: `/root/tp5-local/${trial}`,
        };
        permutedV1.updatedAt = '2026-12-17T23:59:59.000Z';

        const shaA = computeIdentitySha256(legacyV1);
        const shaB = computeIdentitySha256(permutedV1);
        assert.match(shaA, /^[0-9a-f]{64}$/);
        assert.equal(shaA, cleanSha, `Trial ${trial}: nested forbidden/local-path keys must be stripped identically to clean V1`);
        assert.equal(shaA, shaB, `Trial ${trial}: key permutation, OS alias & Mac/tp5 paths must not alter identitySha256`);
        assert.equal(shaA, cloudContract.computeProfileIdentitySha256(legacyV1));
        assert.equal(shaA, desktopContract.computeProfileIdentitySha256(legacyV1));
        assert.equal(shaA, cloudContract.computeProfileIdentitySha256(permutedV1));
        assert.equal(shaA, desktopContract.computeProfileIdentitySha256(permutedV1));

        const v2 = buildProfileSpecV2(legacyV1, { exitSn: `SN_${trial}`, apiKey: 'RUNTIME_SECRET_MUST_STRIP' });
        assert.equal(v2.schemaVersion, PROFILE_SPEC_V2_VERSION);
        assert.equal(v2.hashes.identitySha256, shaA, `Trial ${trial}: computeIdentitySha256(rawV1) must equal buildProfileSpecV2(rawV1).hashes.identitySha256`);
        assert.equal(computeIdentitySha256(v2), shaA);
        assert.equal(cloudContract.computeProfileIdentitySha256(v2), shaA);
        assert.equal(desktopContract.computeProfileIdentitySha256(v2), shaA);
        assert.deepEqual(
            cloudContract.extractImmutableProfileIdentity(legacyV1),
            desktopContract.extractImmutableProfileIdentity(v2)
        );
        assert.equal(v2.hashes.specSha256, computeSpecSha256(v2));

        const serializedV2 = JSON.stringify(v2);
        const serializedCloudId = JSON.stringify(cloudContract.extractImmutableProfileIdentity(legacyV1));
        const serializedDesktopId = JSON.stringify(desktopContract.extractImmutableProfileIdentity(legacyV1));
        for (const blob of [serializedV2, serializedCloudId, serializedDesktopId]) {
            assert.equal(blob.includes(nestedCanary), false, `Trial ${trial}: nested secret canary leaked`);
            assert.equal(blob.includes(nestedPathCanary), false, `Trial ${trial}: nested local path canary leaked`);
        }
        assert.equal(serializedV2.includes(`TOP_SECRET_CANARY_${trial}`), false);
        assert.equal(serializedV2.includes('PROXY_SECRET_MUST_STRIP'), false);
        assert.equal(serializedV2.includes('RUNTIME_SECRET_MUST_STRIP'), false);
        for (const lpKey of localPathKeysPool) {
            assert.equal(lpKey in v2, false, `${lpKey} must be stripped from ProfileSpecV2`);
        }

        // Cross-host parity pre-launch validation passes on all 3 OSes because canvasNoise=true & blockWebgpu=true + prefs
        const launchCheck = validateSpecBeforeLaunch({
            profileSpec: v2,
            expectedIdentitySha256: shaA,
            installedCamoufoxVersion: `${major}.0.${trial % 5}-beta.24`,
            enforceCrossHostParity: true,
        });
        assert.equal(launchCheck.ok, true, `Trial ${trial} valid V2 spec failed validation: ${JSON.stringify(launchCheck.errors)}`);

        // Simulate Mac -> Vault bundle -> tp5 rewriteProfileSpecForLocalMachine -> packLocalDeviceForUpload round-trip
        if (trial < 15) {
            const tp5ProfilesDir = path.join(subDir, `tp5-profiles-${trial}`);
            const devId = `acct-fuzz${String(trial).padStart(6, '0')}`;
            const rewritten = rewriteProfileSpecForLocalMachine(v2, { profilesDir: tp5ProfilesDir, deviceId: devId });
            assert.equal(computeIdentitySha256(rewritten), shaA);

            const devDir = path.join(tp5ProfilesDir, devId);
            fs.mkdirSync(path.join(devDir, 'traffic'), { recursive: true, mode: 0o700 });
            fs.writeFileSync(path.join(devDir, 'traffic', 'capture.har'), '{"secret":"SHOULD_IGNORE"}');
            fs.writeFileSync(path.join(devDir, 'profile.json'), JSON.stringify(rewritten, null, 2));
            const stateCookies = makeGoogleStorageState(8, `TRIAL_${trial}_`);
            fs.writeFileSync(path.join(devDir, 'storage-state.json'), JSON.stringify(stateCookies));

            const packed = packLocalDeviceForUpload(devDir);
            assert.equal(packed.identitySha256, shaA);
            assert.equal(packed.specSchemaVersion, 2);
            assert.equal('profileDir' in packed.profileSpec, false);
            assert.doesNotThrow(() => verifyBundleIntegrityOrThrow(packed));
        }
    }

    // Corrupted / circular / malformed / drifted specs fail closed cleanly without uncaught crashes
    for (const invalidRaw of [null, undefined, '', 42, true, ['array']]) {
        assert.throws(
            () => buildProfileSpecV2(invalidRaw),
            (err) => err?.status === 400 && err?.code === SPEC_ERROR_CODES.INVALID_INPUT
        );
        const check = validateSpecBeforeLaunch({ profileSpec: invalidRaw });
        assert.equal(check.ok, false);
        assert.equal(check.errors[0].code, SPEC_ERROR_CODES.INVALID_INPUT);
    }

    // Circular object & deep nested secret/local-path stripping parity across raw V1 and built V2
    const circularHw = {
        model: 'Dell XPS',
        apiKey: 'DEEP_NESTED_SECRET_CANARY',
        userDataDir: '/Users/synth/nested-user-data',
        nativeDir: '/Users/synth/nested-native',
        trafficDir: '/Users/synth/nested-traffic',
    };
    circularHw.selfHw = circularHw;
    const circularSpec = makeBaseProfileSpec({
        hardwareProfile: circularHw,
        seeds: {
            canvas: 202612,
            audio: 170001,
            webgl: 998877,
            totpSecret: 'SEED_NESTED_TOTP_CANARY',
            trafficDir: '/Users/synth/seed-traffic',
        },
    });
    circularSpec.selfRef = circularSpec;
    const rawCircularSha = computeIdentitySha256(circularSpec);
    assert.equal(rawCircularSha, cloudContract.computeProfileIdentitySha256(circularSpec));
    assert.equal(rawCircularSha, desktopContract.computeProfileIdentitySha256(circularSpec));

    const builtFromCircular = buildProfileSpecV2(circularSpec);
    assert.equal(builtFromCircular.schemaVersion, 2);
    assert.equal(builtFromCircular.selfRef, null);
    assert.equal(builtFromCircular.immutable.hardwareProfile.selfHw, null);
    assert.equal(builtFromCircular.hashes.identitySha256, rawCircularSha);
    assert.equal(computeIdentitySha256(builtFromCircular), rawCircularSha);
    assert.equal(cloudContract.computeProfileIdentitySha256(builtFromCircular), rawCircularSha);
    assert.equal(desktopContract.computeProfileIdentitySha256(builtFromCircular), rawCircularSha);
    assert.equal(JSON.stringify(builtFromCircular).includes('DEEP_NESTED_SECRET_CANARY'), false);
    assert.equal(JSON.stringify(builtFromCircular).includes('SEED_NESTED_TOTP_CANARY'), false);
    assert.equal(JSON.stringify(builtFromCircular).includes('/Users/synth/nested-'), false);

    // Embedded hashes.identitySha256 tampering detection
    const cleanV2 = buildProfileSpecV2(makeBaseProfileSpec());
    const tamperedHashSpec = {
        ...cleanV2,
        hashes: { ...cleanV2.hashes, identitySha256: 'f'.repeat(64) },
    };
    assert.throws(
        () => validateSpecBeforeLaunch({
            profileSpec: tamperedHashSpec,
            installedCamoufoxVersion: '146.0.1-beta.24',
            throwOnError: true,
        }),
        (err) => err?.status === 409 && err?.code === 'vault_identity_drift'
    );

    // Every required pref missing or inverted must fail closed under enforceCrossHostParity
    const allRequiredPrefs = {
        ...REQUIRED_SESSION_KEEP_PREFS,
        ...REQUIRED_PROXY_HARDENING_PREFS,
    };
    for (const [prefKey, reqVal] of Object.entries(allRequiredPrefs)) {
        const badVal = typeof reqVal === 'boolean' ? !reqVal : 999;
        const brokenPrefSpec = buildProfileSpecV2(makeBaseProfileSpec({
            firefox_user_prefs: {
                ...allRequiredPrefs,
                [prefKey]: badVal,
            },
        }));
        delete brokenPrefSpec.immutable.sessionPrefs;
        const res = validateSpecBeforeLaunch({
            profileSpec: brokenPrefSpec,
            installedCamoufoxVersion: '146.0.1-beta.24',
            enforceCrossHostParity: true,
        });
        assert.equal(res.ok, false, `Corrupting required pref ${prefKey} must fail cross-host parity`);
        assert.ok(res.errors.some((e) => e.code === SPEC_ERROR_CODES.CROSS_HOST_PARITY_FAILED && e.prefKey === prefKey));
    }

    // detectInstalledCamoufoxVersion env override check
    const prevInstEnv = process.env.CAMOUFOX_INSTALLED_VERSION;
    try {
        process.env.CAMOUFOX_INSTALLED_VERSION = '146.0.9-synth';
        const detected = detectInstalledCamoufoxVersion({ forceRefresh: true });
        assert.equal(detected.version, '146.0.9-synth');
        assert.equal(detected.major, 146);
    } finally {
        if (prevInstEnv === undefined) delete process.env.CAMOUFOX_INSTALLED_VERSION;
        else process.env.CAMOUFOX_INSTALLED_VERSION = prevInstEnv;
        detectInstalledCamoufoxVersion({ forceRefresh: true });
    }
});

// ===========================================================================
// SUBTEST 4: vault-outbox.mjs, vault-session.mjs & reconcile Crash/Partition Chaos
// ===========================================================================
test(`Chaos 4 (seed=${CHAOS_SEED}): vault-outbox & vault-session crash/network-partition faults, idempotent replay, lease transitions & zero secret canary leakage`, async () => {
    const rng = createRng(deriveSubSeed(CHAOS_SEED, 'outbox-session-chaos'));
    const subDir = makeTempSubdir('outbox-session-');
    const vaultStateDir = path.join(subDir, 'vault-state');
    const farmStateDir = path.join(subDir, 'farm-state');
    const profilesDir = path.join(subDir, 'profiles');
    for (const d of [vaultStateDir, farmStateDir, profilesDir]) {
        fs.mkdirSync(d, { recursive: true, mode: 0o700 });
    }

    // Synthetic secret canaries that MUST NEVER leak into logs, error objects, or plaintext outbox metadata/audit logs
    const CANARIES = Object.freeze({
        machineTok: 'cfx_m_9988aabb_CANARY_MTOK_SECRET_7766',
        bearerTok: 'CANARY_BEARER_JWT_LIKE_SECRET_5544',
        jwtTok: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUllfSldUX1BMLjEifQ.CANARY_JWT_SIG_991122',
        refreshTok: '1//0gCANARY_REFRESH_TOKEN_SECRET_332211',
        accessTok: 'ya29.a0CANARY_ACCESS_TOKEN_SECRET_887766',
        otpUriSecret: 'JBSWY3DPEHPK3PXP22334455',
        spacedPass: 'Canary Multi Word Password! 2026',
        proxyPass: 'CanaryProxyPass9911',
        sidCookie: 'CanaryGoogleSidCookieValue7788',
        leaseTok: 'CanaryLeaseTokenHex001122334455',
    });

    const capturedLogs = [];
    const logSink = (msg) => capturedLogs.push(String(msg));

    // Direct unit check on redactVaultOutboxError with all canary formats (including multi-word quoted passwords, proxy URLs & cookies)
    const toxicErrorMsg = [
        `Upstream failed: Authorization: Bearer ${CANARIES.bearerTok}`,
        `token=${CANARIES.machineTok}`,
        `jwt=${CANARIES.jwtTok}`,
        `rt=${CANARIES.refreshTok}`,
        `at=${CANARIES.accessTok}`,
        `uri=otpauth://totp/Google:a@b.test?secret=${CANARIES.otpUriSecret}&issuer=Google`,
        `"password": "${CANARIES.spacedPass}"`,
        `proxy=socks5://scanner+SN1:${CANARIES.proxyPass}@127.0.0.1:1080`,
        `Cookie: SID=${CANARIES.sidCookie}; __Secure-1PSID=${CANARIES.sidCookie}`,
        `leaseToken=${CANARIES.leaseTok}`,
    ].join(' | ');
    const redactedSample = redactVaultOutboxError(toxicErrorMsg);
    for (const [name, canary] of Object.entries(CANARIES)) {
        assert.equal(
            redactedSample.includes(canary),
            false,
            `redactVaultOutboxError leaked canary ${name}`
        );
    }

    // Boot real AccountVaultStore + fault-injecting loopback HTTP server
    let virtualNowMs = Date.parse('2026-12-17T03:00:00.000Z');
    const db = createVaultChaosPgSimulator({ nowFn: () => new Date(virtualNowMs), rng });
    const kekRing = generateKekRing();
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(subDir, 'blobs') });
    const vaultStore = createAccountVaultStore({ db, kekRing, blobStore, nowFn: () => new Date(virtualNowMs) });
    await vaultStore.runMigrations();

    let faultMode = 'none'; // 'none' | 'chaos' | '503' | '429' | 'timeout' | 'revoke_hb'
    const srv = await startLoopbackVaultServer({
        vaultStore,
        interceptor: async ({ req, res, pathname, sendJson }) => {
            if (faultMode === 'none') return false;
            if (faultMode === 'revoke_hb' && pathname.endsWith('/heartbeat')) {
                sendJson(res, 409, {
                    error: `Lease stolen! leaseToken=${CANARIES.leaseTok} password="${CANARIES.spacedPass}"`,
                    code: cloudContract.VAULT_ERROR_CODES.LEASE_REVOKED,
                });
                return true;
            }
            if (faultMode === '503') {
                sendJson(res, 503, {
                    error: `PG pool exhausted Bearer ${CANARIES.bearerTok} socks5://u:${CANARIES.proxyPass}@127.0.0.1:1080`,
                    code: 'vault_unavailable',
                });
                return true;
            }
            if (faultMode === '429') {
                sendJson(res, 429, {
                    error: `Rate limit SID=${CANARIES.sidCookie} ${CANARIES.machineTok}`,
                    code: 'rate_limited',
                });
                return true;
            }
            if (faultMode === 'timeout') {
                // Delay beyond client requestTimeoutMs (150ms) then close
                setTimeout(() => {
                    try { res.destroy(); } catch { /* ignore */ }
                }, 300).unref();
                return true;
            }
            if (faultMode === 'chaos') {
                const roll = rng();
                if (roll < 0.25) {
                    sendJson(res, 502, {
                        error: `Bad gateway "password": "${CANARIES.spacedPass}" ${CANARIES.refreshTok}`,
                        code: 'bad_gateway',
                    });
                    return true;
                }
                if (roll < 0.45) {
                    sendJson(res, 429, {
                        error: `Too many requests ${CANARIES.accessTok}`,
                        code: 'rate_limited',
                    });
                    return true;
                }
                if (roll < 0.6) {
                    req.socket.destroy();
                    return true;
                }
            }
            return false;
        },
    });

    try {
        const machineTok = (await vaultStore.createMachineToken({
            name: 'chaos-outbox-worker',
            machineId: 'tp5-chaos-worker',
            scopes: cloudContract.ALL_VAULT_SCOPES,
        })).token;

        saveVaultClientConfig(vaultStateDir, {
            mode: 'server',
            serverUrl: srv.baseUrl,
            machineId: 'tp5-chaos-worker',
            machineToken: machineTok,
        });
        assert.equal(isVaultServerMode({ stateDir: vaultStateDir, env: {} }), true);
        assert.ok(loadVaultClientIfConfigured({ stateDir: vaultStateDir, env: {} }));

        const client = createAccountVaultClient({
            stateDir: vaultStateDir,
            requestTimeoutMs: 140,
        });

        // --- 4A. Seed crash artifacts (truncated JSON, 0-byte file, orphan .tmp- files) in outbox & conflicts ---
        const outboxDir = resolveOutboxDir(vaultStateDir);
        const conflictsDir = resolveOutboxConflictsDir(vaultStateDir);
        fs.mkdirSync(outboxDir, { recursive: true, mode: 0o700 });
        fs.mkdirSync(conflictsDir, { recursive: true, mode: 0o700 });

        fs.writeFileSync(path.join(outboxDir, '000_truncated_crash.json'), '{"idempotencyKey":"trunc","payload":{"email":"x', { mode: 0o600 });
        fs.writeFileSync(path.join(outboxDir, '001_zero_byte.json'), '', { mode: 0o600 });
        fs.writeFileSync(path.join(outboxDir, '.ing_orphan.json.tmp-99999-123456-abcd'), '{"status":"pending"}', { mode: 0o600 });
        fs.writeFileSync(path.join(outboxDir, 'orphan.json.tmp-88888'), '{"status":"pending"}', { mode: 0o600 });
        fs.writeFileSync(path.join(conflictsDir, 'bad_conflict.json'), '{corrupt', { mode: 0o600 });

        // listOutboxItems must survive all crash artifacts cleanly
        const initialListing = listOutboxItems({ stateDir: vaultStateDir });
        assert.equal(initialListing.pending.length, 0);
        assert.equal(initialListing.conflicts.length, 0);

        // --- 4B. Network partition / 5xx / 429 / timeout storm across 12 accounts + duplicate replays ---
        const accountCount = 10;
        const expectedEmails = [];
        const idempotencyKeys = new Set();

        for (let i = 0; i < accountCount; i += 1) {
            const email = `chaos-acct-${i}@example.test`;
            expectedEmails.push(email);
            const acctId = `acct-chaos${String(i).padStart(6, '0')}`;
            const payload = {
                email: `  ${email.toUpperCase()} `,
                acctId,
                credentials: {
                    password: `SynthAcctPass_${i}_!`,
                    totpSecret: 'JBSWY3DPEHPK3PXP',
                    sourceVia: 'dec17-chaos',
                },
                oauthToken: {
                    refreshToken: `1//0gSynthAcctRt_${i}_998877`,
                    accessToken: `ya29.SynthAcctAt_${i}_112233`,
                    eligibility: 'ready',
                    projectId: `proj-${i}`,
                },
                accountPatch: {
                    stage: 'ready',
                    gmailOk: true,
                    exitSn: `SN_OBX_${i}`,
                    exitIp: `198.51.100.${10 + i}`,
                },
                events: [
                    { eventType: 'signup-final', stage: 'ready', occurredAt: '2026-12-17T01:00:00Z', payload: { step: 1, idx: i } },
                    { eventType: 'oauth-minted', stage: 'ready', occurredAt: '2026-12-17T01:02:00Z', payload: { step: 2, idx: i } },
                ],
                phoneUsage: [
                    { phoneE164: `+141555501${String(10 + i).padStart(2, '0')}`, kind: 'receive', deviceId: 'DEV_OBX_1', occurredAt: '2026-12-17T01:01:00Z' },
                    { phoneE164: `+141555502${String(10 + i).padStart(2, '0')}`, kind: 'sms', deviceId: 'DEV_OBX_2', occurredAt: '2026-12-17T01:01:30Z' },
                ],
            };

            faultMode = pick(rng, ['503', '429', 'timeout', 'chaos']);
            const res = await pushOrEnqueueIngest(payload, {
                stateDir: vaultStateDir,
                vaultClient: client,
                log: logSink,
            });
            idempotencyKeys.add(res.idempotencyKey);

            // Re-enqueue identical payload while offline/partitioned -> deterministic dedup
            const dup = enqueueOutboxItem({ kind: 'ingest', payload }, { stateDir: vaultStateDir });
            assert.equal(dup.idempotencyKey, res.idempotencyKey);
            assert.equal(fs.statSync(dup.filePath).mode & 0o777, 0o600);
        }
        assert.equal(idempotencyKeys.size, accountCount, 'Distinct accounts must yield distinct deterministic idempotency keys');

        // Run a partial chaos flush under intermittent faults, then heal network and flush completely
        faultMode = 'chaos';
        await flushVaultOutbox({ stateDir: vaultStateDir, vaultClient: client, log: logSink });

        faultMode = 'none';
        const healedFlush = await flushVaultOutbox({ stateDir: vaultStateDir, vaultClient: client, log: logSink });
        assert.equal(healedFlush.pending, 0, `All pending outbox items must flush after partition heals: ${JSON.stringify(healedFlush.errors)}`);
        assert.equal(listOutboxItems({ stateDir: vaultStateDir }).pending.length, 0);

        // Replay identical ingests a second time after heal to prove end-to-end store idempotency
        for (let i = 0; i < 3; i += 1) {
            const email = expectedEmails[i];
            const acctId = `acct-chaos${String(i).padStart(6, '0')}`;
            const replayRes = await pushOrEnqueueIngest(
                {
                    email,
                    acctId,
                    credentials: { password: `SynthAcctPass_${i}_!`, totpSecret: 'JBSWY3DPEHPK3PXP', sourceVia: 'dec17-chaos' },
                    oauthToken: { refreshToken: `1//0gSynthAcctRt_${i}_998877`, accessToken: `ya29.SynthAcctAt_${i}_112233`, eligibility: 'ready', projectId: `proj-${i}` },
                    events: [
                        { eventType: 'signup-final', stage: 'ready', occurredAt: '2026-12-17T01:00:00Z', payload: { step: 1, idx: i } },
                        { eventType: 'oauth-minted', stage: 'ready', occurredAt: '2026-12-17T01:02:00Z', payload: { step: 2, idx: i } },
                    ],
                    phoneUsage: [
                        { phoneE164: `+141555501${String(10 + i).padStart(2, '0')}`, kind: 'receive', deviceId: 'DEV_OBX_1', occurredAt: '2026-12-17T01:01:00Z' },
                        { phoneE164: `+141555502${String(10 + i).padStart(2, '0')}`, kind: 'sms', deviceId: 'DEV_OBX_2', occurredAt: '2026-12-17T01:01:30Z' },
                    ],
                },
                { stateDir: vaultStateDir, vaultClient: client, log: logSink }
            );
            assert.equal(replayRes.ok, true);
            assert.equal(replayRes.pushed, true);
        }

        const pgState = db.getState();
        assert.equal(pgState.accounts.length, accountCount);
        assert.equal(pgState.account_events.length, accountCount * 2, 'Idempotent clientEventId must prevent duplicate event rows');
        assert.equal(pgState.phone_usage_events.length, accountCount * 2, 'Idempotent clientEventId must prevent duplicate phone_usage rows');
        for (const acct of pgState.accounts) {
            const creds = pgState.account_credentials.filter((c) => c.account_id === acct.id);
            assert.equal(creds.length, 2, 'Duplicate replay must not bump credential versions');
            const oauths = pgState.account_oauth_tokens.filter((t) => t.account_id === acct.id);
            assert.equal(oauths.length, 1, 'Duplicate replay must not bump OAuth token versions');
        }

        // --- 4C. Late Good-State Downgrade Quarantine During flushVaultOutbox ---
        // Queue an empty-cookie snapshot while no local good file exists (offline), THEN write a 10-cookie local
        // storage-state.good.json before flushing -> flushVaultOutbox must refuse & quarantine into conflicts/!
        const lateGuardDevId = 'acct-chaos000000';
        const lateGuardDir = path.join(profilesDir, lateGuardDevId);
        fs.mkdirSync(lateGuardDir, { recursive: true, mode: 0o700 });
        const lateSpec = buildProfileSpecV2(makeBaseProfileSpec({ id: lateGuardDevId, title: lateGuardDevId }));
        enqueueOutboxItem(
            {
                kind: 'device_snapshot',
                payload: {
                    deviceId: lateGuardDevId,
                    accountIdOrEmail: expectedEmails[0],
                    profileDir: lateGuardDir,
                    profileSpec: lateSpec,
                    storageState: { cookies: [], origins: [] },
                    goodStorageState: { cookies: [], origins: [] },
                },
            },
            { stateDir: vaultStateDir }
        );
        fs.writeFileSync(path.join(lateGuardDir, 'storage-state.good.json'), JSON.stringify(makeGoogleStorageState(10, 'LATE_GOOD_')));
        const downgradeFlush = await flushVaultOutbox({ stateDir: vaultStateDir, vaultClient: client, log: logSink });
        assert.equal(downgradeFlush.flushed, 0);
        assert.equal(downgradeFlush.conflicts, 1);
        const afterDowngradeList = listOutboxItems({ stateDir: vaultStateDir });
        assert.equal(afterDowngradeList.conflicts.length, 1);
        assert.equal(afterDowngradeList.conflicts[0].conflictCode, 'vault_good_state_downgrade');

        // --- 4D. withVaultAccountSession Lease Renewal, Transient Fault Recovery, Revocation & Offline Outbox Fallback ---
        const sessEmail = expectedEmails[1];
        const sessDevId = 'acct-chaos000001';
        const sessSpec = buildProfileSpecV2(makeBaseProfileSpec({ id: sessDevId, title: sessDevId }));
        const sessCookies1 = makeGoogleStorageState(9, 'SESS_V1_');
        const sessCookies2 = makeGoogleStorageState(12, 'SESS_V2_');

        // Seed initial device bundle on server
        await client.pushDeviceBundle(sessDevId, {
            accountIdOrEmail: sessEmail,
            profileSpec: sessSpec,
            storageState: sessCookies1,
            goodStorageState: sessCookies1,
        });

        // (1) Session with transient 503 heartbeat error -> survives, then post-run 503 queues snapshot to local 0600 outbox & releases lease!
        let hbCount = 0;
        const origHb = client.heartbeatLease.bind(client);
        const wrappedTransientClient = {
            ...client,
            heartbeatLease: async (acctId, body) => {
                hbCount += 1;
                if (hbCount === 1) {
                    throw Object.assign(
                        new Error(`Transient 503 Bearer ${CANARIES.bearerTok} "password": "${CANARIES.spacedPass}"`),
                        { status: 503, code: 'vault_unavailable' }
                    );
                }
                return origHb(acctId, body);
            },
        };

        await withVaultAccountSession(
            {
                email: sessEmail,
                deviceId: sessDevId,
                stateDir: vaultStateDir,
                profilesDir,
                vaultClient: wrappedTransientClient,
                ttlSec: 60,
                heartbeatMs: 55,
                log: logSink,
            },
            async (ctx) => {
                assert.equal(ctx.serverMode, true);
                assert.equal(ctx.deviceId, sessDevId);
                assert.equal(ctx.expectedIdentitySha256, sessSpec.hashes.identitySha256);
                await new Promise((r) => setTimeout(r, 140)); // allow >= 2 heartbeats (1 transient fail + 1 recovery)
                fs.writeFileSync(path.join(ctx.profileDir, 'storage-state.json'), JSON.stringify(sessCookies2));
                fs.writeFileSync(path.join(ctx.profileDir, 'storage-state.good.json'), JSON.stringify(sessCookies2));
                // Partition server right before post-run push -> must queue to outbox rather than losing session cookies!
                faultMode = '503';
            }
        );
        assert.ok(hbCount >= 2, `Expected >= 2 heartbeat ticks, got ${hbCount}`);
        assert.equal(listOutboxItems({ stateDir: vaultStateDir }).pending.length, 1, 'Post-run 503 must preserve snapshot in local outbox');

        // Heal server 5s later (still inside Session #1's 60s lease TTL so fenced outbox snapshot push succeeds!)
        faultMode = 'none';
        virtualNowMs += 5_000;
        const postSessFlush = await flushVaultOutbox({ stateDir: vaultStateDir, vaultClient: client, log: logSink });
        assert.equal(postSessFlush.flushed, 1);

        // Before 60s TTL elapses, un-released lease from network-partitioned Session #1 blocks contending session (409)
        await assert.rejects(
            () => withVaultAccountSession(
                {
                    email: sessEmail,
                    deviceId: sessDevId,
                    stateDir: vaultStateDir,
                    profilesDir,
                    vaultClient: client,
                    ttlSec: 60,
                    heartbeatMs: 5000,
                    log: logSink,
                },
                async () => {}
            ),
            (err) => err?.status === 409 && err?.code === cloudContract.VAULT_ERROR_CODES.LEASE_CONFLICT
        );

        // Advance virtual clock past 60s TTL -> expired lease is cleanly reclaimed with fencingToken=2 & ETag 304 Not Modified!
        virtualNowMs += 60_000;
        const pulledFresh = await client.pullDeviceBundle(sessDevId, { accountIdOrEmail: sessEmail });
        materializeDeviceBundle({ profilesDir, deviceId: sessDevId, bundle: pulledFresh });

        await withVaultAccountSession(
            {
                email: sessEmail,
                deviceId: sessDevId,
                stateDir: vaultStateDir,
                profilesDir,
                vaultClient: client,
                ttlSec: 60,
                heartbeatMs: 5000,
                log: logSink,
            },
            async (ctx) => {
                assert.equal(ctx.bundle?.notModified, true, 'Matching local ETag must hit 304 Not Modified');
                assert.equal(ctx.expectedIdentitySha256, sessSpec.hashes.identitySha256);
                assert.equal(ctx.lease?.fencingToken, 2, 'Expired un-released lease takeover must bump fencingToken to 2');
            }
        );

        // (2) Session heartbeat 409 revocation -> fires onLeaseRevoked, halts timer, skips post-run overwrite
        let revokedFired = 0;
        await withVaultAccountSession(
            {
                email: sessEmail,
                deviceId: sessDevId,
                stateDir: vaultStateDir,
                profilesDir,
                vaultClient: client,
                ttlSec: 60,
                heartbeatMs: 50,
                log: logSink,
                onLeaseRevoked: () => {
                    revokedFired += 1;
                    throw new Error('Callback exception inside onLeaseRevoked must be swallowed safely');
                },
            },
            async (ctx) => {
                faultMode = 'revoke_hb';
                // Write poison cookies that MUST NOT be uploaded once lease is revoked
                fs.writeFileSync(
                    path.join(ctx.profileDir, 'storage-state.json'),
                    JSON.stringify(makeGoogleStorageState(14, 'REVOKED_MUST_NOT_PUSH_'))
                );
                await new Promise((r) => setTimeout(r, 130));
            }
        );
        faultMode = 'none';
        assert.equal(revokedFired, 1, 'onLeaseRevoked must fire exactly once when heartbeat returns 409');
        const checkAfterRevoke = await client.pullDeviceBundle(sessDevId, { accountIdOrEmail: sessEmail });
        assert.ok(
            checkAfterRevoke.storageState.cookies.every((c) => c.value.startsWith('SESS_V2_')),
            'Revoked session must never push or overwrite server snapshot'
        );
        // Clean up active server lease from the simulated interceptor 409
        await vaultStore.forceReleaseLease({ accountIdOrEmail: sessEmail, reason: 'cleanup-revoked-sim' });

        // (3) Brand-new account not yet in Vault (404 on getAccount/acquireLease/pullDeviceBundle) + callback failure with toxic error
        await assert.rejects(
            () => withVaultAccountSession(
                {
                    email: 'brand-new-unregistered@example.test',
                    stateDir: vaultStateDir,
                    profilesDir,
                    vaultClient: {
                        ...client,
                        releaseLease: async () => {
                            throw new Error(`Release failed token=${CANARIES.machineTok}`);
                        },
                    },
                    heartbeatMs: 5000,
                    log: logSink,
                },
                async (ctx) => {
                    assert.equal(ctx.account, null);
                    assert.equal(ctx.lease, null);
                    fs.mkdirSync(ctx.profileDir, { recursive: true, mode: 0o700 });
                    // Write corrupt profile.json so post-run packLocalDeviceForUpload ALSO throws after callback error
                    fs.writeFileSync(path.join(ctx.profileDir, 'profile.json'), `{"bad": "${CANARIES.jwtTok}"`);
                    throw new Error('Primary callback failure must not be masked by post-run sync error');
                }
            ),
            /Primary callback failure must not be masked/
        );

        // --- 4E. account-sync-reconcile.mjs Dry-Run, Missing Auto-Push & Credential Drift Conflict Guard ---
        assert.equal(parseReconcileCliArgs([]).dryRun, true, 'reconcile CLI must default to --dry-run');
        assert.equal(parseReconcileCliArgs(['--apply']).dryRun, false);

        const localMissingEmail = 'local-only-reconcile@example.test';
        fs.writeFileSync(
            path.join(farmStateDir, 'accounts-2fa.jsonl'),
            [
                JSON.stringify({ email: expectedEmails[0], password: 'SynthAcctPass_0_!', totpSecret: 'JBSWY3DPEHPK3PXP' }),
                JSON.stringify({ email: localMissingEmail, password: 'SynthLocalOnlyPass!9', totpSecret: 'JBSWY3DPEHPK3PXP' }),
            ].join('\n') + '\n',
            { mode: 0o600 }
        );
        fs.writeFileSync(
            path.join(farmStateDir, 'antigravity-tokens.jsonl'),
            [
                JSON.stringify({ email: expectedEmails[0], refresh_token: '1//0gSynthAcctRt_0_998877' }),
                JSON.stringify({ email: localMissingEmail, refresh_token: '1//0gSynthLocalOnlyRt_555' }),
            ].join('\n') + '\n',
            { mode: 0o600 }
        );

        const dryReport = await reconcileAccounts({
            vaultClient: client,
            stateDir: farmStateDir,
            vaultStateDir,
            profilesDir,
            dryRun: true,
        });
        assert.equal(dryReport.dryRun, true);
        assert.equal(dryReport.missingOnServer.some((m) => m.email === localMissingEmail), true);
        assert.equal(dryReport.pushedMissing.length, 0);
        assert.equal(dryReport.outboxConflicts.length, 1, 'Quarantined outbox conflict must be surfaced');

        // Apply #1 pushes missing account; Apply #2 establishes server fingerprint baseline
        const apply1 = await reconcileAccounts({
            vaultClient: client,
            stateDir: farmStateDir,
            vaultStateDir,
            profilesDir,
            dryRun: false,
        });
        assert.equal(apply1.pushedMissing.some((p) => p.email === localMissingEmail && p.failed === 0), true);
        const apply2 = await reconcileAccounts({
            vaultClient: client,
            stateDir: farmStateDir,
            vaultStateDir,
            profilesDir,
            dryRun: false,
        });
        assert.equal(apply2.matched.length, 2);
        assert.equal(apply2.conflicts.length, 0);

        // Mutate local password for expectedEmails[0] -> Apply #3 MUST flag credential drift conflict & NEVER auto-overwrite server!
        fs.writeFileSync(
            path.join(farmStateDir, 'accounts-2fa.jsonl'),
            [
                JSON.stringify({ email: expectedEmails[0], password: 'DriftedLocalPassword!222', totpSecret: 'JBSWY3DPEHPK3PXP' }),
                JSON.stringify({ email: localMissingEmail, password: 'SynthLocalOnlyPass!9', totpSecret: 'JBSWY3DPEHPK3PXP' }),
            ].join('\n') + '\n',
            { mode: 0o600 }
        );
        const apply3 = await reconcileAccounts({
            vaultClient: client,
            stateDir: farmStateDir,
            vaultStateDir,
            profilesDir,
            dryRun: false,
        });
        assert.equal(apply3.conflicts.length, 1);
        assert.equal(apply3.conflicts[0].email, expectedEmails[0]);
        assert.equal(apply3.conflicts[0].reason, 'local_credentials_changed_since_last_sync');
        assert.equal(apply3.pushedMissing.length, 0);
        // Quarantined outbox conflict file must still exist (never auto-deleted by reconcile!)
        assert.equal(apply3.outboxConflicts.length, 1);

        // --- 4F. Strict Zero-Canary-Leakage Audit Across Logs, Disk Outbox/Conflicts/Cache & Audit Logs ---
        const allLogText = capturedLogs.join('\n');
        for (const [name, canary] of Object.entries(CANARIES)) {
            assert.equal(
                allLogText.includes(canary),
                false,
                `Canary ${name} leaked into vault-outbox / vault-session logs!`
            );
        }

        const diskFilesToScan = [
            ...listFilesRecursive(vaultStateDir),
        ];
        for (const fp of diskFilesToScan) {
            const content = fs.readFileSync(fp, 'utf8');
            for (const [name, canary] of Object.entries(CANARIES)) {
                assert.equal(
                    content.includes(canary),
                    false,
                    `Canary ${name} leaked onto disk file ${path.relative(subDir, fp)}`
                );
            }
        }

        const auditJson = JSON.stringify(db.getState().audit_logs);
        for (const [name, canary] of Object.entries(CANARIES)) {
            assert.equal(auditJson.includes(canary), false, `Canary ${name} leaked into vault.audit_logs`);
        }
    } finally {
        await srv.close();
    }
});

// ===========================================================================
// SUBTEST 5: runMigrations Fail-Closed Probe (818b39f) + phone-dedupe & totp-from-qr Fuzzing
// ===========================================================================
test(`Chaos 5 (seed=${CHAOS_SEED}): account-vault-store runMigrations fail-closed probe (818b39f), phone-dedupe & totp-from-qr adversarial fuzzing`, async () => {
    const rng = createRng(deriveSubSeed(CHAOS_SEED, 'migrations-phone-totp'));
    const subDir = makeTempSubdir('mig-phone-totp-');
    const kekRing = generateKekRing();
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(subDir, 'blobs') });

    // --- 5A. runMigrations() Fail-Closed Probe Matrix (commit 818b39f regression guard) ---
    // (1) Fresh empty DB -> executes 001, 002, 003, 004 in order
    {
        const freshDb = createVaultChaosPgSimulator({
            existingTables: [],
            hasDeviceIdentityCol: false,
            hasDeviceSchemaVerCol: false,
            hasGrantProxyMetaCol: false,
        });
        const store = createAccountVaultStore({ db: freshDb, kekRing, blobStore });
        const migRes = await store.runMigrations();
        assert.deepEqual(migRes, { ok: true });
        assert.deepEqual(freshDb.stats.migrationsExecuted, ['001', '002', '003', '004']);

        // Second call hits fast probe path and returns skippedExisting: true
        const secondRes = await store.runMigrations();
        assert.deepEqual(secondRes, { ok: true, skippedExisting: true });
        assert.deepEqual(freshDb.stats.migrationsExecuted, ['001', '002', '003', '004']);
    }

    // (2) Partial schema (v1 exists, but v2 device identity column or resource_leases missing) -> runs ONLY missing migrations
    for (const partialCase of [
        { label: 'missing-resource-leases', dropTable: 'vault.resource_leases', idCol: true, verCol: true, expected: ['002'] },
        { label: 'missing-identity-col', dropTable: null, idCol: false, verCol: true, expected: ['002'] },
        { label: 'missing-schema-ver-col', dropTable: null, idCol: true, verCol: false, expected: ['002'] },
    ]) {
        const baseTables = [
            'vault.accounts', 'vault.account_leases', 'vault.audit_logs', 'vault.machine_tokens',
            'vault.devices', 'vault.resource_leases', 'vault.account_grants', 'vault.cloud_stream_sessions',
        ].filter((t) => t !== partialCase.dropTable);
        const partialDb = createVaultChaosPgSimulator({
            existingTables: baseTables,
            hasDeviceIdentityCol: partialCase.idCol,
            hasDeviceSchemaVerCol: partialCase.verCol,
            hasGrantProxyMetaCol: true,
        });
        const store = createAccountVaultStore({ db: partialDb, kekRing, blobStore });
        const res = await store.runMigrations();
        assert.deepEqual(res, { ok: true }, `Partial migration case ${partialCase.label}`);
        assert.deepEqual(partialDb.stats.migrationsExecuted, partialCase.expected, `Expected only 002 for ${partialCase.label}`);
    }

    // (3) Commit 818b39f core regression: when v1_ready..v4_ready are ALL true, ANY permission/table/connection
    //     fault on ANY of the 5 post-probe SELECT ... LIMIT 0 verification queries MUST fail closed (never swallowed!)
    const postProbeQueries = [
        'SELECT 1 FROM vault.accounts LIMIT 0',
        'SELECT 1 FROM vault.resource_leases LIMIT 0',
        'SELECT 1 FROM vault.account_grants LIMIT 0',
        'SELECT proxy_override_meta_json FROM vault.account_grants LIMIT 0',
        'SELECT 1 FROM vault.cloud_stream_sessions LIMIT 0',
    ];
    const injectedSqlStates = [
        ['42501', 'permission denied for relation'],
        ['42P01', 'relation does not exist'],
        ['42703', 'column does not exist'],
        ['08006', 'connection failure during startup probe'],
    ];

    for (const targetQuery of postProbeQueries) {
        for (const [sqlState, msg] of injectedSqlStates) {
            const faultDb = createVaultChaosPgSimulator();
            faultDb.addFaultRule(
                (normSql) => normSql === targetQuery,
                () => makePgError(`${msg} (${targetQuery})`, sqlState),
                { once: true }
            );
            const store = createAccountVaultStore({ db: faultDb, kekRing, blobStore });
            await assert.rejects(
                () => store.runMigrations(),
                (err) => err?.code === sqlState,
                `runMigrations MUST fail closed when "${targetQuery}" fails with SQLSTATE ${sqlState}`
            );
            assert.equal(
                faultDb.stats.migrationsExecuted.length,
                0,
                `Post-probe failure on "${targetQuery}" must fail closed immediately without falling through`
            );
        }
    }

    // (4) DDL fault during fresh/partial migration also fails closed
    for (const ddlNeedle of [
        'CREATE SCHEMA IF NOT EXISTS vault',
        'CREATE TABLE IF NOT EXISTS vault.resource_leases',
        'CREATE TABLE IF NOT EXISTS vault.account_grants',
        'ADD COLUMN IF NOT EXISTS proxy_override_meta_json',
    ]) {
        const ddlFaultDb = createVaultChaosPgSimulator({
            existingTables: [],
            hasDeviceIdentityCol: false,
            hasDeviceSchemaVerCol: false,
            hasGrantProxyMetaCol: false,
        });
        ddlFaultDb.addFaultRule(
            (normSql) => normSql.includes(ddlNeedle),
            () => makePgError(`DDL denied on ${ddlNeedle}`, '42501'),
            { once: true }
        );
        const store = createAccountVaultStore({ db: ddlFaultDb, kekRing, blobStore });
        await assert.rejects(
            () => store.runMigrations(),
            (err) => err?.code === '42501'
        );
    }

    // --- 5B. phone-dedupe.mjs Adversarial JSONL & Cooldown Oracle Fuzzing ---
    const fuzzPhoneFile = path.join(subDir, 'fuzz-phone-usage.jsonl');
    const fixedNow = Date.parse('2026-12-17T12:00:00.000Z');
    const maxUses = 4;
    const cooldownDays = 30;
    const cutoffMs = fixedNow - cooldownDays * 24 * 3600 * 1000;

    // Edge-case phoneKey inputs (zero-width space, formatting, null-prototype objects, symbols)
    assert.equal(phoneKey('+1 (415)\u200b 555-0199'), '14155550199');
    assert.equal(phoneKey(null), '');
    assert.equal(phoneKey(undefined), '');
    assert.equal(phoneKey(Symbol('sym')), '');
    assert.equal(phoneKey(Object.create(null)), '');
    assert.equal(isPhoneBlocked('   ', { records: [] }), false);

    const phonePool = Array.from({ length: 12 }, (_, idx) => `+141555509${String(idx).padStart(2, '0')}`);
    const rawLines = [
        '',
        '   ',
        '{truncated-json',
        'null',
        'true',
        '12345',
        '"string-primitive"',
        '["array", "entry"]',
    ];
    const validObjects = [];

    const rejectResults = ['rejected-by-google', 'used-too-many', 'TOO-MANY-ATTEMPTS', 'blocked', 'REJECTED'];
    const okResults = ['ok', 'code', 'submitted', 'delivered', 'success'];
    const neutralResults = ['timeout', 'pending', 'no-sms', 'cancelled', ''];

    for (let i = 0; i < 240; i += 1) {
        const rawPhone = pick(rng, phonePool);
        const formattedPhone = rng() < 0.4
            ? `\u200b${rawPhone.slice(0, 2)} (${rawPhone.slice(2, 5)}) ${rawPhone.slice(5, 8)}-${rawPhone.slice(8)}`
            : rawPhone;
        const phoneField = pick(rng, ['phone', 'number', 'phoneE164', 'recoveryPhone']);
        const tsField = pick(rng, ['ts', 'occurred_at', 'created_at']);
        const resField = pick(rng, ['result', 'status']);

        // Mix timestamps inside window, outside window, and exact boundary
        const ageDays = pick(rng, [-50, -31, -29.99, -15, -1, 0]);
        const tsIso = rng() < 0.08
            ? 'not-a-valid-date'
            : new Date(fixedNow + ageDays * 24 * 3600 * 1000).toISOString();

        const kind = pick(rng, ['receive', 'send', 'dpv-sms', '']);
        const category = rng();
        const resultVal = category < 0.1
            ? pick(rng, rejectResults)
            : (category < 0.65 ? pick(rng, okResults) : pick(rng, neutralResults));

        const obj = {
            [phoneField]: formattedPhone,
            [tsField]: tsIso,
            [resField]: resultVal,
            kind,
        };
        validObjects.push(obj);
        rawLines.push(JSON.stringify(obj));
    }

    fs.writeFileSync(fuzzPhoneFile, shuffle(rng, rawLines).join('\n') + '\n', { mode: 0o600 });
    const addedRow = recordPhoneUsage({ phone: phonePool[0], kind: 'receive', result: 'ok' }, fuzzPhoneFile);
    validObjects.push(addedRow);
    assert.equal(fs.statSync(fuzzPhoneFile).mode & 0o777, 0o600);

    const parsedRows = readPhoneUsage(fuzzPhoneFile);
    assert.equal(parsedRows.length, validObjects.length, 'readPhoneUsage must keep only plain-object JSONL rows');

    // Verify isPhoneBlocked against independent specification oracle across all 12 phones + malformed records
    const adversarialRecords = [null, undefined, 42, 'bad', ['arr'], ...parsedRows];
    for (const candidate of phonePool) {
        const cleanDigits = candidate.replace(/[^0-9]/g, '');
        let expectedBlocked = false;
        let uses = 0;
        for (const r of validObjects) {
            const rKey = String(r.phone || r.number || r.phoneE164 || r.recoveryPhone || '').replace(/\u200b/g, '').replace(/[^0-9]/g, '');
            if (rKey !== cleanDigits) continue;
            const at = Date.parse(String(r.ts || r.occurred_at || r.created_at || ''));
            if (Number.isFinite(at) && at < cutoffMs) continue;
            const resStr = String(r.result || r.status || '').toLowerCase();
            if (/rejected(?:-by-google)?|used-too-many|too-many|blocked/.test(resStr)) {
                expectedBlocked = true;
                break;
            }
            if (String(r.kind || '') === 'receive' && /^(ok|code|submitted|delivered|success)$/.test(resStr)) {
                uses += 1;
            }
        }
        if (uses >= maxUses) expectedBlocked = true;

        const actualFromMem = isPhoneBlocked(candidate, {
            records: adversarialRecords,
            maxUses,
            days: cooldownDays,
            now: fixedNow,
        });
        assert.equal(actualFromMem, expectedBlocked, `isPhoneBlocked mismatch vs oracle for ${candidate}`);
    }

    // Non-numeric maxUses / days options must fall back safely (never NaN fail-open)
    const tenOkRecords = Array.from({ length: 10 }, () => ({
        phone: '+14155550999',
        kind: 'receive',
        result: 'ok',
        ts: new Date(fixedNow - 1000).toISOString(),
    }));
    assert.equal(
        isPhoneBlocked('+14155550999', { records: tenOkRecords, maxUses: Number.NaN, days: Number.NaN, now: fixedNow }),
        true,
        'NaN maxUses/days must fall back to safe defaults (10 uses / 30 days) rather than failing open'
    );

    // --- 5C. scripts/totp-from-qr.mjs RFC 6238 Dual-Oracle & Adversarial URI/Payload Fuzzing ---
    const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    // Capture console output during CLI self-test & non-PNG file error handling
    const origLog = console.log;
    const origErr = console.error;
    const cliOut = [];
    console.log = (...args) => cliOut.push(args.join(' '));
    console.error = (...args) => cliOut.push(args.join(' '));
    try {
        assert.equal(runTotpFromQrCli(['--self-test']), 0, 'totp-from-qr --self-test must pass');
        const fakeJpg = path.join(subDir, 'not-a-png.png');
        fs.writeFileSync(fakeJpg, Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]));
        assert.equal(runTotpFromQrCli(['--json', '--email', 'User@Example.Test', fakeJpg]), 1);
        assert.throws(() => runTotpFromQrCli(['--secret', 'INLINE_SECRET_FORBIDDEN']), /--secret 只接受 -/);
        assert.throws(() => runTotpFromQrCli(['--unknown-flag']), /未知选项/);
    } finally {
        console.log = origLog;
        console.error = origErr;
    }

    // 150 seeded valid Base32 & otpauth:// trials cross-checked against cloud-server generateTotpCode oracle
    for (let i = 0; i < 150; i += 1) {
        const secretLen = randInt(rng, 16, 32);
        let rawSecret = '';
        for (let k = 0; k < secretLen; k += 1) {
            rawSecret += BASE32_ALPHABET[randInt(rng, 0, 31)];
        }

        // Inject random spaces, tabs, newlines, lowercase & '=' padding for bare key parsing
        const noisyBare = rawSecret
            .split('')
            .map((ch, idx) => {
                const c = rng() < 0.5 ? ch.toLowerCase() : ch;
                if (idx > 0 && idx % 4 === 0 && rng() < 0.6) return ` ${c}`;
                return c;
            })
            .join('') + (rng() < 0.4 ? '====' : '');

        const parsedBare = parseSeed(noisyBare);
        assert.ok(parsedBare, `Valid noisy bare Base32 key must parse: ${noisyBare}`);
        assert.equal(parsedBare.kind, 'key');
        assert.equal(parsedBare.secret, rawSecret);

        const atMs = randInt(rng, 1_000_000, 2_100_000_000) * 1000;
        const code6 = totp(rawSecret, { algorithm: 'SHA1', digits: 6, period: 30, at: atMs });
        assert.match(code6, /^\d{6}$/);
        // Dual-implementation cross-check against ops/cloud-server/account-vault-crypto.mjs generateTotpCode!
        const vaultOracle = generateTotpCode(rawSecret, { nowMs: atMs, digits: 6, periodSec: 30 });
        assert.equal(code6, vaultOracle.code, `TOTP mismatch vs account-vault-crypto generateTotpCode at ${atMs}`);

        const alg = pick(rng, ['SHA1', 'SHA256', 'SHA512']);
        const digits = pick(rng, [6, 8]);
        const period = pick(rng, [30, 60]);
        const padSuffix = rng() < 0.5 ? pick(rng, ['=', '==', '===', '====', '%3D%3D%3D', '%20===']) : '';
        const uri = `otpauth://totp/Google:chaos${i}%40example.test?secret=${rawSecret.toLowerCase()}${padSuffix}&issuer=Google&algorithm=${alg.toLowerCase()}&digits=${digits}&period=${period}`;
        const parsedUri = parseSeed(uri);
        assert.ok(parsedUri);
        assert.equal(parsedUri.kind, 'otpauth');
        assert.equal(parsedUri.secret, rawSecret);
        assert.equal(parsedUri.issuer, 'Google');
        assert.equal(parsedUri.label, `Google:chaos${i}@example.test`);
        assert.equal(parsedUri.algorithm, alg);
        assert.equal(parsedUri.digits, digits);
        assert.equal(parsedUri.period, period);

        const uriCode = totp(parsedUri.secret, { ...parsedUri, at: atMs });
        assert.equal(uriCode.length, digits);
        assert.match(uriCode, /^\d+$/);
    }

    // Adversarial Base32 & URI inputs
    for (const invalidB32 of ['0189INVALID', 'JBSWY3DP!@#', '中文密钥', 'A===B']) {
        assert.throws(() => base32Decode(invalidB32), /base32 非法字符/);
    }
    for (const rejectedSeed of [
        '',
        '   ',
        'JBSWY3DP', // < 10 chars
        'https://accounts.google.com/signin',
        'javascript:alert(1)',
        'otpauth://totp/Google?issuer=Google', // missing secret
        'otpauth://totp/Google?secret=SHORT', // < 10 chars
        'otpauth://totp/Google?secret=JBSWY3DP====', // < 10 chars after stripping '=' padding
        'otpauth://totp/Google?secret=JBSWY===3DPEHPK3PXP', // interior '=' forbidden
        'otpauth://totp/Google?secret=001188990011', // non-base32 digits 0/1/8/9
    ]) {
        assert.equal(parseSeed(rejectedSeed), null, `Adversarial seed must be rejected: ${rejectedSeed}`);
    }

    // RFC 4648 '='-padded otpauth:// URIs succeed in both parseSeed() and CLI (--secret -)
    const totpCliPath = path.join(REPO_ROOT, 'scripts', 'totp-from-qr.mjs');
    for (const paddedUri of [
        'otpauth://totp/Google:pad@example.test?secret=JBSWY3DPEHPK3PXP===&issuer=Google',
        'otpauth://totp/Google?secret=JBSWY3DPEHPK3PXP====',
        'otpauth://totp/Google:enc@example.test?secret=jbswy3dpehpk3pxp%3D%3D%3D&issuer=Google',
    ]) {
        const parsedPadded = parseSeed(paddedUri);
        assert.ok(parsedPadded, `RFC 4648 '='-padded otpauth URI must parse: ${paddedUri}`);
        assert.equal(parsedPadded.kind, 'otpauth');
        assert.equal(parsedPadded.secret, 'JBSWY3DPEHPK3PXP');
        assert.equal(
            totp(parsedPadded.secret, { at: 1_700_000_000_000 }),
            generateTotpCode('JBSWY3DPEHPK3PXP', { nowMs: 1_700_000_000_000 }).code
        );
    }

    const paddedCliJson = spawnSync(
        process.execPath,
        [totpCliPath, '--json', '--email', 'PadUser@Example.Test', '--secret', '-'],
        {
            input: 'otpauth://totp/Google:pad@example.test?secret=JBSWY3DPEHPK3PXP===&issuer=Google\n',
            encoding: 'utf8',
            timeout: 10_000,
        }
    );
    assert.equal(paddedCliJson.status, 0, `CLI must succeed on '='-padded otpauth URI: ${paddedCliJson.stderr}`);
    assert.equal(paddedCliJson.signal, null);
    assert.equal(paddedCliJson.stderr, '');
    const paddedPayload = JSON.parse(paddedCliJson.stdout.trim());
    assert.equal(paddedPayload.totpSecret, 'JBSWY3DPEHPK3PXP');
    assert.equal(paddedPayload.email, 'paduser@example.test');
    assert.equal(paddedPayload.issuer, 'Google');
    assert.equal(paddedPayload.label, 'Google:pad@example.test');
    assert.match(paddedPayload.code, /^\d{6}$/);

    const paddedCliQuiet = spawnSync(
        process.execPath,
        [totpCliPath, '--quiet', '--secret', '-'],
        {
            input: 'otpauth://totp/Google?secret=jbswy3dpehpk3pxp====',
            encoding: 'utf8',
            timeout: 10_000,
        }
    );
    assert.equal(paddedCliQuiet.status, 0);
    assert.equal(paddedCliQuiet.stderr, '');
    assert.equal(paddedCliQuiet.stdout.trim(), 'JBSWY3DPEHPK3PXP');

    // Malformed otpauth:// URLs & invalid percent-encoded label paths fail cleanly with controlled
    // validation errors (zero uncaught ERR_INVALID_URL / TypeError / URIError, zero secret echo)
    const malformedOtpauthCanary = 'JBSWY3DPEHPK3PXP777777';
    for (const malformedUri of [
        'otpauth://[::1',
        'otpauth://',
        'otpauth://[unclosed-v6/Google?secret=JBSWY3DPEHPK3PXP',
        'otpauth://totp:badport/Google?secret=JBSWY3DPEHPK3PXP',
        `otpauth://totp/bad%ZZ?secret=${malformedOtpauthCanary}`,
        `otpauth://totp/Google%ZZbad?secret=${malformedOtpauthCanary}`,
        'otpauth://totp/trailing%?secret=JBSWY3DPEHPK3PXP',
    ]) {
        assert.throws(
            () => parseSeed(malformedUri),
            (err) => {
                assert.ok(err instanceof Error);
                assert.equal(err instanceof TypeError, false, `Must not throw raw TypeError on ${malformedUri}`);
                assert.equal(err instanceof URIError, false, `Must not throw raw URIError on ${malformedUri}`);
                assert.notEqual(err.code, 'ERR_INVALID_URL');
                assert.equal(err.code, 'ERR_INVALID_OTPAUTH_URI');
                assert.match(err.message, /otpauth/i);
                assert.equal(err.message.includes(malformedOtpauthCanary), false, 'Validation error must not echo secret');
                return true;
            },
            `Expected controlled validation Error for ${malformedUri}`
        );
    }

    for (const cliBadUri of [
        'otpauth://[::1',
        'otpauth://',
        `otpauth://totp/bad%ZZ?secret=${malformedOtpauthCanary}`,
    ]) {
        const badCli = spawnSync(
            process.execPath,
            [totpCliPath, '--secret', '-'],
            {
                input: `${cliBadUri}\n`,
                encoding: 'utf8',
                timeout: 10_000,
            }
        );
        assert.notEqual(badCli.status, 0, `CLI must exit non-zero on malformed URI ${cliBadUri}`);
        assert.equal(badCli.status, 1);
        assert.equal(badCli.signal, null);
        assert.equal(badCli.stdout, '');
        assert.match(badCli.stderr, /otpauth/i);
        assert.equal(badCli.stderr.includes('ERR_INVALID_URL'), false);
        assert.equal(badCli.stderr.includes('TypeError'), false);
        assert.equal(badCli.stderr.includes('URIError'), false);
        assert.equal(badCli.stderr.includes(malformedOtpauthCanary), false);
    }
});
