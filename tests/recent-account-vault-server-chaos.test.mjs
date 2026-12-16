// SPDX-License-Identifier: AGPL-3.0-or-later
// High-intensity adversarial chaos test suite for Account Vault Server Store & vault-ops:
//   - 51b4a57 ([v1.0.116] Account Vault PostgreSQL server store, envelope encryption, leases & sync)
//   - 3e231aa ([v1.0.117] Lazy-load pg in run-e2e-pg-tp5.mjs for macOS -> tp5 delegation)
//   - b3bb28d ([v1.0.120] Account Vault review fixes: Zstd cap, S1/S2/S5/S10 guards, redaction)
//   - b608e21 ([v1.0.122] Minimal-privilege app startup probe & root-0440 KEK read on tp5)
//   - a38baca ([v1.0.123] Underscore PG cluster name, conf.d, and probe vault.account_leases)
//
// SAFETY GUARANTEES (AGENTS.md):
//   - NEVER connects to or touches tp5 production PostgreSQL or /opt/camoufox-cloud.
//   - Uses an ACID snapshot-isolated in-memory PG simulator + SQLSTATE fault injector.
//   - All HTTP servers bind strictly to 127.0.0.1:0 with PING0_GATE=off.
//   - All os.tmpdir() directories, sockets, and child processes are 100% cleaned up in after/finally.

process.env.PING0_GATE = 'off';

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
    ALL_VAULT_SCOPES,
    MACHINE_TOKEN_PREFIX,
    MAX_LEASE_TTL_SEC,
    MIN_LEASE_TTL_SEC,
    VAULT_ERROR_CODES,
    VAULT_SCOPES,
    buildVaultAad
} from '../ops/cloud-server/account-vault-contract.mjs';
import {
    assertNoSecretKeys,
    generateKekRing,
    hmacFingerprint,
    loadKekRing,
    openBlobBuffer,
    openField,
    redactText,
    rewrapDek,
    sealBlobBuffer,
    sealField,
    writeKekRingFile
} from '../ops/cloud-server/account-vault-crypto.mjs';
import { createAccountVaultBlobStore } from '../ops/cloud-server/account-vault-blobs.mjs';
import { createVaultPgPool } from '../ops/cloud-server/account-vault-pg.mjs';
import { createAccountVaultRouteHandler } from '../ops/cloud-server/account-vault-routes.mjs';
import { createAccountVaultStore } from '../ops/cloud-server/account-vault-store.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const trackedTempDirs = new Set();

function makeTempDir(prefix = 'cfx-vault-srv-chaos-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    trackedTempDirs.add(dir);
    return dir;
}

function cleanupTempDir(dir) {
    if (!dir) return;
    try {
        fs.rmSync(dir, { recursive: true, force: true });
    } catch {
        // best-effort
    }
    trackedTempDirs.delete(dir);
}

test.after(() => {
    for (const dir of [...trackedTempDirs]) {
        cleanupTempDir(dir);
    }
});

function makePgError(message, code, detail = '') {
    const err = new Error(message);
    err.code = code;
    if (detail) err.detail = detail;
    return err;
}

function cloneBufferOrValue(val) {
    if (val === null || val === undefined) return val;
    if (Buffer.isBuffer(val)) return Buffer.from(val);
    if (val instanceof Date) return new Date(val.getTime());
    if (Array.isArray(val)) return val.map((item) => cloneBufferOrValue(item));
    if (typeof val === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(val)) {
            out[k] = cloneBufferOrValue(v);
        }
        return out;
    }
    return val;
}

function makeGoogleLoginCookies(count = 8, prefix = 'SYNTH_COOKIE_VAL_') {
    const names = [
        'SID', 'HSID', 'SSID', 'APISID', 'SAPISID',
        '__Secure-1PSID', '__Secure-3PSID', '__Secure-1PAPISID', '__Secure-3PAPISID',
        '__Secure-1PSIDTS', '__Secure-3PSIDTS', 'SIDCC', '__Secure-1PSIDCC', '__Secure-3PSIDCC'
    ];
    return names.slice(0, count).map((name, idx) => ({
        name,
        value: `${prefix}${idx}_${name}`,
        domain: '.google.com',
        path: '/',
        expires: Math.floor(Date.now() / 1000) + 86400
    }));
}

function listFilesRecursive(rootDir) {
    if (!fs.existsSync(rootDir)) return [];
    const results = [];
    for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
        const full = path.join(rootDir, entry.name);
        if (entry.isDirectory()) {
            results.push(...listFilesRecursive(full));
        } else {
            results.push(full);
        }
    }
    return results;
}

/**
 * Stateful ACID snapshot-isolated PostgreSQL simulator & SQLSTATE fault injector
 * tailored to Account Vault Server Store's exact SQL surface.
 * NEVER opens any TCP/Unix socket to real PostgreSQL.
 */
function createChaosPgSimulator({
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
        'vault.cloud_stream_sessions'
    ],
    allowDdl = true,
    allowSelectAccounts = true,
    nowFn = () => new Date()
} = {}) {
    let committedState = {
        tables: new Set(existingTables),
        accounts: [],
        account_credentials: [],
        account_oauth_tokens: [],
        devices: [],
        device_snapshots: [],
        account_events: [],
        phone_usage_events: [],
        account_leases: [],
        machine_tokens: [],
        audit_logs: [],
        seq: {
            audit: 1,
            events: 1,
            phone: 1
        }
    };

    const stats = {
        ddlAttempts: 0,
        begins: 0,
        commits: 0,
        rollbacks: 0,
        queries: 0
    };

    const faultRules = [];
    let txLockQueue = Promise.resolve();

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
                    c.account_id === a.id &&
                    (c.cred_type === 'totp_secret' || c.cred_type === 'otpauth_uri') &&
                    c.is_current === true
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
                ...cloneBufferOrValue(a),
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
                lease_unclean_exit_flag: lease?.unclean_exit_flag ?? false
            };
        });
    }

    async function executeAgainstState(state, rawSql, params = [], inTx = false) {
        stats.queries += 1;
        const norm = String(rawSql || '').replace(/\s+/g, ' ').trim();
        // Yield microtask randomly to maximize async interleaving under Promise.all storms
        await Promise.resolve();

        checkFaults(norm, params, inTx);

        // PostgreSQL UTF-8 wire constraint: NUL byte 0x00 in text parameter triggers 22021
        for (const p of params) {
            if (typeof p === 'string' && p.includes('\0')) {
                throw makePgError('invalid byte sequence for encoding "UTF8": 0x00', '22021');
            }
        }

        if (norm === 'SELECT NOW() AS db_now') {
            return { rows: [{ db_now: nowFn() }] };
        }

        // Migration readiness probe (b608e21 + a38baca + 002 v2_ready + 003 v3_ready + 004 v4_ready)
        if (norm.includes('to_regclass(') && (norm.includes('AS ready') || norm.includes('AS v1_ready'))) {
            if (norm.includes('AS v1_ready')) {
                const v1Tables = ['vault.accounts', 'vault.account_leases', 'vault.audit_logs', 'vault.machine_tokens'];
                const v1Ready = v1Tables.every((t) => state.tables.has(t));
                const v2Ready = state.tables.has('vault.resource_leases');
                const v3Ready =
                    state.tables.has('vault.account_grants') &&
                    state.tables.has('vault.cloud_stream_sessions');
                const v4Ready = v3Ready;
                return { rows: [{ v1_ready: v1Ready, v2_ready: v2Ready, v3_ready: v3Ready, v4_ready: v4Ready }] };
            }
            const regMatches = [...norm.matchAll(/to_regclass\('([^']+)'\)\s+IS\s+NOT\s+NULL/gi)];
            const ready = regMatches.length > 0 && regMatches.every((m) => state.tables.has(m[1]));
            return { rows: [{ ready }] };
        }

        if (norm === 'SELECT 1 FROM vault.accounts LIMIT 0') {
            if (!state.tables.has('vault.accounts')) {
                throw makePgError('relation "vault.accounts" does not exist', '42P01');
            }
            if (!allowSelectAccounts) {
                throw makePgError('permission denied for table accounts', '42501');
            }
            return { rows: [] };
        }

        if (norm === 'SELECT 1 FROM vault.resource_leases LIMIT 0') {
            if (!state.tables.has('vault.resource_leases')) {
                throw makePgError('relation "vault.resource_leases" does not exist', '42P01');
            }
            if (!allowSelectAccounts) {
                throw makePgError('permission denied for table resource_leases', '42501');
            }
            return { rows: [] };
        }

        if (norm === 'SELECT 1 FROM vault.account_grants LIMIT 0' || norm === 'SELECT proxy_override_meta_json FROM vault.account_grants LIMIT 0') {
            if (!state.tables.has('vault.account_grants')) {
                throw makePgError('relation "vault.account_grants" does not exist', '42P01');
            }
            if (!allowSelectAccounts) {
                throw makePgError('permission denied for table account_grants', '42501');
            }
            return { rows: [] };
        }

        if (norm === 'SELECT 1 FROM vault.cloud_stream_sessions LIMIT 0') {
            if (!state.tables.has('vault.cloud_stream_sessions')) {
                throw makePgError('relation "vault.cloud_stream_sessions" does not exist', '42P01');
            }
            if (!allowSelectAccounts) {
                throw makePgError('permission denied for table cloud_stream_sessions', '42501');
            }
            return { rows: [] };
        }

        // Full DDL migration scripts (001, 002, 003 & 004)
        if (
            norm.includes('CREATE SCHEMA IF NOT EXISTS vault') ||
            norm.includes('CREATE TABLE IF NOT EXISTS vault.resource_leases') ||
            norm.includes('CREATE TABLE IF NOT EXISTS vault.account_grants') ||
            norm.includes('CREATE TABLE IF NOT EXISTS vault.cloud_stream_sessions') ||
            norm.includes('ALTER TABLE vault.account_grants')
        ) {
            stats.ddlAttempts += 1;
            if (!allowDdl) {
                throw makePgError('permission denied for database camoufox_vault', '42501');
            }
            if (norm.includes('CREATE SCHEMA IF NOT EXISTS vault')) {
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
                    'vault.audit_logs'
                ]) {
                    state.tables.add(tbl);
                }
            }
            if (norm.includes('CREATE TABLE IF NOT EXISTS vault.resource_leases')) {
                state.tables.add('vault.resource_leases');
            }
            if (norm.includes('CREATE TABLE IF NOT EXISTS vault.account_grants')) {
                state.tables.add('vault.account_grants');
            }
            if (norm.includes('CREATE TABLE IF NOT EXISTS vault.cloud_stream_sessions')) {
                state.tables.add('vault.cloud_stream_sessions');
            }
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
                created_at: nowFn().toISOString()
            };
            state.audit_logs.push(row);
            return { rows: [cloneBufferOrValue(row)] };
        }

        if (norm.includes('FROM vault.audit_logs')) {
            let rows = [...state.audit_logs];
            let idx = 0;
            if (norm.includes('action = $')) {
                const wantAction = params[idx++];
                rows = rows.filter((r) => r.action === wantAction);
            }
            if (norm.includes('account_id = $')) {
                const wantAcct = params[idx++];
                rows = rows.filter((r) => r.account_id === wantAcct);
            }
            const limit = Number(params[params.length - 1] || 100);
            rows.sort((a, b) => b.id - a.id);
            return { rows: cloneBufferOrValue(rows.slice(0, limit)) };
        }

        // Machine tokens
        if (norm.startsWith('INSERT INTO vault.machine_tokens')) {
            const [id, name, machineId, tokenPrefix, tokenHash, scopes, ownerUserId, allowedCidrs, expiresAt, createdAt] = params;
            if (state.machine_tokens.some((t) => t.name === name || t.token_hash === tokenHash)) {
                throw makePgError('duplicate key value violates unique constraint "machine_tokens_name_key"', '23505');
            }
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
                created_at: createdAt
            };
            state.machine_tokens.push(row);
            return { rows: [cloneBufferOrValue(row)] };
        }

        if (norm.includes('FROM vault.machine_tokens WHERE token_hash = $1')) {
            const found = state.machine_tokens.find((t) => t.token_hash === params[0]);
            return { rows: found ? [cloneBufferOrValue(found)] : [] };
        }

        if (norm.startsWith('UPDATE vault.machine_tokens SET last_used_at =')) {
            const found = state.machine_tokens.find((t) => t.id === params[0]);
            if (found) {
                found.last_used_at = params[1];
                found.last_used_ip = params[2];
            }
            return { rows: [] };
        }

        if (norm.includes('FROM vault.machine_tokens ORDER BY created_at DESC')) {
            const sorted = [...state.machine_tokens].sort((a, b) =>
                String(b.created_at).localeCompare(String(a.created_at))
            );
            return { rows: cloneBufferOrValue(sorted) };
        }

        if (norm.startsWith('UPDATE vault.machine_tokens SET revoked_at = COALESCE')) {
            const found = state.machine_tokens.find((t) => t.id === params[0]);
            if (!found) return { rows: [] };
            if (!found.revoked_at) found.revoked_at = params[1];
            return { rows: [cloneBufferOrValue(found)] };
        }

        // Account list & single account join query
        if (norm.includes('FROM vault.accounts a LEFT JOIN vault.account_oauth_tokens ot')) {
            let rows = buildAccountListRows(state);
            if (norm.includes('WHERE a.id = $1::uuid')) {
                rows = rows.filter((r) => r.id === params[0]);
            } else if (norm.includes('WHERE lower(a.email) = $1 OR a.acct_id = $2')) {
                rows = rows.filter((r) => r.email.toLowerCase() === params[0] || r.acct_id === params[1]);
            }
            return { rows };
        }

        // resolveAccountRow
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE id = $1::uuid')) {
            const row = state.accounts.find((a) => a.id === params[0]);
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE lower(email) = $1')) {
            const row = state.accounts.find((a) => a.email.toLowerCase() === params[0]);
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.accounts WHERE acct_id = $1 OR lower(email) = $2')) {
            const row = state.accounts.find((a) => a.acct_id === params[0] || a.email.toLowerCase() === params[1]);
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
        }

        // Insert & update vault.accounts
        if (norm.startsWith('INSERT INTO vault.accounts (')) {
            const [id, email, acctId, stage, lastEvent, nowIso] = params;
            if (
                state.accounts.some(
                    (a) => a.email.toLowerCase() === String(email).toLowerCase() || a.acct_id === acctId
                )
            ) {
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
                updated_at: nowIso
            };
            state.accounts.push(row);
            return { rows: [cloneBufferOrValue(row)] };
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
                row.recovery_phone_enc = cloneBufferOrValue(params[12]);
                row.recovery_phone_iv = cloneBufferOrValue(params[13]);
                row.recovery_phone_auth_tag = cloneBufferOrValue(params[14]);
                row.recovery_phone_wrapped_dek = cloneBufferOrValue(params[15]);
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

        // Credentials
        if (norm.includes('FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = $2 AND is_current = TRUE')) {
            const row = state.account_credentials.find(
                (c) => c.account_id === params[0] && c.cred_type === params[1] && c.is_current === true
            );
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
        }
        if (norm.startsWith('UPDATE vault.account_credentials SET is_current = FALSE WHERE id = $1::uuid')) {
            const row = state.account_credentials.find((c) => c.id === params[0]);
            if (row) row.is_current = false;
            return { rows: [] };
        }
        if (norm.includes('MAX(version), 0) AS max_v FROM vault.account_credentials')) {
            const matching = state.account_credentials.filter(
                (c) => c.account_id === params[0] && c.cred_type === params[1]
            );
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
                ciphertext: cloneBufferOrValue(params[4]),
                iv: cloneBufferOrValue(params[5]),
                auth_tag: cloneBufferOrValue(params[6]),
                wrapped_dek: cloneBufferOrValue(params[7]),
                kek_version: Number(params[8]),
                fingerprint_sha256: params[9],
                source_via: params[10],
                created_at: params[11]
            });
            return { rows: [] };
        }
        if (norm.includes("FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = 'password' AND is_current = TRUE")) {
            const row = state.account_credentials.find(
                (c) => c.account_id === params[0] && c.cred_type === 'password' && c.is_current === true
            );
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
        }
        if (norm.includes('FROM vault.account_credentials WHERE account_id = $1::uuid AND cred_type = ANY($2::text[])')) {
            const types = Array.isArray(params[1]) ? params[1] : [];
            const matching = state.account_credentials
                .filter((c) => c.account_id === params[0] && types.includes(c.cred_type) && c.is_current === true)
                .sort((a, b) => (a.cred_type === 'totp_secret' ? 0 : 1) - (b.cred_type === 'totp_secret' ? 0 : 1));
            return { rows: matching[0] ? [cloneBufferOrValue(matching[0])] : [] };
        }

        // OAuth tokens
        if (norm.includes('FROM vault.account_oauth_tokens WHERE account_id = $1::uuid AND provider = $2 AND is_current = TRUE')) {
            const row = state.account_oauth_tokens.find(
                (t) => t.account_id === params[0] && t.provider === params[1] && t.is_current === true
            );
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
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
            const matching = state.account_oauth_tokens.filter(
                (t) => t.account_id === params[0] && t.provider === params[1]
            );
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
                payload_enc: cloneBufferOrValue(params[4]),
                iv: cloneBufferOrValue(params[5]),
                auth_tag: cloneBufferOrValue(params[6]),
                wrapped_dek: cloneBufferOrValue(params[7]),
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
                updated_at: params[17]
            });
            return { rows: [] };
        }
        if (norm.includes("FROM vault.account_oauth_tokens WHERE account_id = $1::uuid AND provider = 'antigravity' AND is_current = TRUE")) {
            const row = state.account_oauth_tokens.find(
                (t) => t.account_id === params[0] && t.provider === 'antigravity' && t.is_current === true
            );
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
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
                    ingested_at: params[7]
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
                ingested_at: params[6]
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
                    ingested_at: params[9]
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
                ingested_at: params[8]
            });
            return { rows: [] };
        }

        if (norm.includes('FROM vault.phone_usage_events p')) {
            const limit = Number(params[0] || 5000);
            const joined = state.phone_usage_events.map((p) => {
                const acct = state.accounts.find((a) => a.id === p.account_id);
                return {
                    ...cloneBufferOrValue(p),
                    email: acct ? acct.email.toLowerCase() : null
                };
            });
            return { rows: joined.slice(0, limit) };
        }

        // Leases
        if (norm.startsWith('SELECT * FROM vault.account_leases WHERE account_id = $1::uuid')) {
            if (!state.tables.has('vault.account_leases')) {
                throw makePgError('relation "vault.account_leases" does not exist', '42P01');
            }
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
        }

        if (norm.startsWith('UPDATE vault.account_leases SET last_heartbeat_at =')) {
            const row = state.account_leases.find((l) => l.account_id === params[0]);
            if (row) {
                row.last_heartbeat_at = params[1];
                row.expires_at = params[2];
                if (params[3] !== null && params[3] !== undefined) {
                    row.holder_pid = params[3];
                }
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
                        unclean_exit_flag: false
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
                uncleanFlag
            ] = params;
            const existing = state.account_leases.find((l) => l.account_id === accountId);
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
                unclean_exit_flag: Boolean(uncleanFlag)
            };
            if (existing) {
                Object.assign(existing, nextRow);
            } else {
                state.account_leases.push(nextRow);
            }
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

        // Devices & snapshots
        if (norm.startsWith('SELECT device_id') && norm.includes('FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return {
                rows: row ? [{ device_id: row.device_id, account_id: row.account_id }] : []
            };
        }
        if (norm.startsWith('SELECT account_id FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [{ account_id: row.account_id }] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE device_id = $1 AND (account_id IS NULL OR account_id = $2::uuid)')) {
            const row = state.devices.find(
                (d) => d.device_id === params[0] && (!d.account_id || d.account_id === params[1])
            );
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE device_id = $1')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
        }
        if (norm.startsWith('SELECT * FROM vault.devices WHERE account_id = $1::uuid ORDER BY updated_at DESC LIMIT 1')) {
            const rows = state.devices
                .filter((d) => d.account_id === params[0])
                .sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at)));
            return { rows: rows[0] ? [cloneBufferOrValue(rows[0])] : [] };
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
                row.profile_spec_enc = cloneBufferOrValue(params[9]);
                row.iv = cloneBufferOrValue(params[10]);
                row.auth_tag = cloneBufferOrValue(params[11]);
                row.wrapped_dek = cloneBufferOrValue(params[12]);
                row.kek_version = Number(params[13]);
                row.spec_sha256 = params[14];
                row.spec_version = Number(row.spec_version || 1) + 1;
                row.updated_at = params[15];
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
                profile_spec_enc: cloneBufferOrValue(params[9]),
                iv: cloneBufferOrValue(params[10]),
                auth_tag: cloneBufferOrValue(params[11]),
                wrapped_dek: cloneBufferOrValue(params[12]),
                kek_version: Number(params[13]),
                spec_sha256: params[14],
                spec_version: 1,
                latest_snapshot_id: null,
                good_snapshot_id: null,
                created_at: params[15],
                updated_at: params[15]
            });
            return { rows: [] };
        }
        if (norm.startsWith('UPDATE vault.devices SET latest_snapshot_id =')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            if (row) {
                row.latest_snapshot_id = params[1];
                row.good_snapshot_id = params[2];
                row.updated_at = params[3];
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
                rows: row
                    ? [{ id: row.id, content_sha256: row.content_sha256, login_cookie_count: row.login_cookie_count }]
                    : []
            };
        }
        if (norm.startsWith('SELECT * FROM vault.device_snapshots WHERE id = $1::uuid')) {
            const row = state.device_snapshots.find((s) => s.id === params[0]);
            return { rows: row ? [cloneBufferOrValue(row)] : [] };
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
                wrapped_dek: cloneBufferOrValue(params[8]),
                iv: cloneBufferOrValue(params[9]),
                auth_tag: cloneBufferOrValue(params[10]),
                kek_version: Number(params[11]),
                total_cookie_count: Number(params[12]),
                login_cookie_count: Number(params[13]),
                uploaded_by_machine_id: params[14],
                lease_fencing_token: params[15],
                created_at: params[16]
            });
            return { rows: [] };
        }

        // reconcileDigest
        if (norm.includes('AS password_fp') && norm.includes('AS latest_revision')) {
            const sorted = [...state.accounts].sort((a, b) =>
                a.email.toLowerCase().localeCompare(b.email.toLowerCase())
            );
            const rows = sorted.map((a) => {
                const pw = state.account_credentials.find(
                    (c) => c.account_id === a.id && c.cred_type === 'password' && c.is_current
                );
                const totp = state.account_credentials.find(
                    (c) => c.account_id === a.id && c.cred_type === 'totp_secret' && c.is_current
                );
                const otp = state.account_credentials.find(
                    (c) => c.account_id === a.id && c.cred_type === 'otpauth_uri' && c.is_current
                );
                const ot = state.account_oauth_tokens.find(
                    (t) => t.account_id === a.id && t.provider === 'antigravity' && t.is_current
                );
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
                    totp_fp: totp?.fingerprint_sha256 || otp?.fingerprint_sha256 || null,
                    rt_fp: ot?.fingerprint_sha256 || null,
                    latest_revision: latestRev
                };
            });
            return { rows };
        }

        // rotateKek queries
        if (norm.includes('SELECT id, recovery_phone_wrapped_dek, recovery_phone_kek_version FROM vault.accounts')) {
            const targetVer = Number(params[0]);
            const rows = state.accounts
                .filter((a) => a.recovery_phone_wrapped_dek !== null && Number(a.recovery_phone_kek_version) !== targetVer)
                .sort((a, b) => a.id.localeCompare(b.id));
            return { rows: cloneBufferOrValue(rows) };
        }
        if (norm.startsWith('UPDATE vault.accounts SET recovery_phone_wrapped_dek = $2')) {
            const row = state.accounts.find((a) => a.id === params[0]);
            if (row) {
                row.recovery_phone_wrapped_dek = cloneBufferOrValue(params[1]);
                row.recovery_phone_kek_version = Number(params[2]);
            }
            return { rows: [] };
        }
        if (norm.includes('SELECT id, account_id, wrapped_dek, kek_version FROM vault.account_credentials WHERE kek_version <> $1')) {
            const targetVer = Number(params[0]);
            const rows = state.account_credentials
                .filter((c) => Number(c.kek_version) !== targetVer)
                .sort((a, b) => a.id.localeCompare(b.id));
            return { rows: cloneBufferOrValue(rows) };
        }
        if (norm.startsWith('UPDATE vault.account_credentials SET wrapped_dek = $2')) {
            const row = state.account_credentials.find((c) => c.id === params[0]);
            if (row) {
                row.wrapped_dek = cloneBufferOrValue(params[1]);
                row.kek_version = Number(params[2]);
            }
            return { rows: [] };
        }
        if (norm.includes('SELECT id, account_id, wrapped_dek, kek_version FROM vault.account_oauth_tokens WHERE kek_version <> $1')) {
            const targetVer = Number(params[0]);
            const rows = state.account_oauth_tokens
                .filter((t) => Number(t.kek_version) !== targetVer)
                .sort((a, b) => a.id.localeCompare(b.id));
            return { rows: cloneBufferOrValue(rows) };
        }
        if (norm.startsWith('UPDATE vault.account_oauth_tokens SET wrapped_dek = $2')) {
            const row = state.account_oauth_tokens.find((t) => t.id === params[0]);
            if (row) {
                row.wrapped_dek = cloneBufferOrValue(params[1]);
                row.kek_version = Number(params[2]);
            }
            return { rows: [] };
        }
        if (norm.includes('SELECT device_id, wrapped_dek, kek_version FROM vault.devices WHERE kek_version <> $1')) {
            const targetVer = Number(params[0]);
            const rows = state.devices
                .filter((d) => Number(d.kek_version) !== targetVer)
                .sort((a, b) => a.device_id.localeCompare(b.device_id));
            return { rows: cloneBufferOrValue(rows) };
        }
        if (norm.startsWith('UPDATE vault.devices SET wrapped_dek = $2')) {
            const row = state.devices.find((d) => d.device_id === params[0]);
            if (row) {
                row.wrapped_dek = cloneBufferOrValue(params[1]);
                row.kek_version = Number(params[2]);
            }
            return { rows: [] };
        }
        if (norm.includes('SELECT id, device_id, wrapped_dek, kek_version FROM vault.device_snapshots WHERE kek_version <> $1')) {
            const targetVer = Number(params[0]);
            const rows = state.device_snapshots
                .filter((s) => Number(s.kek_version) !== targetVer)
                .sort((a, b) => a.id.localeCompare(b.id));
            return { rows: cloneBufferOrValue(rows) };
        }
        if (norm.startsWith('UPDATE vault.device_snapshots SET wrapped_dek = $2')) {
            const row = state.device_snapshots.find((s) => s.id === params[0]);
            if (row) {
                row.wrapped_dek = cloneBufferOrValue(params[1]);
                row.kek_version = Number(params[2]);
            }
            return { rows: [] };
        }

        throw new Error(`Unhandled SQL in ChaosPgSimulator: ${norm}`);
    }

    function cloneState(src) {
        return {
            tables: new Set(src.tables),
            accounts: cloneBufferOrValue(src.accounts),
            account_credentials: cloneBufferOrValue(src.account_credentials),
            account_oauth_tokens: cloneBufferOrValue(src.account_oauth_tokens),
            devices: cloneBufferOrValue(src.devices),
            device_snapshots: cloneBufferOrValue(src.device_snapshots),
            account_events: cloneBufferOrValue(src.account_events),
            phone_usage_events: cloneBufferOrValue(src.phone_usage_events),
            account_leases: cloneBufferOrValue(src.account_leases),
            machine_tokens: cloneBufferOrValue(src.machine_tokens),
            audit_logs: cloneBufferOrValue(src.audit_logs),
            seq: { ...src.seq }
        };
    }

    async function query(sql, params = []) {
        return executeAgainstState(committedState, sql, params, false);
    }

    async function withTransaction(fn) {
        let releaseMutex;
        const waitPrev = txLockQueue;
        txLockQueue = new Promise((resolve) => {
            releaseMutex = resolve;
        });
        await waitPrev;

        try {
            checkFaults('BEGIN', [], true);
            stats.begins += 1;
            const workingCopy = cloneState(committedState);
            const txClient = {
                query: (sql, params = []) => executeAgainstState(workingCopy, sql, params, true)
            };
            try {
                const res = await fn(txClient);
                checkFaults('COMMIT', [], true);
                committedState = workingCopy;
                stats.commits += 1;
                return res;
            } catch (err) {
                stats.rollbacks += 1;
                throw err;
            }
        } finally {
            releaseMutex();
        }
    }

    return {
        query,
        withTransaction,
        close: async () => {},
        addFaultRule,
        clearFaultRules,
        stats,
        getState: () => committedState
    };
}

// ============================================================================
// PILLAR 1: account-vault-crypto.mjs — Multi-Gen KEK Storm, Bit-Flips & 0440
// ============================================================================

test('Chaos 1.1: Multi-generation KEK rotation storm (v1/v2/v3/v5 coexistence, retired KEK decrypt-only, unknown keyId rejection)', () => {
    const k1 = crypto.randomBytes(32).toString('hex');
    const k2 = crypto.randomBytes(32).toString('hex');
    const k3 = crypto.randomBytes(32).toString('hex');
    const k5 = crypto.randomBytes(32).toString('hex'); // Non-contiguous jump v3 -> v5
    const pepper = crypto.randomBytes(32).toString('hex');

    const aadField = {
        table: 'account_credentials',
        entityId: '00000000-0000-4000-8000-000000000101',
        recordId: '00000000-0000-4000-8000-000000000202'
    };
    const aadBlob = {
        table: 'device_snapshots',
        entityId: 'acct-multigen01',
        recordId: '00000000-0000-4000-8000-000000000303'
    };

    const ringGen1 = { activeVersion: 1, keys: { 1: k1 }, pepper };
    const ringGen2 = { activeVersion: 2, keys: { 1: k1, 2: k2 }, pepper };
    const ringGen3 = { activeVersion: 3, keys: { 1: k1, 2: k2, 3: k3 }, pepper };
    const ringGen5 = { activeVersion: 5, keys: { 1: k1, 2: k2, 3: k3, 5: k5 }, pepper };

    const s1 = sealField(ringGen1, 'SynthSecret-Gen1', aadField);
    const s2 = sealField(ringGen2, 'SynthSecret-Gen2', aadField);
    const s3 = sealField(ringGen3, 'SynthSecret-Gen3', aadField);
    const s5 = sealField(ringGen5, 'SynthSecret-Gen5', aadField);

    // Retired versions (v1..v3) are NEVER used for new seals when activeVersion=5
    for (let i = 0; i < 12; i += 1) {
        const fresh = sealField(ringGen5, `fresh-${i}`, aadField);
        assert.equal(fresh.kekVersion, 5);
    }

    // All 4 historical generations decrypt concurrently under ringGen5
    assert.equal(openField(ringGen5, s1, aadField).toString('utf8'), 'SynthSecret-Gen1');
    assert.equal(openField(ringGen5, s2, aadField).toString('utf8'), 'SynthSecret-Gen2');
    assert.equal(openField(ringGen5, s3, aadField).toString('utf8'), 'SynthSecret-Gen3');
    assert.equal(openField(ringGen5, s5, aadField).toString('utf8'), 'SynthSecret-Gen5');

    // HMAC fingerprint stays invariant across KEK rotations because pepper is preserved
    assert.equal(hmacFingerprint(ringGen1, 'same-password'), hmacFingerprint(ringGen5, 'same-password'));

    // Multi-hop DEK rewrap chain (v1 -> v2 -> v3 -> v5) never alters payload ciphertext, IV, or authTag
    const blobPlain = Buffer.from(JSON.stringify({ cookies: makeGoogleLoginCookies(10) }), 'utf8');
    const blobV1 = sealBlobBuffer(ringGen1, blobPlain, aadBlob);
    const hop2 = rewrapDek(ringGen2, blobV1.wrappedDek, 1, 2, aadBlob);
    const hop3 = rewrapDek(ringGen3, hop2.wrappedDek, 2, 3, aadBlob);
    const hop5 = rewrapDek(ringGen5, hop3.wrappedDek, 3, 5, aadBlob);
    assert.equal(hop5.kekVersion, 5);

    // Decommission retired keys v1..v3 completely: ringV5Purged only retains key 5
    const ringV5Purged = { activeVersion: 5, keys: { 5: k5 }, pepper };
    const openedAfterPurge = openBlobBuffer(
        ringV5Purged,
        {
            cipherBuf: blobV1.cipherBuf, // original untouched ciphertext bytes
            iv: blobV1.iv,
            authTag: blobV1.authTag,
            wrappedDek: hop5.wrappedDek,
            kekVersion: hop5.kekVersion,
            contentSha256: blobV1.contentSha256
        },
        aadBlob
    );
    assert.deepEqual(openedAfterPurge, blobPlain);

    // Unrotated v1 record against purged ring fails closed with vault_kek_version_missing
    assert.throws(
        () => openField(ringV5Purged, s1, aadField),
        (err) => err?.code === 'vault_kek_version_missing' && err?.statusCode === 500
    );

    // Unknown future keyId (v999) fails closed with vault_kek_version_missing
    assert.throws(
        () => openField(ringGen5, { ...s5, kekVersion: 999 }, aadField),
        (err) => err?.code === 'vault_kek_version_missing' && err?.statusCode === 500
    );

    // Attempting to rewrap to or from an unknown keyId fails closed
    assert.throws(
        () => rewrapDek(ringGen5, s1.wrappedDek, 1, 4, aadField),
        (err) => err?.code === 'vault_kek_version_missing'
    );
});

test('Chaos 1.2: Exhaustive single-bit flip tamper detection across ciphertext, IV, authTag, wrappedDek & AAD', () => {
    const ring = generateKekRing({ version: 2 });
    const aad = {
        table: 'account_oauth_tokens',
        entityId: '11111111-2222-4333-8444-555555555555',
        recordId: '66666666-7777-4888-8999-aaaaaaaaaaaa'
    };
    const secretPayload = Buffer.from(
        JSON.stringify({
            refresh_token: '1//0gSyntheticChaosBitFlipToken123456',
            access_token: 'ya29.SyntheticChaosAccess987654'
        }),
        'utf8'
    );

    const sealed = sealField(ring, secretPayload, aad);

    // 1) Flip single bit across every byte of 12-byte IV
    for (let byteIdx = 0; byteIdx < sealed.iv.length; byteIdx += 1) {
        const mutatedIv = Buffer.from(sealed.iv);
        mutatedIv[byteIdx] ^= 1 << (byteIdx % 8);
        assert.throws(
            () => openField(ring, { ...sealed, iv: mutatedIv }, aad),
            `IV bit flip at byte ${byteIdx} must fail GCM authentication`
        );
    }

    // 2) Flip single bit across every byte of 16-byte authTag
    for (let byteIdx = 0; byteIdx < sealed.authTag.length; byteIdx += 1) {
        const mutatedTag = Buffer.from(sealed.authTag);
        mutatedTag[byteIdx] ^= 1 << (byteIdx % 8);
        assert.throws(
            () => openField(ring, { ...sealed, authTag: mutatedTag }, aad),
            `authTag bit flip at byte ${byteIdx} must fail GCM authentication`
        );
    }

    // 3) Flip single bit across every byte of 60-byte wrappedDek (wrap IV + wrap Tag + encrypted 32B DEK)
    for (let byteIdx = 0; byteIdx < sealed.wrappedDek.length; byteIdx += 1) {
        const mutatedWrap = Buffer.from(sealed.wrappedDek);
        mutatedWrap[byteIdx] ^= 1 << (byteIdx % 8);
        assert.throws(
            () => openField(ring, { ...sealed, wrappedDek: mutatedWrap }, aad),
            `wrappedDek bit flip at byte ${byteIdx} must fail DEK unwrap`
        );
    }

    // 4) Flip single bit across sampled positions (start, middle, end) of ciphertext
    for (const pos of [0, 1, Math.floor(sealed.ciphertext.length / 2), sealed.ciphertext.length - 1]) {
        const mutatedCt = Buffer.from(sealed.ciphertext);
        mutatedCt[pos] ^= 0x01;
        assert.throws(
            () => openField(ring, { ...sealed, ciphertext: mutatedCt }, aad),
            `ciphertext bit flip at byte ${pos} must fail GCM authentication`
        );
    }

    // 5) Truncated / extended IV, authTag, wrappedDek lengths
    assert.throws(() => openField(ring, { ...sealed, iv: sealed.iv.subarray(0, 11) }, aad), /Invalid GCM IV length/);
    assert.throws(() => openField(ring, { ...sealed, authTag: sealed.authTag.subarray(0, 15) }, aad), /Invalid GCM authTag length/);
    assert.throws(() => openField(ring, { ...sealed, wrappedDek: sealed.wrappedDek.subarray(0, 59) }, aad), /Invalid wrapped DEK length/);
    assert.throws(() => openField(ring, { ...sealed, wrappedDek: Buffer.concat([sealed.wrappedDek, Buffer.from([0])]) }, aad), /Invalid wrapped DEK length/);

    // 6) Single-character AAD drift in table / entityId / recordId / delimiter injection
    for (const badAad of [
        { ...aad, table: 'account_oauth_token' },
        { ...aad, entityId: '11111111-2222-4333-8444-555555555554' },
        { ...aad, recordId: '66666666-7777-4888-8999-aaaaaaaaaaab' },
        { table: `${aad.table}|${aad.entityId}`, entityId: aad.recordId, recordId: '' }
    ]) {
        assert.throws(() => openField(ring, sealed, badAad));
    }

    // 7) Blob bit-flip tamper (both cipherBuf and wrappedDek)
    const sealedBlob = sealBlobBuffer(ring, secretPayload, aad);
    const badBlobCt = Buffer.from(sealedBlob.cipherBuf);
    badBlobCt[badBlobCt.length - 1] ^= 0x80;
    assert.throws(() => openBlobBuffer(ring, { ...sealedBlob, cipherBuf: badBlobCt }, aad));
    assert.notEqual(
        buildVaultAad({ table: 'a', entityId: 'b', recordId: 'c', kekVersion: 1 }).toString('utf8'),
        buildVaultAad({ table: 'a', entityId: 'b', recordId: 'c', kekVersion: 2 }).toString('utf8')
    );
});

test('Chaos 1.3: b608e21 root-0440 KEK permission matrix & corrupted/truncated/empty KEK file rejections', () => {
    const tmp = makeTempDir('cfx-kek-0440-chaos-');
    try {
        const ring = generateKekRing({ version: 1 });
        const keyPath = path.join(tmp, 'master.key');
        writeKekRingFile(keyPath, ring);

        // 0600 & 0400 always succeed
        fs.chmodSync(keyPath, 0o600);
        assert.deepEqual(loadKekRing(keyPath), ring);
        fs.chmodSync(keyPath, 0o400);
        assert.deepEqual(loadKekRing(keyPath), ring);

        // b608e21: 0440 succeeds ONLY when stat.uid === 0 (root)
        fs.chmodSync(keyPath, 0o440);
        const uid = typeof process.getuid === 'function' ? process.getuid() : -1;
        if (uid === 0) {
            // Running as root on tp5: root-owned 0440 MUST succeed
            const loaded0440 = loadKekRing(keyPath);
            assert.deepEqual(loaded0440, ring);

            // Non-root-owned 0440 MUST be rejected even when process is root!
            const nonRootKey = path.join(tmp, 'nonroot-0440.key');
            fs.writeFileSync(nonRootKey, JSON.stringify(ring), { mode: 0o440 });
            fs.chmodSync(nonRootKey, 0o440);
            fs.chownSync(nonRootKey, 65534, 65534);
            assert.throws(
                () => loadKekRing(nonRootKey),
                /Insecure KEK file permissions/
            );
        } else {
            assert.throws(() => loadKekRing(keyPath), /Insecure KEK file permissions/);
        }

        // Overly wide modes MUST be rejected even for root (0640 is group-writable/owner-rw+group-r != 0440)
        for (const badMode of [0o640, 0o660, 0o644, 0o444, 0o777, 0o040, 0o004]) {
            fs.chmodSync(keyPath, badMode);
            assert.throws(
                () => loadKekRing(keyPath),
                /Insecure KEK file permissions/,
                `Expected mode 0${badMode.toString(8)} to be rejected`
            );
        }

        // Directory path, missing path, empty file, corrupted JSON, truncated hex, missing activeVersion
        assert.throws(() => loadKekRing(''), /filePath is required/);
        assert.throws(() => loadKekRing(path.join(tmp, 'does-not-exist.key')), /not found/);
        assert.throws(() => loadKekRing(tmp), /not a regular file/);

        const badCases = [
            ['empty.key', '   \n\t  ', /empty/i],
            ['corrupt-json.key', '{"activeVersion": 1, "keys": {', /Failed to parse KEK ring JSON/],
            ['array-json.key', '[1,2,3]', /Invalid KEK ring object/],
            ['trunc-raw.key', 'a'.repeat(63), /Failed to parse KEK ring JSON/],
            ['nonhex-raw.key', 'z'.repeat(64), /Failed to parse KEK ring JSON/],
            [
                'trunc-ring-key.key',
                JSON.stringify({ activeVersion: 1, keys: { 1: 'abcd1234' } }),
                /64-character hex string/
            ],
            [
                'missing-active.key',
                JSON.stringify({ activeVersion: 2, keys: { 1: 'a'.repeat(64) } }),
                /missing activeVersion key: 2/
            ],
            [
                'zero-ver.key',
                JSON.stringify({ activeVersion: 0, keys: { 0: 'a'.repeat(64) } }),
                /positive integer/
            ],
            [
                'bad-pepper.key',
                JSON.stringify({ activeVersion: 1, keys: { 1: 'a'.repeat(64) }, pepper: 'short' }),
                /pepper must be a 64-character hex/
            ]
        ];

        for (const [name, content, expectedRe] of badCases) {
            const p = path.join(tmp, name);
            fs.writeFileSync(p, content, { mode: 0o600 });
            fs.chmodSync(p, 0o600);
            assert.throws(() => loadKekRing(p), expectedRe, `Case ${name} must throw ${expectedRe}`);
        }
    } finally {
        cleanupTempDir(tmp);
    }
});

// ============================================================================
// PILLAR 2: account-vault-pg.mjs & account-vault-store.mjs — Startup, Leases,
//           Optimistic Locking & Injected PG SQLSTATE Faults
// ============================================================================

test('Chaos 2.1: createVaultPgPool connection security boundary rejects non-TLS remote & host-param smuggling', async () => {
    // Non-loopback without TLS must fail closed synchronously before opening network connections
    for (const badArgs of [
        {},
        { pgUrl: 'not a url' },
        { pgUrl: 'http://127.0.0.1:5432/vault' },
        { pgUrl: 'postgres://u:p@198.51.100.42:5432/vault' },
        { pgUrl: 'postgres://u:p@198.51.100.42:5432/vault?sslmode=disable' },
        { pgUrl: 'postgres://u:p@198.51.100.42:5432/vault?sslmode=prefer' },
        { pgUrl: 'postgres://u:p@198.51.100.42:5432/vault?sslmode=allow' },
        // Host query-param smuggling on a loopback URL
        { pgUrl: 'postgres://u:p@127.0.0.1:5432/vault?host=198.51.100.99' },
        // Path traversal in socket ?host= or pgSocketDir
        { pgUrl: 'postgres:///vault?host=/var/run/../etc/passwd' },
        { pgUrl: 'postgres://u:p@localhost/vault?host=/var/run/../etc/passwd' },
        { pgSocketDir: 'relative/socket/dir', pgDatabase: 'vault' },
        { pgSocketDir: '/var/run/../escape', pgDatabase: 'vault' },
        { pgSocketDir: '/var/run/camoufox-vault-pg' } // missing pgDatabase
    ]) {
        assert.throws(() => createVaultPgPool(badArgs));
    }

    // Valid loopback, IPv6 loopback, Unix socket, and explicit TLS configs instantiate cleanly (lazy pool, closed immediately)
    for (const okArgs of [
        { pgUrl: 'postgres://u:p@127.0.0.1:15432/camoufox_vault', max: 1 },
        { pgUrl: 'postgresql://u:p@[::1]:15432/camoufox_vault', max: 1 },
        { pgUrl: 'postgres:///camoufox_vault?host=/var/run/camoufox-vault-pg', max: 1 },
        { pgUrl: 'postgres://u:p@localhost/camoufox_vault?host=/var/run/camoufox-vault-pg', max: 1 },
        { pgUrl: 'postgres://u:p@198.51.100.42:5432/vault?sslmode=verify-full', max: 1 },
        { pgSocketDir: '/var/run/camoufox-vault-pg', pgDatabase: 'camoufox_vault', max: 1 }
    ]) {
        const wrapper = createVaultPgPool(okArgs);
        await wrapper.close();
    }
});

test('Chaos 2.2: b608e21 minimal-privilege app startup vs a38baca missing vault.account_leases fail-closed probe', async () => {
    const tmp = makeTempDir('cfx-startup-probe-');
    try {
        const ring = generateKekRing({ version: 1 });
        const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmp, 'blobs') });

        // Case A (b608e21 + 002 + 003): Schema ready (v1 sentinel tables + v2 resource_leases + v3 grants/sessions), app role has NO DDL privileges
        const readyMinimalDb = createChaosPgSimulator({
            existingTables: [
                'vault.accounts',
                'vault.account_leases',
                'vault.audit_logs',
                'vault.machine_tokens',
                'vault.resource_leases',
                'vault.account_grants',
                'vault.cloud_stream_sessions'
            ],
            allowDdl: false, // CREATE SCHEMA / CREATE TABLE throws 42501
            allowSelectAccounts: true
        });
        const storeReady = createAccountVaultStore({ db: readyMinimalDb, kekRing: ring, blobStore });
        const migRes = await storeReady.runMigrations();
        assert.deepEqual(migRes, { ok: true, skippedExisting: true });
        assert.equal(readyMinimalDb.stats.ddlAttempts, 0, 'Minimal-privilege startup must skip DDL when schema is ready');

        // Case B (a38baca regression trap): legacy wrong table name `vault.leases` exists, but `vault.account_leases` is missing!
        // Under minimal-privilege app role, probe MUST return ready=false, fall through to DDL, and fail closed with 42501
        // instead of silently half-starting without `vault.account_leases`!
        const missingAccountLeasesDb = createChaosPgSimulator({
            existingTables: [
                'vault.accounts',
                'vault.leases', // wrong table name from pre-a38baca bug
                'vault.audit_logs',
                'vault.machine_tokens'
            ],
            allowDdl: false,
            allowSelectAccounts: true
        });
        const storeMissingLeases = createAccountVaultStore({
            db: missingAccountLeasesDb,
            kekRing: ring,
            blobStore
        });
        await assert.rejects(
            () => storeMissingLeases.runMigrations(),
            (err) => err?.code === '42501'
        );
        assert.equal(missingAccountLeasesDb.stats.ddlAttempts, 1);

        // Case C: Sentinel tables exist in catalog, but app role lacks SELECT on vault.accounts -> fails closed with 42501
        const ungrantedSelectDb = createChaosPgSimulator({
            existingTables: [
                'vault.accounts',
                'vault.account_leases',
                'vault.audit_logs',
                'vault.machine_tokens',
                'vault.resource_leases',
                'vault.account_grants',
                'vault.cloud_stream_sessions'
            ],
            allowDdl: false,
            allowSelectAccounts: false
        });
        const storeUngranted = createAccountVaultStore({ db: ungrantedSelectDb, kekRing: ring, blobStore });
        await assert.rejects(
            () => storeUngranted.runMigrations(),
            (err) => err?.code === '42501'
        );

        // Case D: Fresh DB with migrator role (allowDdl: true) executes full 001 + 002 + 003 migrations cleanly
        const freshMigratorDb = createChaosPgSimulator({
            existingTables: [],
            allowDdl: true
        });
        const storeMigrator = createAccountVaultStore({ db: freshMigratorDb, kekRing: ring, blobStore });
        const freshRes = await storeMigrator.runMigrations();
        assert.deepEqual(freshRes, { ok: true });
        assert.equal(freshMigratorDb.getState().tables.has('vault.account_leases'), true);
        assert.equal(freshMigratorDb.getState().tables.has('vault.account_grants'), true);
        assert.equal(freshMigratorDb.getState().tables.has('vault.cloud_stream_sessions'), true);
    } finally {
        cleanupTempDir(tmp);
    }
});

test('Chaos 2.3: High-concurrency cross-machine lease contention, expiry preemption & forged leaseToken/fencingToken attacks', async () => {
    const tmp = makeTempDir('cfx-lease-storm-');
    try {
        let nowMs = Date.parse('2026-12-14T12:00:00.000Z');
        const clock = () => new Date(nowMs);
        const db = createChaosPgSimulator({ nowFn: clock });
        const ring = generateKekRing({ version: 1 });
        const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmp, 'blobs') });
        const store = createAccountVaultStore({ db, kekRing: ring, blobStore, nowFn: clock });

        const ingested = await store.ingestAccount({
            email: 'lease-storm@example.test',
            acctId: 'acct-leasestorm01',
            credentials: {
                password: 'SynthLeaseStormPassword!1',
                totpSecret: 'JBSWY3DPEHPK3PXP'
            }
        });

        await store.pushDeviceBundle({
            accountIdOrEmail: ingested.accountId,
            deviceId: 'acct-leasestorm01',
            profileSpec: { id: 'acct-leasestorm01', os: 'macos' },
            storageState: { cookies: makeGoogleLoginCookies(8) }
        });

        // 1) Invalid TTL boundaries rejected
        await assert.rejects(
            () => store.acquireLease({ accountIdOrEmail: ingested.email, machineId: 'm0', ttlSec: MIN_LEASE_TTL_SEC - 1 }),
            (err) => err?.statusCode === 400 && err?.code === VAULT_ERROR_CODES.INVALID_INPUT
        );
        await assert.rejects(
            () => store.acquireLease({ accountIdOrEmail: ingested.email, machineId: 'm0', ttlSec: MAX_LEASE_TTL_SEC + 1 }),
            (err) => err?.statusCode === 400 && err?.code === VAULT_ERROR_CODES.INVALID_INPUT
        );

        // 2) 24-machine simultaneous acquireLease contention storm
        const contenders = Array.from({ length: 24 }, (_, i) => `workstation-${String(i + 1).padStart(2, '0')}`);
        const raceResults = await Promise.allSettled(
            contenders.map((mId, idx) =>
                store.acquireLease({
                    accountIdOrEmail: ingested.email,
                    deviceId: 'acct-leasestorm01',
                    machineId: mId,
                    hostname: `${mId}.local`,
                    pid: 10_000 + idx,
                    actor: `actor-${mId}`,
                    ttlSec: 60
                })
            )
        );

        const winners = raceResults.filter((r) => r.status === 'fulfilled').map((r) => r.value);
        const losers = raceResults.filter((r) => r.status === 'rejected').map((r) => r.reason);
        assert.equal(winners.length, 1, 'Exactly 1 machine must win concurrent lease acquisition');
        assert.equal(losers.length, 23);

        const winner = winners[0];
        assert.equal(winner.fencingToken, 1);
        assert.equal(winner.previousLeaseExpiredUncleanly, false);

        // Discover winner machineId from conflict holder metadata
        const holderMachineId = losers[0].holder?.machineId;
        assert.ok(contenders.includes(holderMachineId));
        for (const err of losers) {
            assert.equal(err.statusCode, 409);
            assert.equal(err.code, VAULT_ERROR_CODES.LEASE_CONFLICT);
            assert.equal(err.holder?.machineId, holderMachineId);
            assert.equal(err.holder?.fencingToken, 1);
        }

        // 3) Forged / cross-machine leaseToken & fencingToken attacks while lease is active
        const attackerMachine = contenders.find((m) => m !== holderMachineId);
        // Non-holder presenting stolen leaseToken under different machineId MUST fail
        await assert.rejects(
            () =>
                store.acquireLease({
                    accountIdOrEmail: ingested.email,
                    machineId: attackerMachine,
                    leaseToken: winner.leaseToken,
                    ttlSec: 60
                }),
            (err) => err?.statusCode === 409 && err?.code === VAULT_ERROR_CODES.LEASE_CONFLICT
        );
        await assert.rejects(
            () =>
                store.heartbeatLease({
                    accountIdOrEmail: ingested.email,
                    leaseToken: winner.leaseToken,
                    fencingToken: winner.fencingToken,
                    machineId: attackerMachine,
                    ttlSec: 60
                }),
            (err) => err?.statusCode === 409 && err?.code === VAULT_ERROR_CODES.LEASE_REVOKED
        );
        await assert.rejects(
            () =>
                store.heartbeatLease({
                    accountIdOrEmail: ingested.email,
                    leaseToken: 'forged_lease_token_xyz',
                    fencingToken: winner.fencingToken,
                    machineId: holderMachineId,
                    ttlSec: 60
                }),
            (err) => err?.statusCode === 409 && err?.code === VAULT_ERROR_CODES.LEASE_REVOKED
        );
        await assert.rejects(
            () =>
                store.releaseLease({
                    accountIdOrEmail: ingested.email,
                    leaseToken: winner.leaseToken,
                    fencingToken: winner.fencingToken + 99,
                    machineId: holderMachineId
                }),
            (err) => err?.statusCode === 409 && err?.code === VAULT_ERROR_CODES.LEASE_REVOKED
        );

        // Unleased or forged-token pushDeviceBundle rejected while active lease is held
        await assert.rejects(
            () =>
                store.pushDeviceBundle({
                    accountIdOrEmail: ingested.email,
                    deviceId: 'acct-leasestorm01',
                    storageState: { cookies: makeGoogleLoginCookies(6) },
                    machineId: attackerMachine
                }),
            (err) => err?.statusCode === 409 && err?.code === VAULT_ERROR_CODES.LEASE_CONFLICT
        );
        await assert.rejects(
            () =>
                store.pushDeviceBundle({
                    accountIdOrEmail: ingested.email,
                    deviceId: 'acct-leasestorm01',
                    storageState: { cookies: makeGoogleLoginCookies(6) },
                    leaseToken: 'forged_token',
                    fencingToken: 1,
                    machineId: attackerMachine
                }),
            (err) => err?.statusCode === 409 && err?.code === VAULT_ERROR_CODES.LEASE_REVOKED
        );

        // Holder re-acquires idempotently with same leaseToken + machineId -> fencingToken stays 1
        nowMs += 20_000;
        const renewedViaAcquire = await store.acquireLease({
            accountIdOrEmail: ingested.email,
            machineId: holderMachineId,
            leaseToken: winner.leaseToken,
            ttlSec: 60
        });
        assert.equal(renewedViaAcquire.fencingToken, 1);
        assert.equal(renewedViaAcquire.leaseToken, winner.leaseToken);

        // 4) Exact millisecond expiry boundary preemption storm (t === expiresAt)
        nowMs = Date.parse(renewedViaAcquire.expiresAt);
        const expiryStorm = await Promise.allSettled([
            // Old holder tries late heartbeat & late push at exact expiry instant
            store.heartbeatLease({
                accountIdOrEmail: ingested.email,
                leaseToken: winner.leaseToken,
                fencingToken: 1,
                machineId: holderMachineId,
                ttlSec: 60
            }),
            store.pushDeviceBundle({
                accountIdOrEmail: ingested.email,
                deviceId: 'acct-leasestorm01',
                storageState: { cookies: makeGoogleLoginCookies(9, 'STALE_HOLDER_') },
                leaseToken: winner.leaseToken,
                fencingToken: 1,
                machineId: holderMachineId
            }),
            // 10 new machines race to preempt at exact expiry millisecond
            ...Array.from({ length: 10 }, (_, idx) =>
                store.acquireLease({
                    accountIdOrEmail: ingested.email,
                    deviceId: 'acct-leasestorm01',
                    machineId: `preempt-node-${idx}`,
                    ttlSec: 120
                })
            )
        ]);

        // Old holder's heartbeat AND stale push MUST both reject with 409 LEASE_REVOKED
        assert.equal(expiryStorm[0].status, 'rejected');
        assert.equal(expiryStorm[0].reason?.code, VAULT_ERROR_CODES.LEASE_REVOKED);
        assert.equal(expiryStorm[1].status, 'rejected');
        assert.equal(expiryStorm[1].reason?.code, VAULT_ERROR_CODES.LEASE_REVOKED);

        const preemptWinners = expiryStorm
            .slice(2)
            .filter((r) => r.status === 'fulfilled')
            .map((r) => r.value);
        assert.equal(preemptWinners.length, 1, 'Exactly 1 contender must preempt expired lease');
        assert.equal(preemptWinners[0].fencingToken, 2);
        assert.equal(preemptWinners[0].previousLeaseExpiredUncleanly, true);

        // 5) Admin forceReleaseLease bumps fencingToken -> 3 and engages S2 unleased overwrite guard
        const forced = await store.forceReleaseLease({
            accountIdOrEmail: ingested.email,
            reason: 'chaos drill takeover',
            actor: 'root-admin'
        });
        assert.equal(forced.fencingToken, 3);

        // S2 guard: unleased push without forceOverwrite after force_release MUST reject with 409 LEASE_REVOKED
        await assert.rejects(
            () =>
                store.pushDeviceBundle({
                    accountIdOrEmail: ingested.email,
                    deviceId: 'acct-leasestorm01',
                    storageState: { cookies: makeGoogleLoginCookies(9) },
                    machineId: 'unleased-worker'
                }),
            (err) => err?.statusCode === 409 && err?.code === VAULT_ERROR_CODES.LEASE_REVOKED
        );

        // Admin forceOverwrite: true overrides S2 guard cleanly
        const adminPush = await store.pushDeviceBundle({
            accountIdOrEmail: ingested.email,
            deviceId: 'acct-leasestorm01',
            storageState: { cookies: makeGoogleLoginCookies(11, 'ADMIN_RECOVERED_') },
            forceOverwrite: true,
            machineId: 'admin-console'
        });
        assert.equal(adminPush.revision, 2);
        assert.equal(adminPush.goodCookieCount, 11);
    } finally {
        cleanupTempDir(tmp);
    }
});

test('Chaos 2.4: Optimistic locking baseRevision write-conflict storm & S5 orphan-blob atomic cleanup on rollback', async () => {
    const tmp = makeTempDir('cfx-rev-storm-');
    try {
        const blobDir = path.join(tmp, 'blobs');
        const db = createChaosPgSimulator();
        const ring = generateKekRing({ version: 1 });
        const blobStore = createAccountVaultBlobStore({ blobDir });
        const store = createAccountVaultStore({ db, kekRing: ring, blobStore });

        await store.ingestAccount({
            email: 'optimistic@example.test',
            acctId: 'acct-opt01'
        });

        // Revision 1 baseline
        const rev1 = await store.pushDeviceBundle({
            accountIdOrEmail: 'optimistic@example.test',
            deviceId: 'acct-opt01',
            profileSpec: { id: 'acct-opt01', deviceModel: 'MacBookPro18,3' },
            storageState: { cookies: makeGoogleLoginCookies(6, 'REV1_') }
        });
        assert.equal(rev1.revision, 1);
        assert.equal(listFilesRecursive(blobDir).length, 1);

        // 16 concurrent writers all racing with baseRevision: 1 and distinct cookie payloads
        const storm = await Promise.allSettled(
            Array.from({ length: 16 }, (_, idx) =>
                store.pushDeviceBundle({
                    accountIdOrEmail: 'optimistic@example.test',
                    deviceId: 'acct-opt01',
                    baseRevision: 1,
                    storageState: { cookies: makeGoogleLoginCookies(7, `RACE_WRITER_${idx}_`) },
                    machineId: `writer-${idx}`
                })
            )
        );

        const okWrites = storm.filter((r) => r.status === 'fulfilled').map((r) => r.value);
        const conflictWrites = storm.filter((r) => r.status === 'rejected').map((r) => r.reason);
        assert.equal(okWrites.length, 1, 'Exactly 1 writer must win baseRevision=1 optimistic lock');
        assert.equal(okWrites[0].revision, 2);
        assert.equal(conflictWrites.length, 15);
        for (const err of conflictWrites) {
            assert.equal(err.statusCode, 409);
            assert.equal(err.code, VAULT_ERROR_CODES.VERSION_CONFLICT);
        }

        // Inject DB serialization failure (40001) AFTER blobStore.putBlob has written encrypted snapshot to disk!
        db.addFaultRule(
            (sql) => sql.startsWith('INSERT INTO vault.device_snapshots'),
            () => makePgError('could not serialize access due to concurrent update', '40001'),
            { once: true }
        );
        await assert.rejects(
            () =>
                store.pushDeviceBundle({
                    accountIdOrEmail: 'optimistic@example.test',
                    deviceId: 'acct-opt01',
                    baseRevision: 2,
                    storageState: { cookies: makeGoogleLoginCookies(10, 'SERIALIZATION_FAIL_') }
                }),
            (err) => err?.code === '40001'
        );

        // S5 invariant: ONLY 2 blobs (rev1 + winning rev2) may exist on disk; rolled-back snapshot blob MUST be deleted!
        const diskFiles = listFilesRecursive(blobDir);
        assert.equal(
            diskFiles.length,
            2,
            `Expected 0 orphan blobs after DB rollback, found ${diskFiles.length}: ${diskFiles.join(', ')}`
        );
        assert.equal(diskFiles.some((f) => f.includes('.tmp-')), false, 'Zero .tmp-* partial files allowed');

        const pulled = await store.pullDeviceBundle({ deviceId: 'acct-opt01' });
        assert.equal(pulled.revision, 2);
    } finally {
        cleanupTempDir(tmp);
    }
});

test('Chaos 2.5: Injected PG faults (40P01 deadlock, 40001 serialization, 57P01 disconnect) during rotateKek & ingest rollback atomically', async () => {
    const tmp = makeTempDir('cfx-pg-faults-');
    try {
        const db = createChaosPgSimulator();
        const k1 = crypto.randomBytes(32).toString('hex');
        const k2 = crypto.randomBytes(32).toString('hex');
        const k3 = crypto.randomBytes(32).toString('hex');
        const kekRing = {
            activeVersion: 1,
            keys: { 1: k1, 2: k2, 3: k3 },
            pepper: crypto.randomBytes(32).toString('hex')
        };
        const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmp, 'blobs') });
        const store = createAccountVaultStore({ db, kekRing, blobStore });

        const SecretPass = 'SynthFaultPass!778899';
        const SecretRt = '1//0gSynthFaultRefreshToken554433';
        const SecretPhone = '+14155550177';

        await store.ingestAccount({
            email: 'fault-victim@example.test',
            acctId: 'acct-fault01',
            credentials: {
                password: SecretPass,
                otpauthUri: 'otpauth://totp/Google:fault@example.test?secret=JBSWY3DPEHPK3PXP'
            },
            oauthToken: {
                refresh_token: SecretRt,
                eligibility: 'ready'
            },
            accountPatch: {
                recoveryPhone: SecretPhone,
                stage: 'ready'
            }
        });
        await store.pushDeviceBundle({
            accountIdOrEmail: 'fault-victim@example.test',
            deviceId: 'acct-fault01',
            profileSpec: { id: 'acct-fault01', os: 'linux' },
            storageState: { cookies: makeGoogleLoginCookies(5) }
        });

        // 1) Inject 40P01 deadlock halfway through rotateKek (after accounts + credentials + oauth + devices rewrapped, right on device_snapshots!)
        db.addFaultRule(
            (sql) => sql.startsWith('UPDATE vault.device_snapshots SET wrapped_dek'),
            () => makePgError('deadlock detected', '40P01'),
            { once: true }
        );

        await assert.rejects(
            () => store.rotateKek({ targetKekVersion: 2, actor: 'chaos-admin' }),
            (err) => err?.code === '40P01'
        );

        // Atomicity assertions:
        // - S10 in-memory kekRing.activeVersion MUST still be 1 (never advanced on rolled-back tx!)
        // - Every row in DB MUST still have kek_version === 1
        assert.equal(kekRing.activeVersion, 1, 'kekRing.activeVersion must NOT advance when rotateKek transaction rolls back');
        assert.equal(db.getState().accounts[0].recovery_phone_kek_version, 1);
        assert.equal(db.getState().account_credentials.every((c) => c.kek_version === 1), true);
        assert.equal(db.getState().account_oauth_tokens.every((t) => t.kek_version === 1), true);
        assert.equal(db.getState().devices.every((d) => d.kek_version === 1), true);
        assert.equal(db.getState().device_snapshots.every((s) => s.kek_version === 1), true);

        // Secrets remain 100% readable after rollback
        assert.equal((await store.revealSecret({ accountIdOrEmail: 'fault-victim@example.test', field: 'password' })).value, SecretPass);
        assert.equal((await store.revealSecret({ accountIdOrEmail: 'fault-victim@example.test', field: 'refresh_token' })).value, SecretRt);
        assert.equal((await store.revealSecret({ accountIdOrEmail: 'fault-victim@example.test', field: 'recovery_phone' })).value, SecretPhone);

        // 2) Inject 57P01 connection termination during credential rotation ingestAccount -> atomic rollback preserves old password
        db.addFaultRule(
            (sql) => sql.startsWith('INSERT INTO vault.account_credentials'),
            () => makePgError('terminating connection due to administrator command', '57P01'),
            { once: true }
        );
        await assert.rejects(
            () =>
                store.ingestAccount({
                    email: 'fault-victim@example.test',
                    credentials: { password: 'HalfWrittenPasswordMustRollback!99' },
                    rotate: true
                }),
            (err) => err?.code === '57P01'
        );
        assert.equal(
            (await store.revealSecret({ accountIdOrEmail: 'fault-victim@example.test', field: 'password' })).value,
            SecretPass,
            'Rolled-back credential rotation must leave previous is_current password intact'
        );

        // 3) Fault cleared: retry rotateKek(v2) -> rotateKek(v3) succeeds cleanly
        const rot2 = await store.rotateKek({ targetKekVersion: 2 });
        assert.equal(rot2.targetKekVersion, 2);
        assert.equal(rot2.rewrappedCount, 6); // 1 phone + 2 creds + 1 oauth + 1 device + 1 snapshot
        assert.equal(kekRing.activeVersion, 2);

        const rot3 = await store.rotateKek({ targetKekVersion: 3 });
        assert.equal(rot3.targetKekVersion, 3);
        assert.equal(rot3.rewrappedCount, 6);
        assert.equal(kekRing.activeVersion, 3);

        // Remove k1 & k2 to prove every single record now opens exclusively with v3
        delete kekRing.keys[1];
        delete kekRing.keys[2];
        assert.equal((await store.revealSecret({ accountIdOrEmail: 'fault-victim@example.test', field: 'password' })).value, SecretPass);
        assert.equal((await store.revealSecret({ accountIdOrEmail: 'fault-victim@example.test', field: 'recovery_phone' })).value, SecretPhone);
        const pulledAfterRot = await store.pullDeviceBundle({ deviceId: 'acct-fault01' });
        assert.equal(pulledAfterRot.loginCookieCount, 5);
    } finally {
        cleanupTempDir(tmp);
    }
});

// ============================================================================
// PILLAR 3: account-vault-blobs.mjs & account-vault-routes.mjs — Path Traversal,
//           Concurrent Same/Diff-Hash Blob Writes & Malicious HTTP Chaos
// ============================================================================

test('Chaos 3.1: account-vault-blobs path traversal fuzzing, concurrent same/diff-hash write storm & interrupted write cleanup', async () => {
    const tmp = makeTempDir('cfx-blobs-chaos-');
    try {
        const blobDir = path.join(tmp, 'blobs');
        const store = createAccountVaultBlobStore({ blobDir });

        const validSha = crypto.createHash('sha256').update('valid-cipher').digest('hex');
        const wrongPrefix = validSha.startsWith('aa') ? 'bb' : 'aa';

        const maliciousKeys = [
            '',
            '   ',
            '../etc/passwd',
            '../../etc/shadow',
            `blobs/../../${validSha}.zst.enc`,
            `${validSha.slice(0, 2)}/../${validSha}.zst.enc`,
            `${validSha.slice(0, 2)}\\${validSha}.zst.enc`,
            `${validSha.slice(0, 2)}/${validSha}.zst.enc\0.txt`,
            `${wrongPrefix}/${validSha}.zst.enc`, // prefix mismatch!
            `${validSha.slice(0, 2)}/${'g'.repeat(64)}.zst.enc`,
            `${validSha.slice(0, 2)}/${validSha}.tar.gz`,
            'a'.repeat(8192)
        ];

        for (const badKey of maliciousKeys) {
            assert.throws(() => store.blobPathForKey(badKey), `blobPathForKey must reject: ${JSON.stringify(badKey)}`);
            assert.throws(() => store.getBlob(badKey), `getBlob must reject: ${JSON.stringify(badKey)}`);
            assert.throws(() => store.deleteBlob(badKey), `deleteBlob must reject: ${JSON.stringify(badKey)}`);
            assert.equal(store.hasBlob(badKey), false);
        }

        assert.throws(() => store.putBlob('../bad', Buffer.from('x')), /valid 64-char hex sha256/);
        assert.throws(() => store.putBlob(validSha, 'not-a-buffer'), /Buffer or Uint8Array/);

        // Concurrent 32-way same-hash + diff-hash write storm
        const sharedPayload = crypto.randomBytes(4096);
        const sharedSha = crypto.createHash('sha256').update(sharedPayload).digest('hex');
        const distinctPayloads = Array.from({ length: 16 }, () => {
            const buf = crypto.randomBytes(1024);
            return { buf, sha: crypto.createHash('sha256').update(buf).digest('hex') };
        });

        const writes = await Promise.all([
            ...Array.from({ length: 16 }, () => Promise.resolve().then(() => store.putBlob(sharedSha, sharedPayload))),
            ...distinctPayloads.map(({ sha, buf }) => Promise.resolve().then(() => store.putBlob(sha, buf)))
        ]);

        assert.equal(writes.length, 32);
        assert.deepEqual(store.getBlob(sharedSha), sharedPayload);
        for (const { sha, buf } of distinctPayloads) {
            assert.deepEqual(store.getBlob(sha), buf);
        }

        // Simulate interrupted rename failure (making target path an existing non-empty directory so renameSync throws EISDIR/EEXIST)
        const failPayload = Buffer.from('interrupted-cipher-bytes');
        const failSha = crypto.createHash('sha256').update(failPayload).digest('hex');
        const obstacleTarget = store.blobPathForKey(failSha);
        fs.mkdirSync(path.join(obstacleTarget, 'non-empty-child'), { recursive: true });

        assert.throws(() => store.putBlob(failSha, failPayload));
        fs.rmSync(obstacleTarget, { recursive: true, force: true });

        // Zero .tmp-* residual files anywhere in blobDir
        const allFiles = listFilesRecursive(blobDir);
        assert.equal(allFiles.some((f) => path.basename(f).includes('.tmp-')), false, 'Interrupted putBlob must clean up tmp file');
    } finally {
        cleanupTempDir(tmp);
    }
});

function createRouteTestHarness({ vaultStore, sessions = new Map(), maxBodyBytes = 64 * 1024 }) {
    const audits = [];

    function sendJson(res, status, payload, extraHeaders = {}) {
        const body = JSON.stringify(payload);
        res.writeHead(status, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': String(Buffer.byteLength(body)),
            'Cache-Control': 'no-store',
            ...extraHeaders
        });
        res.end(body);
    }

    function readJsonBody(req, limitBytes = maxBodyBytes) {
        return new Promise((resolve, reject) => {
            const chunks = [];
            let total = 0;
            let settled = false;
            req.on('data', (chunk) => {
                if (settled) return;
                total += chunk.length;
                if (total > limitBytes) {
                    settled = true;
                    reject(Object.assign(new Error('请求体过大'), { status: 413 }));
                    req.destroy();
                    return;
                }
                chunks.push(chunk);
            });
            req.on('end', () => {
                if (settled) return;
                settled = true;
                try {
                    const raw = Buffer.concat(chunks).toString('utf8');
                    resolve(raw ? JSON.parse(raw) : {});
                } catch {
                    reject(Object.assign(new Error('无效的 JSON 请求体'), { status: 400 }));
                }
            });
            req.on('error', (err) => {
                if (settled) return;
                settled = true;
                reject(err);
            });
        });
    }

    function extractSessionToken(req) {
        const auth = String(req.headers.authorization || '').trim();
        const bearer = /^Bearer\s+(.+)$/i.exec(auth)?.[1]?.trim();
        if (bearer && !bearer.startsWith(MACHINE_TOKEN_PREFIX)) return bearer;
        const cookie = String(req.headers.cookie || '');
        const m = /(?:^|;\s*)cfx_cloud_token=([^;]+)/.exec(cookie);
        return m ? decodeURIComponent(m[1].trim()) : '';
    }

    const cloudDb = {
        verifySessionToken(tok) {
            return sessions.get(tok) || null;
        }
    };

    const handleVault = createAccountVaultRouteHandler({
        vaultStore,
        cloudDb,
        sendJson,
        readJsonBody,
        extractSessionToken,
        auditLog: (entry) => audits.push(entry)
    });

    const server = http.createServer(async (req, res) => {
        const rawUrl = req.url || '/';
        const qIdx = rawUrl.indexOf('?');
        const rawPathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
        const spoofableTestIp = String(req.headers['x-test-client-ip'] || '127.0.0.1');
        const handled = await handleVault(req, res, rawPathname, spoofableTestIp);
        if (!handled && !res.writableEnded) {
            sendJson(res, 404, { error: 'Not Vault Route' });
        }
    });

    return {
        server,
        audits,
        listen: () =>
            new Promise((resolve, reject) => {
                server.once('error', reject);
                server.listen(0, '127.0.0.1', () => {
                    resolve(server.address().port);
                });
            }),
        close: () =>
            new Promise((resolve) => {
                server.closeAllConnections?.();
                server.close(() => resolve());
            })
    };
}

test('Chaos 3.2: account-vault-routes HTTP protocol chaos (malformed URLs, auth/RBAC/CIDR attacks, oversized/forged Content-Length, 500 secret masking)', async () => {
    const tmp = makeTempDir('cfx-routes-http-chaos-');
    const db = createChaosPgSimulator();
    const ring = generateKekRing({ version: 1 });
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmp, 'blobs') });
    const vaultStore = createAccountVaultStore({ db, kekRing: ring, blobStore });

    const sessions = new Map([
        ['sess_owner_ok', { user: { id: 'u-owner', username: 'owner', role: 'owner' } }],
        ['sess_member_low', { user: { id: 'u-member', username: 'viewer1', role: 'member' } }]
    ]);

    const harness = createRouteTestHarness({ vaultStore, sessions, maxBodyBytes: 32 * 1024 });
    const unconfiguredHarness = createRouteTestHarness({ vaultStore: null, sessions });
    const port = await harness.listen();
    const unconfPort = await unconfiguredHarness.listen();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        // 0) Unconfigured vault returns 503 vault_not_configured
        const r503 = await fetch(`http://127.0.0.1:${unconfPort}/api/v1/accounts`);
        assert.equal(r503.status, 503);
        assert.equal((await r503.json()).code, VAULT_ERROR_CODES.NOT_CONFIGURED);

        // Issue scoped machine tokens (CIDR-locked, limited-scope, and revokable)
        const limitedTok = await vaultStore.createMachineToken({
            name: 'signup-only-bot',
            machineId: 'bot-node-01',
            scopes: [VAULT_SCOPES.ACCOUNTS_WRITE, VAULT_SCOPES.CREDENTIALS_WRITE, VAULT_SCOPES.DEVICES_PUSH],
            allowedCidrs: ['10.88.0.0/16', '2001:db8:cafe::/48']
        });
        const expiringTok = await vaultStore.createMachineToken({
            name: 'already-expired-bot',
            machineId: 'bot-expired',
            scopes: [VAULT_SCOPES.ACCOUNTS_READ],
            expiresAt: '2020-01-01T00:00:00Z'
        });
        const revokedTok = await vaultStore.createMachineToken({
            name: 'revoked-bot',
            machineId: 'bot-revoked',
            scopes: [...ALL_VAULT_SCOPES]
        });
        await vaultStore.revokeMachineToken(revokedTok.record.id);

        // 1) Missing auth, malformed auth, expired token, revoked token, CIDR mismatch, ambient cookie confusion
        for (const [desc, headers, expectedStatus] of [
            ['no auth header', {}, 401],
            ['empty Bearer', { Authorization: 'Bearer   ' }, 401],
            ['Basic auth', { Authorization: 'Basic YWRtaW46YWRtaW4=' }, 401],
            ['expired machine token', { Authorization: `Bearer ${expiringTok.token}` }, 401],
            ['revoked machine token', { Authorization: `Bearer ${revokedTok.token}` }, 401],
            [
                'CIDR blocked IPv4',
                { Authorization: `Bearer ${limitedTok.token}`, 'x-test-client-ip': '192.168.1.50' },
                401
            ],
            [
                // CRITICAL: Invalid Bearer cfx_m_ token MUST NOT fall back to valid owner session cookie!
                'invalid machine Bearer + valid owner Cookie must fail closed 401',
                { Authorization: 'Bearer cfx_m_deadbeef_forged', Cookie: 'cfx_cloud_token=sess_owner_ok' },
                401
            ],
            [
                'non-admin human session (role=member)',
                { Cookie: 'cfx_cloud_token=sess_member_low' },
                403
            ]
        ]) {
            const res = await fetch(`${baseUrl}/api/v1/auth/whoami`, { headers });
            assert.equal(res.status, expectedStatus, `Auth case "${desc}" expected ${expectedStatus}, got ${res.status}`);
        }

        // IPv4-mapped IPv6 (`::ffff:10.88.1.9`) & native IPv6 (`2001:db8:cafe::1`) pass CIDR allowlist
        for (const allowedIp of ['::ffff:10.88.1.9', '2001:db8:cafe::1']) {
            const okWho = await fetch(`${baseUrl}/api/v1/auth/whoami`, {
                headers: {
                    Authorization: `Bearer ${limitedTok.token}`,
                    'x-test-client-ip': allowedIp
                }
            });
            assert.equal(okWho.status, 200);
            const whoJson = await okWho.json();
            assert.equal(whoJson.machineId, 'bot-node-01');
        }

        // 2) RBAC scope barriers & machineId spoofing resistance
        // signup-only-bot lacks accounts:read, credentials:reveal, tokens:manage, and forceOverwrite scope
        for (const [method, endpoint, body] of [
            ['GET', '/api/v1/accounts', null],
            ['POST', '/api/v1/accounts/test@example.test/reveal', { field: 'password' }],
            ['GET', '/api/v1/admin/machine-tokens', null],
            ['POST', '/api/v1/admin/vault-rotate-kek', { targetKekVersion: 1 }],
            ['POST', '/api/v1/devices/acct-botdev01/bundle', { forceOverwrite: true, profileSpec: { id: 'acct-botdev01' } }]
        ]) {
            const res = await fetch(`${baseUrl}${endpoint}`, {
                method,
                headers: {
                    Authorization: `Bearer ${limitedTok.token}`,
                    'x-test-client-ip': '10.88.0.5',
                    'Content-Type': 'application/json'
                },
                ...(body ? { body: JSON.stringify(body) } : {})
            });
            assert.equal(res.status, 403, `Expected 403 FORBIDDEN_SCOPE for ${method} ${endpoint}`);
            assert.equal((await res.json()).code, VAULT_ERROR_CODES.FORBIDDEN_SCOPE);
        }

        // Machine token trying to spoof body.machineId during ingest -> stored event records bound 'bot-node-01', NOT spoofed ID
        const ingestSpoofRes = await fetch(`${baseUrl}/api/v1/accounts/ingest`, {
            method: 'POST',
            headers: {
                Authorization: `Bearer ${limitedTok.token}`,
                'x-test-client-ip': '10.88.0.5',
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                email: 'spoof-check@example.test',
                machineId: 'SPOOFED-ADMIN-MACHINE',
                credentials: { password: 'SynthRoutePassword!123' },
                event: { clientEventId: 'ev-spoof-1', eventType: 'signup' }
            })
        });
        assert.equal(ingestSpoofRes.status, 200);
        assert.equal(db.getState().account_events[0].machine_id, 'bot-node-01');

        // 3) Forbidden secret keys smuggled inside event / accountPatch / phoneUsage -> 400 vault_secret_rejected
        for (const smuggled of [
            { email: 'smuggle@example.test', event: { stage: 'ok', password: 'LeakedEventPassword!' } },
            { email: 'smuggle@example.test', accountPatch: { nested: { refresh_token: '1//0gLeakedPatchRT999' } } },
            { email: 'smuggle@example.test', phoneUsage: { phone: '+14155550100', detail: { cookies: [] } } }
        ]) {
            const res = await fetch(`${baseUrl}/api/v1/accounts/ingest`, {
                method: 'POST',
                headers: {
                    Cookie: 'cfx_cloud_token=sess_owner_ok',
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(smuggled)
            });
            assert.equal(res.status, 400);
            assert.equal((await res.json()).code, VAULT_ERROR_CODES.SECRET_REJECTED);
        }

        // 4) Malformed URL encoding, path traversal, null bytes, and 6KB overlong IDs
        const badPercent = await fetch(`${baseUrl}/api/v1/accounts/%E0%A4%A/reveal`, {
            method: 'POST',
            headers: { Cookie: 'cfx_cloud_token=sess_owner_ok', 'Content-Type': 'application/json' },
            body: JSON.stringify({ field: 'password' })
        });
        assert.equal(badPercent.status, 400);
        assert.equal((await badPercent.json()).code, VAULT_ERROR_CODES.INVALID_INPUT);

        // Encoded traversal & null-byte / overlong deviceId on POST /devices/:deviceId/bundle -> 400
        for (const badDevSegment of [
            '..%2f..%2fetc%2fpasswd',
            'acct-null%00evil',
            'a'.repeat(5000)
        ]) {
            const res = await fetch(`${baseUrl}/api/v1/devices/${badDevSegment}/bundle`, {
                method: 'POST',
                headers: { Cookie: 'cfx_cloud_token=sess_owner_ok', 'Content-Type': 'application/json' },
                body: JSON.stringify({ profileSpec: { id: 'x' } })
            });
            assert.equal(res.status, 400, `Expected 400 for malicious deviceId segment ${badDevSegment.slice(0, 32)}`);
        }

        // 5) Malformed JSON (400), Oversized body > maxBytes (413), and Forged Content-Length + mid-stream TCP abort
        const badJsonRes = await fetch(`${baseUrl}/api/v1/accounts/ingest`, {
            method: 'POST',
            headers: { Cookie: 'cfx_cloud_token=sess_owner_ok', 'Content-Type': 'application/json' },
            body: '{"email": "truncated@example.test", "accountPatch": {'
        });
        assert.equal(badJsonRes.status, 400);

        // Oversized payload (> 32 KiB harness limit) -> 413 (or connection reset as server destroys socket on 413)
        const hugeBody = JSON.stringify({
            email: 'huge@example.test',
            accountPatch: { stage: 'x'.repeat(80 * 1024) }
        });
        const status413 = await new Promise((resolve) => {
            const req = http.request(
                `${baseUrl}/api/v1/accounts/ingest`,
                {
                    method: 'POST',
                    headers: {
                        Cookie: 'cfx_cloud_token=sess_owner_ok',
                        'Content-Type': 'application/json'
                    }
                },
                (res) => {
                    res.resume();
                    res.on('end', () => resolve(res.statusCode));
                }
            );
            req.on('error', () => resolve(413));
            req.end(hugeBody);
        });
        assert.equal(status413, 413);

        // Raw TCP socket sending forged Content-Length: 999999 + partial JSON + abrupt socket destroy
        await new Promise((resolve, reject) => {
            const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
                sock.write(
                    'POST /api/v1/accounts/ingest HTTP/1.1\r\n' +
                    `Host: 127.0.0.1:${port}\r\n` +
                    'Cookie: cfx_cloud_token=sess_owner_ok\r\n' +
                    'Content-Type: application/json\r\n' +
                    'Content-Length: 999999\r\n\r\n' +
                    '{"email":"half-dropped@example.test"'
                );
                setTimeout(() => {
                    sock.destroy();
                    resolve();
                }, 25);
            });
            sock.on('error', () => resolve());
            setTimeout(() => reject(new Error('Raw socket hang')), 3000).unref();
        });

        // Server MUST remain completely healthy immediately after forged Content-Length TCP abort!
        const aliveAfterAbort = await fetch(`${baseUrl}/api/v1/accounts`, {
            headers: { Cookie: 'cfx_cloud_token=sess_owner_ok' }
        });
        assert.equal(aliveAfterAbort.status, 200);

        // 6) Internal 500 DB error containing sensitive tokens MUST be masked & redacted by sendVaultError
        db.addFaultRule(
            (sql) => sql.includes('FROM vault.accounts a LEFT JOIN'),
            () =>
                makePgError(
                    'FATAL DB crash with password=SuperSecretLeak999 Bearer cfx_m_11223344_RawSecretToken',
                    '57P01'
                ),
            { once: true }
        );
        const r500 = await fetch(`${baseUrl}/api/v1/accounts`, {
            headers: { Cookie: 'cfx_cloud_token=sess_owner_ok' }
        });
        assert.equal(r500.status, 500);
        const body500Text = await r500.text();
        assert.doesNotMatch(body500Text, /SuperSecretLeak999|RawSecretToken|cfx_m_11223344/);
        assert.equal(JSON.parse(body500Text).code, 'vault_internal_error');
    } finally {
        await harness.close();
        await unconfiguredHarness.close();
        cleanupTempDir(tmp);
    }
});

// ============================================================================
// PILLAR 4: ops/scripts/vault-ops/* — 3e231aa Zero Eager `pg` Import &
//           a38baca Underscore Cluster / conf.d / Three-Way Separation Invariants
// ============================================================================

test('Chaos 4.1: 3e231aa run-e2e-pg-tp5.mjs has zero top-level eager pg import and loads cleanly without pg module resolution', async () => {
    const scriptPath = path.join(REPO_ROOT, 'ops/scripts/vault-ops/run-e2e-pg-tp5.mjs');
    const src = fs.readFileSync(scriptPath, 'utf8');

    // 1) Static contract: NO top-level static `import ... from 'pg'` or `require('pg')`
    assert.doesNotMatch(
        src,
        /^\s*import\s+[^;]*from\s+['"]pg['"]/m,
        'run-e2e-pg-tp5.mjs must not have any top-level eager `import ... from "pg"` (3e231aa)'
    );
    assert.doesNotMatch(
        src,
        /\brequire\(\s*['"]pg['"]\s*\)/,
        'run-e2e-pg-tp5.mjs must not eagerly require("pg")'
    );
    assert.match(
        src,
        /await\s+import\(\s*['"]pg['"]\s*\)/,
        'run-e2e-pg-tp5.mjs must lazy-load pg via dynamic `await import("pg")` inside waitForPostgresReady'
    );

    // 2) Dynamic isolation proof: copy run-e2e-pg-tp5.mjs into an isolated os.tmpdir() directory
    //    (outside the repo's node_modules resolution hierarchy) where `import('pg')` would throw ERR_MODULE_NOT_FOUND,
    //    and dynamically import the module + fuzz parseNodeTestSummary!
    const isolatedRoot = makeTempDir('cfx-no-pg-isolated-');
    try {
        const isolatedScript = path.join(isolatedRoot, 'nested', 'no-node-modules', 'run-e2e-pg-tp5.mjs');
        fs.mkdirSync(path.dirname(isolatedScript), { recursive: true });
        fs.copyFileSync(scriptPath, isolatedScript);

        // Confirm `pg` indeed CANNOT resolve from isolatedScript's directory
        const probeNoPg = execFileSync(
            process.execPath,
            [
                '--input-type=module',
                '-e',
                `
                let pgResolved = false;
                try {
                    await import('pg');
                    pgResolved = true;
                } catch {}
                const mod = await import(${JSON.stringify(pathToFileURL(isolatedScript).href)});
                console.log(JSON.stringify({ pgResolved, hasParser: typeof mod.parseNodeTestSummary === 'function' }));
                `
            ],
            {
                cwd: path.dirname(isolatedScript),
                env: { PATH: process.env.PATH || '' }, // strip NODE_PATH
                encoding: 'utf8'
            }
        ).trim();
        const parsedProbe = JSON.parse(probeNoPg);
        assert.equal(parsedProbe.pgResolved, false, 'Isolated temp dir must have no resolvable pg package');
        assert.equal(parsedProbe.hasParser, true, 'Module import must succeed without pg installed (3e231aa)');

        // Fuzz parseNodeTestSummary with ANSI codes, multi-run summaries, and noisy logs
        const mod = await import(pathToFileURL(isolatedScript).href);
        const noisyAnsiOutput = [
            '\x1b[32m✔ suite 1\x1b[0m',
            'ℹ tests 3',
            'ℹ pass 2',
            'ℹ fail 1',
            '--- second run summary ---',
            '\x1b[36mℹ tests 42\x1b[0m',
            '\x1b[36mℹ suites 7\x1b[0m',
            '\x1b[32mℹ pass 42\x1b[0m',
            '\x1b[31mℹ fail 0\x1b[0m',
            'ℹ cancelled 0',
            'ℹ skipped 0',
            'ℹ todo 0'
        ].join('\n');
        assert.deepEqual(mod.parseNodeTestSummary(noisyAnsiOutput), {
            tests: 42,
            suites: 7,
            pass: 42,
            fail: 0,
            cancelled: 0,
            skipped: 0,
            todo: 0
        });

        assert.deepEqual(mod.parseNodeTestSummary('completely unparseable garbage \x00\x1b[31m'), {
            tests: null,
            suites: null,
            pass: null,
            fail: null,
            cancelled: null,
            skipped: null,
            todo: null
        });
    } finally {
        cleanupTempDir(isolatedRoot);
    }
});

test('Chaos 4.2: a38baca & b608e21 setup-postgres-tp5.sh & backup-vault.sh dry-guards, underscore cluster regex, conf.d & three-way separation', () => {
    const setupPath = path.join(REPO_ROOT, 'ops/scripts/vault-ops/setup-postgres-tp5.sh');
    const backupPath = path.join(REPO_ROOT, 'ops/scripts/vault-ops/backup-vault.sh');
    const setupSrc = fs.readFileSync(setupPath, 'utf8');

    // 1) a38baca contract invariants in setup-postgres-tp5.sh:
    //    - Default cluster name MUST be `camoufox_vault` (underscore, never `camoufox-vault` with hyphen)
    //    - Regex `^[a-zA-Z0-9_]{1,48}$` rejects hyphenated cluster names (which break systemd `postgresql@%I`)
    //    - Enables `include_dir = 'conf.d'`, writes `/etc/tmpfiles.d/camoufox-vault-pg.conf`,
    //      writes `conf.d/99-camoufox-vault.conf` with `listen_addresses = '127.0.0.1'`
    //    - b608e21 minimal-privilege app role: `VAULT_ETC_DIR` 0750, `pg-app.env` 0440, `pg-migrator.env` 0400,
    //      and `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE vault.audit_logs`
    assert.match(setupSrc, /PG_CLUSTER="\$\{PG_CLUSTER:-camoufox_vault\}"/);
    assert.doesNotMatch(setupSrc, /PG_CLUSTER:-camoufox-vault/);
    assert.ok(setupSrc.includes("include_dir = 'conf.d'"));
    assert.match(setupSrc, /include_dir\[\[:space:\]\]\*=\[\[:space:\]\]\*'conf\\\\\.d'/);
    assert.match(setupSrc, /\/etc\/tmpfiles\.d\/camoufox-vault-pg\.conf/);
    assert.match(setupSrc, /conf\.d\/99-camoufox-vault\.conf/);
    assert.match(setupSrc, /listen_addresses\s*=\s*'127\.0\.0\.1'/);
    assert.match(setupSrc, /chmod 0750 "\$\{VAULT_ETC_DIR\}"/);
    assert.match(setupSrc, /chmod 0440 "\$\{APP_ENV\}"/);
    assert.match(setupSrc, /chmod 0400 "\$\{MIGRATOR_ENV\}"/);
    assert.match(setupSrc, /REVOKE UPDATE, DELETE, TRUNCATE ON TABLE vault\.audit_logs FROM \$\{PG_APP_ROLE\}/);

    // 2) Runtime CLI dry-guard execution of setup-postgres-tp5.sh (NEVER passes --confirm-tp5-prod!)
    const helpOut = execFileSync('bash', [setupPath, '--help'], { encoding: 'utf8' });
    assert.match(helpOut, /--confirm-tp5-prod/);

    assert.throws(
        () => execFileSync('bash', [setupPath], { stdio: 'pipe' }),
        (err) => err?.status === 2 && String(err.stderr).includes('Refusing to run without --confirm-tp5-prod')
    );
    assert.throws(
        () => execFileSync('bash', [setupPath, '--bogus-flag'], { stdio: 'pipe' }),
        (err) => err?.status === 2
    );

    // Verify the exact bash regex `^[a-zA-Z0-9_]{1,48}$` from setup-postgres-tp5.sh rejects dashes/injection & accepts underscores
    for (const badCluster of ['camoufox-vault', 'bad;rm -rf /', 'bad cluster', '', 'a'.repeat(49)]) {
        assert.throws(() =>
            execFileSync(
                'bash',
                ['-c', '[[ "$1" =~ ^[a-zA-Z0-9_]{1,48}$ ]]', '--', badCluster],
                { stdio: 'pipe' }
            )
        );
    }
    execFileSync('bash', ['-c', '[[ "$1" =~ ^[a-zA-Z0-9_]{1,48}$ ]]', '--', 'camoufox_vault'], { stdio: 'pipe' });

    // 3) Runtime three-way separation chaos on backup-vault.sh (--dry-run ONLY, isolated temp paths)
    const tmp = makeTempDir('cfx-backup-3way-');
    try {
        const backupDir = path.join(tmp, 'backups');
        const blobDir = path.join(tmp, 'blobs');
        const safeKekDir = path.join(tmp, 'etc-vault');
        fs.mkdirSync(backupDir, { recursive: true });
        fs.mkdirSync(blobDir, { recursive: true });
        fs.mkdirSync(safeKekDir, { recursive: true });

        // Missing mode flag -> exit 2
        assert.throws(
            () => execFileSync('bash', [backupPath], { stdio: 'pipe' }),
            (err) => err?.status === 2
        );

        // Violation A: KEK placed inside backup directory -> FATAL exit 1
        assert.throws(
            () =>
                execFileSync('bash', [backupPath, '--dry-run'], {
                    stdio: 'pipe',
                    env: {
                        ...process.env,
                        CAMOUFOX_VAULT_BACKUP_DIR: backupDir,
                        CAMOUFOX_VAULT_BLOB_DIR: blobDir,
                        CAMOUFOX_VAULT_KEY_FILE: path.join(backupDir, 'nested', 'master.key')
                    }
                }),
            (err) => err?.status === 1 && String(err.stderr).includes('Violates three-way separation')
        );

        // Violation B: KEK placed inside blob directory -> FATAL exit 1
        assert.throws(
            () =>
                execFileSync('bash', [backupPath, '--dry-run'], {
                    stdio: 'pipe',
                    env: {
                        ...process.env,
                        CAMOUFOX_VAULT_BACKUP_DIR: backupDir,
                        CAMOUFOX_VAULT_BLOB_DIR: blobDir,
                        CAMOUFOX_VAULT_KEY_FILE: path.join(blobDir, 'master.key')
                    }
                }),
            (err) => err?.status === 1 && String(err.stderr).includes('Violates three-way separation')
        );

        // Clean disjoint paths -> dry-run exits 0 and confirms KEK excluded
        const dryOut = execFileSync('bash', [backupPath, '--dry-run'], {
            encoding: 'utf8',
            env: {
                ...process.env,
                CAMOUFOX_VAULT_BACKUP_DIR: backupDir,
                CAMOUFOX_VAULT_BLOB_DIR: blobDir,
                CAMOUFOX_VAULT_KEY_FILE: path.join(safeKekDir, 'master.key')
            }
        });
        assert.match(dryOut, /KEK excluded/);
    } finally {
        cleanupTempDir(tmp);
    }
});

test('Chaos 4.3: assertNoSecretKeys & redactText resist deep circular graphs and multi-token credential leakage', () => {
    // Circular object graph without secrets must terminate without stack overflow
    const circularSafe = { stage: 'ready', meta: { retry: 2 } };
    circularSafe.self = circularSafe;
    assert.equal(assertNoSecretKeys(circularSafe), true);

    // Circular object graph WITH deeply buried forbidden key (case-insensitive) must still be caught!
    const circularPoisoned = { a: { b: {} } };
    circularPoisoned.a.b.loop = circularPoisoned;
    circularPoisoned.a.b.sub = [{ OtPaUtH_uRi: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP' }];
    assert.throws(
        () => assertNoSecretKeys(circularPoisoned),
        (err) => err?.code === VAULT_ERROR_CODES.SECRET_REJECTED && err?.statusCode === 400
    );

    const compositeLeak = [
        'Authorization: Bearer cfx_m_deadbeef_UltraSecret999',
        'rt="1//0gCompositeRefreshTokenLeak12345"',
        'at=ya29.CompositeAccessTokenLeak67890',
        'pg=postgres://camoufox_vault_app:PgSuperSecretPass!@127.0.0.1:15432/camoufox_vault',
        '{"leaseToken":"lt_raw_secret_abc","dek":"0123456789abcdef"}'
    ].join(' | ');
    const cleaned = redactText(compositeLeak);
    for (const secretFragment of [
        'UltraSecret999',
        '1//0gCompositeRefreshTokenLeak12345',
        'ya29.CompositeAccessTokenLeak67890',
        'PgSuperSecretPass!',
        'lt_raw_secret_abc',
        '0123456789abcdef'
    ]) {
        assert.equal(cleaned.includes(secretFragment), false, `redactText failed to scrub ${secretFragment}`);
    }
});

test('Chaos 2.6: Cross-account primaryDeviceId binding hijack guard, pullDeviceBundle ownership verification & NUL-byte 400 interception', async () => {
    const tmp = makeTempDir('cfx-cross-acct-nul-');
    const db = createChaosPgSimulator();
    const ring = generateKekRing({ version: 1 });
    const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmp, 'blobs') });
    const store = createAccountVaultStore({ db, kekRing: ring, blobStore });

    const sessions = new Map([
        ['sess_owner_ok', { user: { id: 'u-owner', username: 'owner', role: 'owner' } }]
    ]);
    const harness = createRouteTestHarness({ vaultStore: store, sessions });
    const port = await harness.listen();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        const acctA = await store.ingestAccount({
            email: 'victim-alpha@example.test',
            acctId: 'acct-victima01'
        });
        const acctB = await store.ingestAccount({
            email: 'attacker-beta@example.test',
            acctId: 'acct-attackerb01'
        });

        await store.pushDeviceBundle({
            accountIdOrEmail: acctA.email,
            deviceId: 'acct-victima01',
            profileSpec: { id: 'acct-victima01', deviceModel: 'VictimMac16,1' },
            storageState: { cookies: makeGoogleLoginCookies(10, 'VICTIM_COOKIE_') }
        });

        // 1) Cross-account primaryDeviceId hijack via ingestAccount MUST reject with 409 LEASE_CONFLICT
        await assert.rejects(
            () =>
                store.ingestAccount({
                    email: acctB.email,
                    accountPatch: { primaryDeviceId: 'acct-victima01' }
                }),
            (err) => err?.statusCode === 409 && err?.code === VAULT_ERROR_CODES.LEASE_CONFLICT
        );

        const acctBAfter = await store.getAccount(acctB.email);
        assert.equal(acctBAfter.device.primaryNativeProfileId, null, 'Attacker account must NOT bind victim device');

        // 2) Cross-account pullDeviceBundle when both deviceId and mismatched accountIdOrEmail are supplied -> 409 LEASE_CONFLICT
        await assert.rejects(
            () =>
                store.pullDeviceBundle({
                    deviceId: 'acct-victima01',
                    accountIdOrEmail: acctB.email
                }),
            (err) => err?.statusCode === 409 && err?.code === VAULT_ERROR_CODES.LEASE_CONFLICT
        );

        const crossPullHttp = await fetch(
            `${baseUrl}/api/v1/devices/acct-victima01/bundle?accountIdOrEmail=${encodeURIComponent(acctB.email)}`,
            { headers: { Cookie: 'cfx_cloud_token=sess_owner_ok' } }
        );
        assert.equal(crossPullHttp.status, 409);
        assert.equal((await crossPullHttp.json()).code, VAULT_ERROR_CODES.LEASE_CONFLICT);

        // Legitimate owner pull with matching accountIdOrEmail succeeds cleanly
        const ownerPull = await store.pullDeviceBundle({
            deviceId: 'acct-victima01',
            accountIdOrEmail: acctA.email
        });
        assert.equal(ownerPull.loginCookieCount, 10);

        // 3) Defense-in-depth: even if DB row primary_device_id were corrupted to point to another account's device,
        //    listAccounts / getAccount / pullDeviceBundle({ accountIdOrEmail }) MUST NOT leak victim's device!
        db.getState().accounts.find((a) => a.id === acctB.accountId).primary_device_id = 'acct-victima01';
        const bGuarded = await store.getAccount(acctB.email);
        assert.equal(bGuarded.device.primaryNativeProfileId, null);
        await assert.rejects(
            () => store.pullDeviceBundle({ accountIdOrEmail: acctB.email }),
            (err) => err?.statusCode === 404 && err?.code === VAULT_ERROR_CODES.NOT_FOUND
        );

        // 4) NUL byte (\x00 / %00) across ALL store & HTTP query entrypoints MUST return 400 INVALID_INPUT (never 500 PG 22021!)
        for (const fn of [
            () => store.getAccount('user\0@example.test'),
            () => store.ingestAccount({ email: 'bad\0@example.test' }),
            () => store.ingestAccount({ email: 'ok@example.test', acctId: 'acct-\0bad' }),
            () => store.acquireLease({ accountIdOrEmail: 'user\0@example.test', machineId: 'm1' }),
            () => store.acquireLease({ accountIdOrEmail: acctA.email, machineId: 'm1\0bad' }),
            () => store.heartbeatLease({ accountIdOrEmail: 'u\0@x', leaseToken: 'lt' }),
            () => store.releaseLease({ accountIdOrEmail: 'u\0@x', leaseToken: 'lt' }),
            () => store.forceReleaseLease({ accountIdOrEmail: acctA.email, reason: 'bad\0reason' }),
            () => store.pullDeviceBundle({ deviceId: 'acct-bad\0dev' }),
            () => store.pullDeviceBundle({ accountIdOrEmail: 'bad\0@example.test' }),
            () => store.createMachineToken({ name: 'tok\0bad', machineId: 'm1', scopes: [VAULT_SCOPES.ACCOUNTS_READ] }),
            () => store.listAuditLogs({ action: 'cred.reveal\0' }),
            () => store.listAuditLogs({ accountId: 'bad\0id' })
        ]) {
            await assert.rejects(
                fn,
                (err) => err?.statusCode === 400 && err?.code === VAULT_ERROR_CODES.INVALID_INPUT
            );
        }
        assert.equal(await store.verifyMachineToken('cfx_m_deadbeef_\0secret'), null);

        for (const nulEndpoint of [
            '/api/v1/devices/acct-nul%00evil/bundle',
            '/api/v1/accounts/evil%00%40example.test',
            '/api/v1/admin/vault-audit?action=lease%00acquire'
        ]) {
            const res = await fetch(`${baseUrl}${nulEndpoint}`, {
                headers: { Cookie: 'cfx_cloud_token=sess_owner_ok' }
            });
            assert.equal(res.status, 400, `Expected 400 (not 500) for NUL-byte URL ${nulEndpoint}`);
            assert.equal((await res.json()).code, VAULT_ERROR_CODES.INVALID_INPUT);
        }
    } finally {
        await harness.close();
        cleanupTempDir(tmp);
    }
});

test('Chaos 4.4: restore-vault-drill.sh recovery_phone AAD alignment & full decryption verification after KEK rotation', async () => {
    const tmp = makeTempDir('cfx-restore-drill-aad-');
    try {
        const drillPath = path.join(REPO_ROOT, 'ops/scripts/vault-ops/restore-vault-drill.sh');
        const drillSrc = fs.readFileSync(drillPath, 'utf8');

        // 1) Static anti-regression check: restore-vault-drill.sh MUST NOT use `${row.id}:recovery_phone`
        assert.doesNotMatch(
            drillSrc,
            /recordId:\s*`\$\{row\.id\}:recovery_phone`/,
            'restore-vault-drill.sh must align recovery_phone recordId with account-vault-store.mjs (row.id)'
        );
        assert.match(
            drillSrc,
            /table:\s*'accounts',\s*entityId:\s*row\.id,\s*recordId:\s*row\.id/
        );

        // 2) End-to-end simulation of the exact decryption verification block in restore-vault-drill.sh
        //    against records ingested via createAccountVaultStore AND rotated from KEK v1 -> v2!
        const k1 = crypto.randomBytes(32).toString('hex');
        const k2 = crypto.randomBytes(32).toString('hex');
        const kekRing = {
            activeVersion: 1,
            keys: { 1: k1, 2: k2 },
            pepper: crypto.randomBytes(32).toString('hex')
        };
        const db = createChaosPgSimulator();
        const blobStore = createAccountVaultBlobStore({ blobDir: path.join(tmp, 'blobs') });
        const store = createAccountVaultStore({ db, kekRing, blobStore });

        await store.ingestAccount({
            email: 'drill-verify@example.test',
            acctId: 'acct-drill01',
            credentials: {
                password: 'SynthDrillPassword!1',
                totpSecret: 'JBSWY3DPEHPK3PXP'
            },
            oauthToken: {
                refresh_token: '1//0gSynthDrillRefreshToken888'
            },
            accountPatch: {
                recoveryPhone: '+14155550188'
            }
        });
        await store.pushDeviceBundle({
            accountIdOrEmail: 'drill-verify@example.test',
            deviceId: 'acct-drill01',
            profileSpec: { id: 'acct-drill01', os: 'macos' },
            storageState: { cookies: makeGoogleLoginCookies(6) }
        });

        await store.rotateKek({ targetKekVersion: 2 });

        // Execute exact verification queries & openField/openBlobBuffer AAD tuples used by restore-vault-drill.sh
        const state = db.getState();
        let phonesDecrypted = 0;
        for (const row of state.accounts) {
            if (!row.recovery_phone_enc) continue;
            const pt = openField(
                kekRing,
                {
                    ciphertext: row.recovery_phone_enc,
                    iv: row.recovery_phone_iv,
                    authTag: row.recovery_phone_auth_tag,
                    wrappedDek: row.recovery_phone_wrapped_dek,
                    kekVersion: row.recovery_phone_kek_version
                },
                {
                    table: 'accounts',
                    entityId: row.id,
                    recordId: row.id,
                    kekVersion: row.recovery_phone_kek_version
                }
            );
            assert.equal(pt.toString('utf8'), '+14155550188');
            phonesDecrypted += 1;
        }
        assert.equal(phonesDecrypted, 1);

        for (const row of state.account_credentials) {
            const pt = openField(
                kekRing,
                {
                    ciphertext: row.ciphertext,
                    iv: row.iv,
                    authTag: row.auth_tag,
                    wrappedDek: row.wrapped_dek,
                    kekVersion: row.kek_version
                },
                { table: 'account_credentials', entityId: row.account_id, recordId: row.id, kekVersion: row.kek_version }
            );
            assert.ok(pt.length > 0);
        }

        for (const row of state.account_oauth_tokens) {
            const pt = openField(
                kekRing,
                {
                    ciphertext: row.payload_enc,
                    iv: row.iv,
                    authTag: row.auth_tag,
                    wrappedDek: row.wrapped_dek,
                    kekVersion: row.kek_version
                },
                { table: 'account_oauth_tokens', entityId: row.account_id, recordId: row.id, kekVersion: row.kek_version }
            );
            assert.equal(JSON.parse(pt.toString('utf8')).refresh_token, '1//0gSynthDrillRefreshToken888');
        }

        for (const row of state.devices) {
            const pt = openField(
                kekRing,
                {
                    ciphertext: row.profile_spec_enc,
                    iv: row.iv,
                    authTag: row.auth_tag,
                    wrappedDek: row.wrapped_dek,
                    kekVersion: row.kek_version
                },
                { table: 'devices', entityId: row.device_id, recordId: row.device_id, kekVersion: row.kek_version }
            );
            assert.equal(JSON.parse(pt.toString('utf8')).id, 'acct-drill01');
        }

        for (const row of state.device_snapshots) {
            const cipherBuf = blobStore.getBlob(row.blob_key);
            const rawBuf = openBlobBuffer(
                kekRing,
                {
                    cipherBuf,
                    iv: row.iv,
                    authTag: row.auth_tag,
                    wrappedDek: row.wrapped_dek,
                    kekVersion: row.kek_version,
                    contentSha256: row.content_sha256
                },
                { table: 'device_snapshots', entityId: row.device_id, recordId: row.id, kekVersion: row.kek_version }
            );
            assert.equal(JSON.parse(rawBuf.toString('utf8')).cookies.length, 6);
        }
    } finally {
        cleanupTempDir(tmp);
    }
});
